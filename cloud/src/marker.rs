//! A folder's `.pushing` marker: there while a push or merge of the folder uploads, and left by one whose HEAD didn't
//! move. The next push or merge of the folder then adopts what it uploaded (README, "Interrupted pushes resume").
//!
//! It holds one line for each index file those pushes wrote, so the next one can load those files: no HEAD names them,
//! and an index repair passes over the packs they name. Lines are only appended. A line that
//! isn't an id is passed over; an empty marker is an older version's, or a push's that wrote no index file.
//!
//! It is a hint, never proof: which recorded files may be loaded and named by a new HEAD is decided by what is stored
//! (see `Conf::without_old_orphans`), never by this file.

use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// More than any push writes (one index file per 50,000 blobs or 5 minutes). A larger marker counts as an empty one.
const MAX_BYTES: u64 = 1 << 20;

/// Where the index files this process writes are recorded (see [`record_in`]).
static RECORD: Mutex<Option<PathBuf>> = Mutex::new(None);

/// Make `marker`, empty, or leave one that is there as it is. One that can't be made loses only the next push's reuse.
pub(crate) fn create(marker: &Path) {
    let _ = std::fs::OpenOptions::new().append(true).create(true).open(marker);
}

/// From now on, [`record_index`] records in `marker`.
pub(crate) fn record_in(marker: &Path) {
    *RECORD.lock().unwrap_or_else(|e| e.into_inner()) = Some(marker.to_path_buf());
}

/// Record index file `id`, about to be sent (a crash between the two leaves an id that isn't stored, which a resume
/// passes over; the other order would leave a file whose packs no resume reuses). A record that can't be written loses
/// only that reuse, so it never fails the push. Never creates the marker: one removed meanwhile stays removed.
pub(crate) fn record_index(id: &str) {
    if let Some(p) = RECORD.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        let _ = append(p, id);
    }
}

/// Record `ids`, the index files an index repair wrote for every pack no index named, in the markers of the volume's
/// other folders on this machine too: some of those packs may be their unfinished pushes', and their own repair will
/// pass over packs that are named now.
pub(crate) fn record_in_others(marker: &Path, ids: &BTreeSet<String>) {
    let Some(dir) = marker.parent() else { return };
    for e in std::fs::read_dir(dir).into_iter().flatten().flatten() {
        if is_sibling(marker, &e.file_name()) {
            for id in ids {
                let _ = append(&e.path(), id);
            }
        }
    }
}

/// Whether `name` is another folder's marker of `marker`'s volume: `<bucket>-<volume>.<32 hex digits>.pushing`.
fn is_sibling(marker: &Path, name: &std::ffi::OsStr) -> bool {
    const TAIL: usize = 32 + ".pushing".len();
    let (Some(own), Some(name)) = (marker.file_name().and_then(|n| n.to_str()), name.to_str()) else { return false };
    let Some(volume) = own.len().checked_sub(TAIL).and_then(|n| own.get(..n)) else { return false };
    name != own && name.len() == own.len() && name.ends_with(".pushing")
        && name.strip_prefix(volume).and_then(|r| r.get(..32)).is_some_and(|h| h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

fn append(marker: &Path, id: &str) -> std::io::Result<()> {
    // (one write, starting with a newline too: a line cut short by a full disk or a crash spoils no other)
    std::fs::OpenOptions::new().append(true).open(marker)?.write_all(format!("\n{id}\n").as_bytes())
}

/// The index files `marker` records, each once, in order. One that can't be read whole records none.
pub(crate) fn recorded(marker: &Path) -> Vec<String> {
    let mut b = Vec::new();
    match std::fs::File::open(marker).and_then(|f| f.take(MAX_BYTES + 1).read_to_end(&mut b)) {
        Ok(n) if n as u64 <= MAX_BYTES => parse(&String::from_utf8_lossy(&b)),
        _ => vec![],
    }
}

fn parse(text: &str) -> Vec<String> {
    let is_id = |l: &str| l.len() == 64 && l.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let mut seen = BTreeSet::new();
    text.lines().filter(|l| is_id(l) && seen.insert(l.to_string())).map(str::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(c: char) -> String {
        c.to_string().repeat(64)
    }

    #[test]
    fn only_whole_ids_are_read_once_each_and_an_older_marker_is_empty() {
        let (a, b) = (id('a'), id('b'));
        let text = format!("{a}\n\n{b}\n{a}\n{}\n{}\nx{}\n{a} {b}\nid {a}\n../{}\n{}", &a[..63], a.to_uppercase(), &a[1..], &a[3..], &b[..10]);
        assert_eq!(parse(&text), vec![a, b]);
        assert!(parse("").is_empty());
    }

    #[test]
    fn a_repairs_files_are_recorded_for_the_same_volumes_other_folders_only() {
        let d = std::env::temp_dir().join(format!("sbc-markers-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (h, g) = ("a".repeat(32), "b".repeat(32));
        let own = d.join(format!("bkt-v.{h}.pushing"));
        let others = [format!("bkt-v.{g}.pushing")];
        let not = [format!("bkt-w.{g}.pushing"), format!("bkt-v.x.{g}.pushing"), format!("bkt-v.{}.pushing", "z".repeat(32)),
            "bkt-v.pushing".to_string(), "bkt-v.masterkey".to_string()];
        for n in others.iter().chain(&not) {
            create(&d.join(n));
        }
        create(&own);
        record_in_others(&own, &[id('c')].into());
        assert_eq!(recorded(&d.join(&others[0])), vec![id('c')]);
        assert!(recorded(&own).is_empty() && not.iter().all(|n| recorded(&d.join(n)).is_empty()));
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn the_file_is_appended_to_never_made_and_an_oversized_one_records_nothing() {
        let d = std::env::temp_dir().join(format!("sbc-marker-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let (p, a, b) = (d.join("m"), id('a'), id('b'));
        assert!(append(&p, &a).is_err() && !p.exists() && recorded(&p).is_empty());
        create(&p);
        append(&p, &a).unwrap();
        create(&p);
        // (a line cut short, then another)
        std::fs::OpenOptions::new().append(true).open(&p).unwrap().write_all(&b.as_bytes()[..20]).unwrap();
        append(&p, &b).unwrap();
        assert_eq!(recorded(&p), vec![a, b]);
        std::fs::write(&p, vec![b'\n'; MAX_BYTES as usize + 1]).unwrap();
        append(&p, &id('c')).unwrap();
        assert!(recorded(&p).is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }
}
