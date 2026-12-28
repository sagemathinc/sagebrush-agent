//! `repair-head` (#1011): point a broken HEAD at the version it named last again, and exit 5 for a HEAD problem.
//!
//! - **A HEAD problem** (exit 5 from any command): HEAD missing while the volume has snapshots, HEAD that doesn't
//!   parse, or HEAD naming a snapshot the volume doesn't have, or one from a push that failed ("incomplete": files it
//!   couldn't read are missing from it, #1094). Incomplete snapshots don't count as the volume having any.
//! - **`repair-head`** is a dry run unless `--apply`. It reads HEAD as raw bytes (so a broken one is reported, not an
//!   error), opens the repository without a local cache and with every index file listed (HEAD's own index list
//!   can't be trusted), and lists every snapshot. If HEAD names a snapshot that verifies, there is nothing to repair.
//!   Otherwise the candidates (every snapshot but the incomplete ones) are tried newest first, each verified (`--verify=full`, the default: every object the
//!   snapshot uses read, decrypted and checked against its id; `--verify=index`: its trees read and checked, its
//!   blobs in the index, its packs present at the index's size). The output says why each that fails was rejected. `--apply` moves HEAD to the chosen one by the same conditional PUT
//!   as a push. Nothing is ever deleted or rewritten.
//! - **Which one:** the version HEAD named last, as far as records show it (`Recorded`). A folder's record in `bases/` says
//!   which snapshot HEAD named, and at which generation, when the folder was last pulled or pushed; `LAST_EDIT` says it of
//!   the last rm, restore, merge or repair. The highest generation wins. That one is chosen without a person, and no other: when it
//!   fails verification, those it was made from are tried, one after the other, and a person chooses.
//! - **When a person has to choose** (#1272): a snapshot made on top of the recorded one is either a version whose record
//!   is missing (an older client's, or the record's write failed) or one that HEAD never named. A push that was refused or
//!   killed once its snapshot was saved, or that lost the race for HEAD, leaves one, and it can lack files. The two can't
//!   be told apart, so nothing is done: they are listed, and `--snapshot` names one. So too when a record can't be
//!   read, two disagree, one names a later version than the newest one that is here, the
//!   damaged HEAD has a later generation than all of them, or an earlier repair was stopped as it moved HEAD (it says so in
//!   `LAST_EDIT` first). What a person passed over isn't asked about again.
//!   (A sub-path folder's own backup is marked as such: never a candidate.)
//! - **History that retention removed** isn't gone for this: the forgotten list keeps HEAD's history with its gaps, so a kept version
//!   goes on at the next older one that was kept ([`bridged`]). A forgotten snapshot is never a candidate (#1082).
//! - **A volume without such records** (only older clients wrote it): the deepest snapshot along the parents, since every HEAD
//!   move makes a child of the HEAD before it; among those of one depth one with children first, then a folder's base, then
//!   the later time. That is only the order in which they are listed: a person chooses, as above. A folder's base doesn't
//!   show that HEAD named it: `pull --rev` makes one of any snapshot, what a killed push left included.
//! - **A record is read whole or counts as damaged** ([`Edit::of`]): a part of one can name an earlier version, or hide that a
//!   repair moved HEAD. The generation that can still be read in it holds: the new one is higher.
//! - **The new generation** is one more than the largest of HEAD's own (when it can be read), every recorded one, and the
//!   depth of every snapshot, so it never goes back below what a folder or a record saw.

use super::*;
use crate::refusal::Cause;
use std::collections::BTreeSet;

/// A HEAD problem: exit 5, which the hub keys on to run `repair-head`.
#[derive(Debug)]
pub(crate) struct HeadProblem(pub String);

impl std::fmt::Display for HeadProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}. `sb-cloud repair-head` finds the last version, and checks it (a dry run); \
                   `sb-cloud repair-head --apply` moves HEAD to it. When a person has to choose the version, both list them", self.0)
    }
}

impl std::error::Error for HeadProblem {}

/// How much of a candidate snapshot is checked.
#[derive(Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
pub(crate) enum Verify {
    /// Every object the snapshot uses read, decrypted and checked against its id.
    Full,
    /// Its trees read and checked, its blobs in the index, its packs present at the index's size (fast triage).
    Index,
}

impl Verify {
    fn name(self) -> &'static str {
        match self { Verify::Full => "full", Verify::Index => "index" }
    }
}

/// The repository's directory under the operator's root (the volume's prefix).
pub(crate) fn repo_dir_of(c: &Conf) -> &'static str {
    repo_dir(c)
}

pub(crate) fn repo_dir(c: &Conf) -> &'static str {
    if c.vid.is_some() { "" } else { "repo/" }
}

/// Whether snapshot `id` is in the volume (a stat of its file).
pub(crate) fn snapshot_exists(s: &Session, id: &str) -> Result<bool> {
    if id.len() != 64 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Ok(false);
    }
    let key = format!("{}snapshots/{id}", repo_dir(s.c));
    rt().block_on(async {
        match s.op.stat(&key).await {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(said!(e, "snapshot {}: {e}", short(id))),
        }
    })
}

/// Whether the volume has any snapshot (for a missing HEAD: a fresh volume has none).
pub(crate) fn has_snapshots(op: &opendal::Operator, repo_dir: &str) -> Result<bool> {
    let dir = format!("{repo_dir}snapshots/");
    rt().block_on(async {
        match op.list(&dir).await {
            Ok(list) => Ok(list.iter().any(|e| e.path() != dir && !e.path().ends_with('/'))),
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(said!(e, "listing snapshots: {e}")),
        }
    })
}

/// HEAD as it is on R2, a broken one included.
enum RawHead {
    Missing,
    /// It doesn't parse: why, and the generation it gives if one can be read from it.
    Broken { etag: String, why: String, generation: Option<u64> },
    Parsed { etag: String, head: Head },
}

fn read_raw_head(op: &opendal::Operator) -> Result<RawHead> {
    rt().block_on(async {
        for _ in 0..5 {
            let meta = match reread(0, || op.stat("HEAD")).await {
                Ok(m) => m,
                Err(e) if e.kind() == opendal::ErrorKind::NotFound => return Ok(RawHead::Missing),
                Err(e) => return Err(said!(e, "HEAD: {e}")),
            };
            let etag = meta.etag().map(str::to_string).ok_or_else(|| anyhow!("HEAD has no etag"))?;
            match reread(meta.content_length(), || async { op.read_with("HEAD").if_match(&etag).await }).await {
                Ok(buf) => {
                    let b = buf.to_vec();
                    return Ok(match parse_head(&b) {
                        Ok(head) => RawHead::Parsed { etag, head },
                        Err(e) => RawHead::Broken {
                            etag,
                            why: format!("{e:#}"),
                            generation: readable_generation(&b),
                        },
                    });
                }
                Err(e) if e.kind() == opendal::ErrorKind::ConditionNotMatch => continue,
                Err(e) => return Err(said!(e, "HEAD: {e}")),
            }
        }
        Err(anyhow!("HEAD kept changing while read"))
    })
}

/// One snapshot of the volume, as a candidate for HEAD.
#[derive(Clone, Debug)]
struct Cand {
    id: String,
    tree: rustic_core::TreeId,
    parent: Option<String>,
    time: i64,
    host: String,
    /// Its position in history: 1 for a first commit, its parent's plus one after that.
    depth: u64,
    /// Some snapshot was made from it.
    has_children: bool,
    /// The highest generation at which a record says HEAD named it.
    generation: Option<u64>,
    /// A folder's base, in a record of an older client: HEAD may have named it, or not (a `pull --rev`'s).
    registered: bool,
}

/// Depth along parents for every snapshot (a parent the volume doesn't have counts as depth 0; a loop, which content
/// addressing rules out, is cut). `known`: the depths forget recorded for kept snapshots next to removed history, so
/// a walk that reaches one goes on from its depth rather than from 0 (#1082).
fn depths(parents: &BTreeMap<String, Option<String>>, known: &BTreeMap<String, u64>) -> BTreeMap<String, u64> {
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for start in parents.keys() {
        let mut chain = vec![];
        let mut cur = Some(start.clone());
        let mut on_chain = BTreeSet::new();
        let mut base = 0;
        while let Some(id) = cur {
            if let Some(&d) = out.get(&id) {
                base = d;
                break;
            }
            if let Some(&d) = known.get(&id).filter(|_| parents.contains_key(&id)) {
                out.insert(id, d);
                base = d;
                break;
            }
            if !parents.contains_key(&id) || !on_chain.insert(id.clone()) {
                break;
            }
            chain.push(id.clone());
            cur = parents[&id].clone();
        }
        for id in chain.into_iter().rev() {
            base += 1;
            out.insert(id, base);
        }
    }
    out
}

/// Deepest first; then one that has children, then one that is recorded, then the later time; then by id, so the order is total.
fn rank(c: &mut [Cand]) {
    c.sort_by(|a, b| b.depth.cmp(&a.depth)
        .then(b.has_children.cmp(&a.has_children))
        .then(b.in_records().cmp(&a.in_records()))
        .then(b.time.cmp(&a.time))
        .then(a.id.cmp(&b.id)));
}

impl Cand {
    /// Whether a record has it: as what HEAD named, or as a folder's base, which doesn't show that it was HEAD.
    fn in_records(&self) -> bool {
        self.generation.is_some() || self.registered
    }
}

/// What the volume's records say HEAD named: from `bases/*.json`, `LAST_EDIT` ([`record_edit`]) and the HEAD found.
#[derive(Default)]
struct Recorded {
    /// Snapshot -> the highest generation at which HEAD named it.
    at: BTreeMap<String, u64>,
    /// The bases in records that don't say what HEAD was (an older client's).
    old: BTreeSet<String>,
    /// The version `repair-head` moved HEAD to last, when nothing after it is in `LAST_EDIT`.
    repair: Option<(String, u64)>,
    /// What repairs left aside: snapshots (and so all that is made from them), and records that can't be read.
    passed: Vec<String>,
    /// Repairs that were about to move HEAD: to this snapshot, at this generation. They may have.
    next: Vec<(String, u64)>,
    /// The HEAD found, when it can be read.
    now: Option<(String, u64)>,
    /// The generation of a HEAD whose snapshot can't be read.
    head: Option<u64>,
    /// Records that are there and damaged: the key, and that with a hash of what is in it, which is how one is passed over.
    unread: Vec<(String, String)>,
    /// The highest generation that can be read in those.
    floor: Option<u64>,
    /// The snapshots that retention removed from history: not gone, as what [`cut_off`] looks for is.
    removed: BTreeSet<String>,
}

impl Recorded {
    fn add(&mut self, snapshot: &str, generation: u64) {
        let g = self.at.entry(snapshot.to_string()).or_default();
        *g = generation.max(*g);
    }

    /// Record `key`, whose bytes are `b`, is damaged.
    fn damaged(&mut self, key: String, b: &[u8]) {
        use sha2::Digest;
        let hash: String = sha2::Sha256::digest(b).iter().take(8).map(|x| format!("{x:02x}")).collect();
        self.unread.push((key.clone(), format!("{key} {hash}")));
        self.floor = self.floor.max(readable_generation(b));
    }

    /// The highest generation in any record.
    fn last(&self) -> u64 {
        self.at.values().copied().chain(self.next.iter().map(|n| n.1)).chain(self.head).chain(self.floor).max().unwrap_or(0)
    }
}

/// The snapshot and the generation that `v` gives, when it has both.
pub(crate) fn named(v: &serde_json::Value) -> Option<(String, u64)> {
    Some((v["snapshot"].as_str().filter(|id| is_id(id))?.to_string(), v["generation"].as_u64().filter(|g| *g < GENERATIONS)?))
}

pub(crate) fn is_id(id: &str) -> bool {
    id.len() == 64 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// No volume gets to this generation: one that a record gives is damage. (Far below HEAD's own limit, so that a HEAD after it can
/// be written.)
const GENERATIONS: u64 = 1 << 52;

/// The highest generation in the bytes of a damaged record or HEAD, which needn't be JSON (one that was cut short, say).
pub(crate) fn readable_generation(b: &[u8]) -> Option<u64> {
    let b = String::from_utf8_lossy(b);
    b.split("\"generation\"").skip(1).filter_map(|t| {
        let t = t.trim_start().strip_prefix(':')?.trim_start();
        t[..t.find(|c: char| !c.is_ascii_digit()).unwrap_or(t.len())].parse().ok()
    }).filter(|g| *g < GENERATIONS).max()
}

/// What `LAST_EDIT` says.
#[derive(Debug, PartialEq)]
pub(crate) struct Edit {
    /// The snapshot HEAD was moved to and its generation; None in one that only has `next`.
    last: Option<(String, u64)>,
    repair: bool,
    passed: Vec<String>,
    next: Vec<(String, u64)>,
}

const DAMAGED: &str = "damaged";

/// `LAST_EDIT` as an object to be changed. A damaged one is marked, with the generation that can be read in it, so that it doesn't
/// become a whole one by the `next` that a repair adds and takes back: only the record of a later move replaces it.
pub(crate) fn mark_damaged(b: &[u8]) -> serde_json::Value {
    let v: serde_json::Value = serde_json::from_slice(b).unwrap_or_default();
    if Edit::of(&v).is_some() {
        return v;
    }
    let mut v = if v.is_object() { v } else { serde_json::json!({}) };
    v[DAMAGED] = serde_json::json!({"generation": readable_generation(b)});
    v
}

impl Edit {
    /// None: damaged, or marked as that ([`mark_damaged`]). Each part is there and whole: [`record_edit`] and [`record_beside`]
    /// write them all. `snapshot` and `generation` are both null in one that only says what a repair is about to do.
    pub(crate) fn of(v: &serde_json::Value) -> Option<Edit> {
        let o = v.as_object()?;
        if o.contains_key(DAMAGED) || !whole(v) {
            return None;
        }
        let last = if o.get("snapshot")?.is_null() && o.get("generation")?.is_null() { None } else { Some(named(v)?) };
        let next = o.get("next")?.as_array()?.iter().map(named).collect::<Option<Vec<_>>>()?;
        let passed = o.get("passed_over")?.as_array()?.iter().map(|x| x.as_str().map(str::to_string)).collect::<Option<Vec<_>>>()?;
        Some(Edit { last, repair: o.get("repair")?.as_bool()?, passed, next })
    }

    /// Whether `v` is one, whole or not, and no folder's record.
    fn is(v: &serde_json::Value) -> bool {
        ["snapshot", "generation", "repair", "passed_over", "next"].iter().any(|part| v.get(part).is_some())
    }
}

/// Every record says who wrote it, and when.
fn whole(v: &serde_json::Value) -> bool {
    v["host"].is_string() && v["time"].is_u64()
}

pub(crate) fn strings(v: &serde_json::Value) -> Vec<String> {
    v.as_array().into_iter().flatten().filter_map(|x| x.as_str().map(str::to_string)).collect()
}

/// The volume's records. An error of the storage is no damaged record: tried again, and then the repair stops, since what
/// a record that wasn't read says would be ignored.
fn recorded(op: &opendal::Operator) -> Result<Recorded> {
    const TRIES: u64 = 4;
    let failed = |key: &str, e: opendal::Error| said!(e, "{key} can't be read now: {e}. HEAD is left as it is; run this again");
    // (None: it isn't there)
    let read = |keys: &[String]| -> Result<Vec<(String, Option<Vec<u8>>)>> {
        rt().block_on(async {
            let mut out = vec![];
            for some in keys.chunks(32) {
                let reads: Vec<_> = some.iter().map(|key| {
                    let (op, key) = (op.clone(), key.clone());
                    tokio::spawn(async move {
                        for n in 1.. {
                            match test_storage_error(&key).map_or(op.read(&key).await, Err) {
                                Ok(b) => return Ok(Some(b.to_vec())),
                                Err(e) if e.kind() == opendal::ErrorKind::NotFound => return Ok(None),
                                Err(e) if n == TRIES => return Err(e),
                                Err(_) => tokio::time::sleep(std::time::Duration::from_millis(200 * n)).await,
                            }
                        }
                        unreachable!("it returns at the last try")
                    })
                }).collect();
                for (key, r) in some.iter().zip(reads) {
                    out.push((key.clone(), r.await?.map_err(|e| failed(key, e))?));
                }
            }
            Ok(out)
        })
    };
    let mut out = Recorded::default();
    // (what was passed over is told by the last of the repairs' records)
    let mut told = 0;
    let mut take = |out: &mut Recorded, e: Edit| {
        out.next.extend(e.next);
        let Some((snap, g)) = e.last else { return };
        out.add(&snap, g);
        if g >= told {
            told = g;
            out.repair = e.repair.then_some((snap, g));
            out.passed = e.passed;
        }
    };
    for (key, b) in read(&["LAST_EDIT".to_string()])? {
        let Some(b) = b else { continue };
        let v = serde_json::from_slice(&b).unwrap_or_default();
        if let Some(e) = Edit::of(&v) {
            take(&mut out, e);
            continue;
        }
        // (what is whole in it is for the list a person chooses from: they are always asked)
        out.next = v["next"].as_array().into_iter().flatten().filter_map(named).collect();
        if let Some((snap, g)) = named(&v) {
            out.add(&snap, g);
        }
        out.damaged(key, &b);
    }
    let mut n = 0;
    let keys: Vec<String> = loop {
        n += 1;
        match rt().block_on(op.list("bases/")) {
            Ok(l) => break l.iter().map(|e| e.path().to_string()).filter(|p| p.ends_with(".json")).collect(),
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => break vec![],
            Err(e) if n == TRIES => return Err(failed("bases/", e)),
            Err(_) => std::thread::sleep(std::time::Duration::from_millis(200 * n)),
        }
    };
    for (key, b) in read(&keys)? {
        let Some(b) = b else { continue };
        let v: serde_json::Value = serde_json::from_slice(&b).unwrap_or_default();
        if Edit::is(&v) {
            match Edit::of(&v) { Some(e) => take(&mut out, e), None => out.damaged(key, &b) }
            continue;
        }
        // (this version's has `v`, and `head`, null when it hadn't seen one; an older client's neither)
        match (v["base"].as_str().filter(|x| is_id(x) && whole(&v)), named(&v["head"])) {
            (Some(_), Some((snap, g))) => out.add(&snap, g),
            (Some(base), None) if v["head"].is_null() && v.get("head").is_some() == v.get("v").is_some() => { out.old.insert(base.to_string()); }
            _ => out.damaged(key, &b),
        }
    }
    Ok(out)
}

/// With the test hooks built in, `SBCLOUD_TEST_RECORD_READ_ERRORS=n` makes the first n reads of a record fail as when the storage
/// is overloaded; `SBCLOUD_TEST_FAIL_BASE_READ=<text>` every one of a record whose key holds that text, as when it is refused.
#[cfg(not(feature = "test-index-hooks"))]
fn test_storage_error(_: &str) -> Option<opendal::Error> {
    None
}
#[cfg(feature = "test-index-hooks")]
fn test_storage_error(key: &str) -> Option<opendal::Error> {
    if std::env::var("SBCLOUD_TEST_FAIL_BASE_READ").is_ok_and(|t| !t.is_empty() && key.contains(&t)) {
        return Some(opendal::Error::new(opendal::ErrorKind::PermissionDenied, "injected 403 (test)"));
    }
    static DONE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let n: u64 = std::env::var("SBCLOUD_TEST_RECORD_READ_ERRORS").ok()?.parse().ok()?;
    (DONE.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < n).then(|| opendal::Error::new(opendal::ErrorKind::Unexpected, "503 (test)"))
}

/// `parents` across what retention removed: a version of HEAD's history whose parent it forgot goes on at the next older one it kept
/// (`chain`: that history at the last forget, the newest first).
fn bridged(mut parents: BTreeMap<String, Option<String>>, chain: &[retention::ChainEntry], removed: &BTreeSet<String>) -> BTreeMap<String, Option<String>> {
    let here = |parents: &BTreeMap<String, Option<String>>, id: &String| parents.contains_key(id) && !removed.contains(id);
    // (from the oldest on: the next older one that is here)
    let mut older: Option<&String> = None;
    for c in chain.iter().rev().filter(|c| here(&parents, &c.id)).collect::<Vec<_>>() {
        if let (Some(Some(p)), Some(older)) = (parents.get(&c.id), older) {
            if !here(&parents, p) {
                parents.insert(c.id.clone(), Some(older.clone()));
            }
        }
        older = Some(&c.id);
    }
    parents
}

/// Snapshot `id`, then those it was made from, one after the other.
fn line(parents: &BTreeMap<String, Option<String>>, id: &str) -> Vec<String> {
    let (mut on, mut seen) = (vec![id.to_string()], BTreeSet::from([id]));
    while let Some(Some(p)) = parents.get(on.last().expect("not empty")) {
        if !seen.insert(p) {
            break;
        }
        on.push(p.clone());
    }
    on
}

/// The snapshots made from those of `from`, from those, and so on; not those in `except`, nor what was made from them.
fn above<'a>(parents: &'a BTreeMap<String, Option<String>>, from: impl IntoIterator<Item = &'a str>, except: &BTreeSet<String>) -> BTreeSet<String> {
    let mut children: BTreeMap<&str, Vec<&'a str>> = BTreeMap::new();
    for (c, p) in parents.iter().filter_map(|(c, p)| Some((c, p.as_ref()?))) {
        children.entry(p).or_default().push(c);
    }
    let (mut out, mut todo) = (BTreeSet::new(), from.into_iter().collect::<Vec<_>>());
    while let Some(id) = todo.pop() {
        todo.extend(children.get(id).into_iter().flatten().copied().filter(|c| !except.contains(*c) && out.insert(c.to_string())));
    }
    out
}

/// The snapshots off the line of `id` that were made from one that is gone, and not from the one that this line ends at: that one can
/// have been made on top of `id`, and so [`above`] them, all of these too. Nor those made from one in `removed`: a forget keeps HEAD
/// and what it was made from, linked as [`bridged`] has it, so any other one wasn't HEAD at that forget, nor since.
fn cut_off<'a>(parents: &'a BTreeMap<String, Option<String>>, id: &str, removed: &BTreeSet<String>) -> Vec<&'a str> {
    // (its line has the one that is gone as its last)
    let end = line(parents, id).pop().filter(|x| !parents.contains_key(x));
    parents.iter().filter(|(_, p)| p.as_ref().is_some_and(|p| !parents.contains_key(p) && !removed.contains(p) && Some(p) != end.as_ref())).map(|(x, _)| x.as_str()).collect()
}

/// The candidates by what the records say of them (indexes into the ranked list).
#[derive(Debug, Default, PartialEq)]
struct Order {
    /// They may have been HEAD after the recorded version: made on top of it, or on one that is gone, an older client's base
    /// beside it, or recorded at the same generation.
    newer: Vec<usize>,
    /// The recorded version, then those it was made from.
    sure: Vec<usize>,
    /// Every other one; all of them when nothing is recorded. None is chosen by itself.
    rest: Vec<usize>,
    /// The recorded version, when one is: a candidate or not.
    last: Option<String>,
    /// Why the records don't show which version was HEAD last, if so.
    doubt: Option<String>,
}

/// `parents` holds every snapshot of the volume, those that are no candidate included.
fn order(cands: &[Cand], parents: &BTreeMap<String, Option<String>>, rec: &Recorded) -> Order {
    let mut o = Order::default();
    let top = rec.at.iter().filter(|(id, _)| parents.contains_key(*id)).max_by_key(|(_, g)| **g);
    // (with nothing recorded of what is here, a version's generation is its place in history)
    let at = top.map(|t| *t.1).or_else(|| cands.iter().map(|c| c.depth).max()).unwrap_or(0);
    let seen = rec.at.values().copied().max().unwrap_or(0);
    // (the last known version, then those it was made from: none of them was HEAD later)
    let place: BTreeMap<String, usize> = top.map(|t| line(parents, t.0)).unwrap_or_default().into_iter().enumerate().map(|(n, id)| (id, n)).collect();
    // (HEAD can be read, and no record is later: what was made on top of its version wasn't HEAD later)
    let head_says = rec.now.as_ref().is_some_and(|n| n.1 >= seen);
    let mut doubts = vec![
        rec.at.iter().any(|(id, g)| top.is_some_and(|t| *g == at && id != t.0)).then(|| format!("two versions are recorded for generation {at}")),
        // (a repair can have gone back to it from any other)
        rec.repair.as_ref().filter(|(id, g)| *g == seen && !parents.contains_key(id))
            .map(|(id, g)| format!("a repair moved HEAD to {} (generation {g}), which isn't in the volume any more", short(id))),
        // (a generation never goes down: an older client's repair, say, that didn't look at the records)
        rec.now.as_ref().map(|n| n.1).or(rec.head).filter(|g| *g < seen)
            .map(|g| format!("HEAD has generation {g}, and a version is recorded for the later generation {seen}")),
        // (a repair can have gone back to it from any other, and it is gone)
        rec.next.iter().find(|(id, g)| *g >= seen && !parents.contains_key(id) && rec.now.as_ref().is_none_or(|n| n.0 == *id))
            .map(|(id, g)| format!("a repair was about to move HEAD to {} (generation {g}), which isn't in the volume any more", short(id))),
        // (a repair says so before it moves HEAD, and a HEAD that can be read shows that it didn't)
        rec.next.iter().find(|(id, g)| rec.now.is_none() && *g > seen && top.is_none_or(|t| t.0 != id))
            .map(|(id, g)| format!("a repair was about to move HEAD to {} (generation {g}), and nothing shows whether it did", short(id))),
        rec.head.filter(|g| *g > seen.max(at)).map(|g| format!("the damaged HEAD has generation {g}, and the last version known was HEAD at generation {at}")),
        (seen > if top.is_some() { at } else { 0 })
            .then(|| format!("HEAD named a version at generation {seen} that isn't in the volume, and the last one known that is was HEAD at generation {at}")),
        // (an older client's record doesn't say when it was)
        rec.old.iter().find(|id| !parents.contains_key(*id) && !place.contains_key(*id) && !rec.removed.contains(*id) && !rec.at.contains_key(*id) && !rec.passed.contains(id))
            .map(|id| format!("a folder's record has version {}, which isn't in the volume, and doesn't say when that was", short(id))),
        rec.unread.iter().find(|x| !rec.passed.contains(&x.1)).map(|(key, _)| format!("a record of what HEAD named can't be read ({})", key.escape_debug())),
        // (a record that a repair left aside, written again since and damaged again)
        rec.floor.filter(|g| *g > seen).map(|g| format!("a damaged record has the later generation {g}")),
    ];
    o.doubt = doubts.iter_mut().find_map(Option::take);
    let Some((top, _)) = top else {
        o.rest = (0..cands.len()).collect();
        return o;
    };
    o.last = Some(top.clone());
    // (what was HEAD earlier than the last version, and what that was made from: a repair moved HEAD back from those that are
    //  above it, so whatever was made on top of them wasn't HEAD later either)
    let mut earlier: BTreeSet<String> = rec.at.iter().filter(|(_, g)| **g < at).map(|(id, _)| id.clone()).collect();
    for id in earlier.clone() {
        let mut id = &id;
        while let Some(Some(p)) = parents.get(id) {
            if !earlier.insert(p.clone()) {
                break;
            }
            id = p;
        }
    }
    // (an older client's base may have been HEAD since then, also one made on what a person passed over)
    let since = |c: &Cand| c.registered && !earlier.contains(&c.id) && !rec.passed.contains(&c.id);
    let based: BTreeSet<usize> = (0..cands.len()).filter(|i| since(&cands[*i])).collect();
    let passed: Vec<&str> = rec.passed.iter().map(String::as_str).filter(|id| !place.contains_key(*id)).collect();
    earlier.extend(above(parents, passed.iter().copied(), &BTreeSet::new()));
    earlier.extend(passed.into_iter().map(str::to_string));
    let above = self::above(parents, [top.as_str()], &earlier);
    let gone = cut_off(parents, top, &rec.removed);
    let mut cut_off = self::above(parents, gone.iter().copied(), &earlier);
    cut_off.extend(gone.into_iter().map(str::to_string));
    for (i, c) in cands.iter().enumerate().filter(|(_, c)| !place.contains_key(&c.id)) {
        let later = based.contains(&i) || above.contains(&c.id) || (cut_off.contains(&c.id) && !earlier.contains(&c.id)) || c.generation == Some(at);
        if later && !(head_says && o.doubt.is_none()) { o.newer.push(i) } else { o.rest.push(i) }
    }
    o.sure = (0..cands.len()).filter(|i| place.contains_key(&cands[*i].id)).collect();
    o.sure.sort_by_key(|i| place[&cands[*i].id]);
    o
}

/// The snapshot `c` verified. (The library lists what it couldn't read as text: [`crate::refusal::refused_read`] has who refused, after it)
fn verified(repo: &Repository<rustic_core::OpenStatus>, c: &Cand, verify: Verify) -> Result<rustic_core::SnapshotVerification> {
    crate::refusal::refused_read();
    repo.verify_snapshot(c.tree, verify == Verify::Full).map_err(|e| said!(e, "verifying {}: {e}", short(&c.id)))
}

/// The snapshot verified against exactly `index` (the list about to be published), at `level`: the one function the dry
/// run, each ambiguous candidate and --apply's verify before its compare-and-swap all call. --apply always passes
/// Full. A list that misses what it needs is never written ("index-damaged").
fn reverify(repo: &Repository<rustic_core::OpenStatus>, c: &Cand, index: &[String], level: Verify) -> Result<()> {
    prune::set_index_allow(Some(index.iter().cloned().collect()));
    let v = verified(repo, c, level);
    prune::set_index_allow(None);
    reverify_verdict(&v?, crate::refusal::refused_read(), c)
}

/// What the final verify before the write decides (pure, unit-tested): `read-failed` for an unreadable index file of the
/// list (even with zero problems) or a read that failed (`by`: who refused one), `index-damaged` for any other problem, else Ok.
fn reverify_verdict(v: &rustic_core::SnapshotVerification, by: Option<crate::refusal::Refusal>, c: &Cand) -> Result<()> {
    // (an index file of the list that couldn't be read: the list about to be published isn't known to be whole, even
    //  with zero problems (the others covered the snapshot this time). Fail closed: nothing is published on it)
    if let Some(f) = v.unreadable_index_files.first() {
        return Err(prune::stop_for("read-failed", &by, format!("an index file of the list that would be published couldn't \
            be read while verifying snapshot {} ({f}); nothing was written. Run it again", short(&c.id))));
    }
    if v.problems.iter().any(|p| p.contains(") can't be read: ") || p.to_lowercase().contains("error reading pack")) {
        return Err(prune::stop_for("read-failed", &by, format!("snapshot {} couldn't be read in full against the list that \
            would be published ({}); nothing was written. Run it again", short(&c.id), why(&v))));
    }
    if v.problem_count > 0 {
        return Err(prune::stop_err("index-damaged", format!("snapshot {} doesn't verify against the list that would be \
            published ({}); nothing was written", short(&c.id), why(&v))));
    }
    Ok(())
}

/// The covering set a verdict was reached against, reported so an --apply can be bound to the dry run it follows:
/// covering_id (sha256 of the sorted ids, one per line), covering_count and the ids.
fn put_covering(out: &mut Out, index: &[String]) -> String {
    use sha2::Digest;
    let mut ids = index.to_vec();
    ids.sort();
    let hash = hex::encode(sha2::Sha256::digest(ids.join("\n").as_bytes()));
    out.put("index_source", "covering");
    out.put("covering_id", &hash);
    out.put("covering_count", ids.len());
    out.put("covering_index", &ids);
    hash
}

/// An --apply bound to a reviewed plan (--expect-covering-id): the covering set rebuilt now must be the plan's,
/// else exit 3 (plan_changed), nothing written. Some(3): refused.
fn plan_changed(out: &mut Out, apply: bool, expect_cover: Option<&str>, hash: &str) -> Option<i32> {
    match (apply, expect_cover) {
        (true, Some(want)) if want != hash => {
            out.put("applied", false);
            out.put("error", "plan_changed");
            crate::say_err(&format!("sb-cloud: the index list this repair would publish isn't the one the reviewed plan had \
                       (--expect-covering-id); nothing was written. Review a new dry run"));
            Some(3)
        }
        _ => None,
    }
}

fn cand_json(c: &Cand, v: Option<&rustic_core::SnapshotVerification>) -> serde_json::Value {
    let mut j = serde_json::json!({
        "snapshot": c.id, "parent": c.parent, "depth": c.depth, "time": c.time, "host": c.host,
        "has_children": c.has_children, "registered": c.in_records(),
    });
    if let Some(v) = v {
        j["verified"] = serde_json::json!(v.problem_count == 0);
        j["trees"] = serde_json::json!(v.trees);
        j["packs"] = serde_json::json!(v.packs);
        j["pack_bytes"] = serde_json::json!(v.pack_bytes);
        if v.problem_count > 0 {
            j["problems"] = serde_json::json!(v.problems);
            j["problem_count"] = serde_json::json!(v.problem_count);
        }
    }
    j
}

/// The files snapshot `c` holds and their bytes: what a person choosing between two goes by.
fn holds<S: rustic_core::IndexedTree>(repo: &Repository<S>, c: &Cand) -> Result<(u64, u64)> {
    let mut root = rustic_core::repofile::Node::new_node(std::ffi::OsStr::new(""), rustic_core::repofile::NodeType::Dir, Default::default());
    root.subtree = Some(c.tree);
    let mut o = LsOptions::default();
    o.recursive = true;
    let (mut files, mut bytes) = (0, 0);
    for item in repo.ls(&root, &o).map_err(|e| said!(e, "{e}"))? {
        let (_, n) = item.map_err(|e| said!(e, "{e}"))?;
        if !n.is_dir() {
            files += 1;
            bytes += n.meta.size;
        }
    }
    Ok((files, bytes))
}

fn why(v: &rustic_core::SnapshotVerification) -> String {
    let first = v.problems.first().map(String::as_str).unwrap_or("?");
    if v.problem_count > 1 { format!("{first} (and {} more)", v.problem_count - 1) } else { first.to_string() }
}

/// What the volume's index files say, read once per repair: each index file's packs (id, the size it gives, its
/// blobs) and every stored pack's size. An index file that can't be read stops the repair ("read-failed"): it
/// might be the only one holding something a snapshot needs.
struct IndexScan {
    files: Vec<(String, Vec<IndexedPack>)>,
    stored: BTreeMap<String, u64>,
}

fn scan_index(s: &Session) -> Result<IndexScan> {
    let dir = format!("{}data/", repo_dir(s.c));
    let stored: BTreeMap<String, u64> = rt().block_on(async {
        s.op.list_with(&dir).recursive(true).await.map_err(|e| said!(e, "listing packs: {}", e.kind()))
    })?
    .into_iter()
    .filter(|e| !e.path().ends_with('/'))
    .filter_map(|e| e.path().rsplit('/').next().map(|n| (n.to_string(), e.metadata().content_length())))
    .collect();
    prune::set_index_allow(None);
    let repo = s.c.open_uncached()?;
    let mut files = vec![];
    for id in repo.list_index_ids().map_err(|e| said!(e, "listing index files: {e}"))? {
        let iid: rustic_core::Id = id.parse().map_err(|e| anyhow!("index id {}: {e:?}", short(&id)))?;
        let ix = repo.get_file::<rustic_core::repofile::IndexFile>(&rustic_core::repofile::IndexId::from(iid))
            .map_err(|e| prune::stop_for("read-failed", &e, format!("index file {} can't be read ({e}); nothing was written. \
                Run it again; one that never reads is for a person to look at", short(&id))))?;
        let packs = ix.packs.iter().map(|p| IndexedPack {
            id: p.id.to_hex().to_string(),
            size: u64::from(p.pack_size()),
            blobs: p.blobs.iter().map(|b| b.id.to_hex().to_string()).collect(),
        }).collect();
        files.push((id, packs));
    }
    Ok(IndexScan { files, stored })
}

/// The intact index files: those all of whose packs are stored at the size they give (the test [`select_covering`]
/// applies). Candidates and the /volume check are read through these only, so an index file naming a pack that is
/// gone can't stand in for an intact one holding the same blob and make a good snapshot fail (sorted).
fn intact_ids(scan: &IndexScan) -> Vec<String> {
    let mut v: Vec<String> = scan.files.iter()
        .filter(|(_, packs)| packs.iter().all(|p| scan.stored.get(&p.id) == Some(&p.size)))
        .map(|(id, _)| id.clone()).collect();
    v.sort();
    v
}

/// The covering set for `snaps`: every tree and data blob they need, walked through the intact index files, then
/// [`select_covering`] over what [`scan_index`] read. (the chosen, sorted; the left out)
fn covering_index(s: &Session, scan: &IndexScan, intact: &[String], snaps: &[SnapshotFile]) -> Result<(Vec<String>, Vec<String>)> {
    let damaged = |m: String| prune::stop_err("index-damaged", m);
    prune::set_index_allow(None);
    let trees_repo = s.c.open_uncached()?.to_indexed_ids_from_ids(intact).map_err(|e| said!(e, "loading the index: {e}"))?;
    let mut needed: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut todo: Vec<rustic_core::TreeId> = snaps.iter().map(|sn| sn.tree).collect();
    while let Some(t) = todo.pop() {
        if !needed.insert(t.to_hex().to_string()) {
            continue;
        }
        let tree = trees_repo.get_tree(&t).map_err(|e| {
            let what = format!("a snapshot's tree {} can't be read ({e}); nothing was written. Run it again; \
                one that never reads is for a person to look at", short(&t.to_hex()));
            // (a read that the storage refused says nothing about the tree)
            if e.by().is_some() { prune::stop_for("read-failed", &e, what) } else { damaged(what) }
        })?;
        for n in tree.nodes {
            if let Some(st) = n.subtree {
                todo.push(st);
            }
            for d in n.content.into_iter().flatten() {
                needed.insert(d.to_hex().to_string());
            }
        }
    }
    select_covering(&needed, scan.files.clone(), &scan.stored)
}

/// [`covering_index`] for `held`, but those in `rejected`. When something they need is stored nowhere, those that weren't checked yet
/// are (a version that a person passed over can lack data, say, or an old one), and each that fails is rejected as a candidate is: only
/// when no index file names a stored copy of something it needs, and reported. (Nothing is deleted: a prune's reclaim stops while a kept
/// version doesn't verify.) Else one such version would keep HEAD from ever being written again.
#[allow(clippy::too_many_arguments)]
fn covering_or_rejected(s: &Session, repo: &Repository<rustic_core::OpenStatus>, scan: &IndexScan, intact: &[String], held: &[SnapshotFile],
                        cands: &[Cand], depth: &BTreeMap<String, u64>, chosen: &str, rejected: &mut Vec<serde_json::Value>, out: &mut Out)
                        -> Result<(Vec<String>, Vec<String>)> {
    let covered = |rejected: &[serde_json::Value]| {
        let not: BTreeSet<&str> = rejected.iter().filter_map(|j| j["snapshot"].as_str()).collect();
        let cover: Vec<SnapshotFile> = held.iter().filter(|x| !not.contains(x.id.to_hex().as_str())).cloned().collect();
        covering_index(s, scan, intact, &cover)
    };
    let e = match covered(rejected) {
        Err(e) if e.downcast_ref::<prune::Stop>().is_some_and(|x| x.class == "index-damaged") => e,
        r => return r,
    };
    let before = rejected.len();
    for x in held {
        let id = x.id.to_hex().to_string();
        if id == chosen || rejected.iter().any(|j| j["snapshot"].as_str() == Some(id.as_str())) {
            continue;
        }
        let one = cands.iter().find(|k| k.id == id).cloned().unwrap_or_else(|| Cand {
            tree: x.tree, parent: x.parent.map(|p| p.to_hex().to_string()), time: x.time.timestamp().as_second(), host: x.hostname.clone(),
            depth: depth.get(&id).copied().unwrap_or(1), has_children: false, generation: None, registered: false, id,
        });
        let v = judge(repo, &one, Verify::Index, intact, scan)?;
        if v.problem_count > 0 {
            out.say(format!("rejected {} (depth {}, from {}): {}", short(&one.id), one.depth, one.host, why(&v)));
            let mut j = cand_json(&one, Some(&v));
            j["reason"] = serde_json::json!("missing-data");
            rejected.push(j);
        }
    }
    if rejected.len() == before {
        return Err(e);
    }
    out.put("rejected", &*rejected);
    covered(rejected)
}

/// [`verified`] reading only `allow`'s index files (the intact set, for candidates).
/// A candidate's verdict, from the intact index files only (all their packs stored at their size), so an index file
/// naming a gone pack can't make a good snapshot fail and the order files are loaded in decides nothing. If it fails,
/// it is rejected only on proven missing data (see [`classify`], per blob from every index file's entries and the
/// packs' stats); otherwise the index is damaged and the repair stops, nothing written. The listing is read only to
/// report the problems (it names the packs). The list that would be published is verified again before anything is
/// written (reverify).
fn judge(repo: &Repository<rustic_core::OpenStatus>, c: &Cand, verify: Verify, intact: &[String], scan: &IndexScan)
         -> Result<rustic_core::SnapshotVerification> {
    prune::set_index_allow(Some(intact.iter().cloned().collect()));
    let vi = verified(repo, c, verify);
    prune::set_index_allow(None);
    let (vi, by) = (vi?, crate::refusal::refused_read());
    if vi.problem_count == 0 {
        return Ok(vi);
    }
    crate::trace(&format!("repair: {} fails through the intact files: {:?}", short(&c.id), vi.problems));
    match classify(&vi, scan) {
        Outcome::Missing => {}
        Outcome::Damaged(why) => return Err(prune::stop_err("index-damaged", format!("snapshot {} doesn't verify, but not \
            for missing data: {why}. Nothing was written and no older snapshot is chosen over it; a person should look", short(&c.id)))),
        Outcome::Indeterminate(why) => return Err(prune::stop_for("read-failed", &by, format!("snapshot {} couldn't be judged: \
            {why}. A read that fails says nothing about the data: nothing was written and nothing rejected. Run it again", short(&c.id)))),
    }
    // (missing data: rejected; its problems reported as the listing's read found them, which names the packs. A
    //  listing read that verifies, or fails to run, contradicts the verdict: stop)
    let mut v = match verified(repo, c, verify) {
        Ok(vl) if vl.problem_count > 0 => vl,
        Ok(_) => return Err(prune::stop_err("index-damaged", format!("snapshot {} shows missing data through the intact \
            index files but verifies through the listing: nothing was written and nothing rejected; a person should look", short(&c.id)))),
        Err(e) => return Err(prune::stop_for("read-failed", &e, format!("snapshot {} couldn't be read through the listing \
            ({e}): nothing was written and nothing rejected. Run it again", short(&c.id)))),
    };
    // (the verdict is the intact read's: never "verified" from the listing)
    v.problem_count = v.problem_count.max(1);
    Ok(v)
}

/// What a failed verify through the intact index files (where every pack is stored at its size) shows.
#[derive(Debug, PartialEq)]
enum Outcome {
    /// Proven missing data: each problem is a blob, tree or pack with no stored copy, or one whose only stored copy is
    /// corrupt (deterministic: a hash, length or parse check failed). Only this may be rejected (rolled back past).
    Missing,
    /// Something a problem names has an entry whose pack is stored at its size (a blob or tree), or a second stored copy
    /// (one that failed a check): the index is damaged, the data may be all there. Stop.
    Damaged(String),
    /// A read failed (the network, a timeout, permission), a problem isn't one of the known deterministic ones, or none
    /// is listed: nothing is proven. Stop.
    Indeterminate(String),
}

/// The verdict on a failed verify through the intact index files, per problem: never a rejection on a guess. Ids in
/// the problems are shortened (8 hex digits) and are only used to FIND entries, as a prefix of full ids: a collision
/// can only find a copy too many, which makes the verdict Damaged, never Missing.
fn classify(vi: &rustic_core::SnapshotVerification, scan: &IndexScan) -> Outcome {
    // (more problems than are listed: a lost pack of small files gives one for each. Those that are listed decide, since one blob
    //  that is stored nowhere is enough for the snapshot to lack data)
    if vi.problems.is_empty() {
        return Outcome::Indeterminate(format!("{} problems, and none is listed", vi.problem_count));
    }
    // (an index file the verify couldn't read may hold what it reported missing)
    if let Some(f) = vi.unreadable_index_files.first() {
        return Outcome::Indeterminate(format!("an index file couldn't be read during the verify ({f})"));
    }
    // (stored copies: entries, in any index file, putting an id with this prefix in a pack stored at its size)
    let copies = |id: &str| -> usize {
        scan.files.iter().flat_map(|(_, packs)| packs.iter())
            .filter(|p| scan.stored.get(&p.id) == Some(&p.size) && p.blobs.iter().any(|b| b.starts_with(id)))
            .count()
    };
    // (whether the blobs of the pack(s) the prefix names have at least `need` stored copies (in packs stored at their
    //  size, any id, prefix-sharers included: nothing is excluded by prefix). A pack gone or resized isn't stored at its
    //  size, so one stored copy is another pack's (need 1); a pack whose content check failed is itself stored, so
    //  another copy means two (need 2))
    let elsewhere = |pack: &str, need: usize| -> bool {
        scan.files.iter().flat_map(|(_, packs)| packs.iter()).filter(|p| p.id.starts_with(pack))
            .flat_map(|p| p.blobs.iter())
            .any(|b| scan.files.iter().flat_map(|(_, packs)| packs.iter())
                .filter(|q| scan.stored.get(&q.id) == Some(&q.size) && q.blobs.contains(b)).count() >= need)
    };
    let hex = |w: &str| w.len() >= 8 && w.len() <= 64 && w.bytes().all(|b| b.is_ascii_hexdigit());
    // (ids read only from the anchored forms the verify writes: "tree <id> (<path>) ...", "pack <id> ...", and
    //  "file <path> blob <id> is not in the index" (the path may hold anything, so the id is the word right before the
    //  suffix, after " blob "). Anything else is indeterminate)
    let lead = |p: &str, kind: &str| -> Option<String> {
        let rest = p.strip_prefix(kind)?.strip_prefix(' ')?;
        let id = rest.split(' ').next()?;
        hex(id).then(|| id.to_string())
    };
    const MISSING_BLOB: &str = " is not in the index";
    for p in &vi.problems {
        // (a read that failed, first: a path may hold any text, so a line with this anywhere is never proof; a crafted
        //  name can only make the verdict stop)
        if p.contains(") can't be read: ") || p.to_lowercase().contains("error reading pack") {
            return Outcome::Indeterminate(p.clone());
        }
        let tree = lead(p, "tree");
        // (a tree line's kind: the text after its LAST ") ", the path being "(<path>)" with anything in it)
        let tree_tail = tree.as_ref().and_then(|_| p.rsplit_once(") ")).map(|(_, t)| t);
        let pack = lead(p, "pack");
        let blob = p.strip_prefix("file ").and_then(|r| r.strip_suffix(MISSING_BLOB))
            .and_then(|r| r.rsplit_once(" blob ")).map(|(_, id)| id).filter(|id| hex(id)).map(str::to_string);
        let verdict = if let Some(id) = tree.as_ref().filter(|_| tree_tail == Some("is not in the index")).or(blob.as_ref()) {
            // (not indexed through the intact files: missing unless a stored copy is indexed elsewhere)
            (copies(id) >= 1).then(|| format!("{} has an entry whose pack is stored at its size ({p})", short(id)))
        } else if let Some(id) = tree.as_ref().filter(|_| tree_tail == Some("doesn't match its id")
            || tree_tail.is_some_and(|t| t.starts_with("doesn't parse: ") && !t["doesn't parse: ".len()..].contains(") "))) {
            // (a corrupt tree: missing unless a second stored copy exists)
            (copies(id) >= 2).then(|| format!("{} has another stored copy ({p})", short(id)))
        } else if let Some(id) = pack.as_ref().filter(|_| p.ends_with(" is missing") || p.contains(" bytes; the index says ")) {
            // (a pack gone or resized: missing unless its blobs are stored elsewhere)
            elsewhere(id, 1).then(|| format!("pack {}'s blobs are stored elsewhere ({p})", short(id)))
        // (the fork's structural forms (rustic_core 8efdf90, commands/check.rs:960-979): "file {} has no content list",
        //  "file {} blob {i} has a null id", "directory {} has no subtree", "directory {} has a null subtree". Each
        //  ends in a fixed text after the path, so each is matched by that suffix only)
        } else if p.starts_with("file ") && (p.ends_with(" has no content list") || p.ends_with(" has a null id"))
            || p.starts_with("directory ") && (p.ends_with(" has no subtree") || p.ends_with(" has a null subtree")) {
            // (a malformed tree node: structural, deterministic)
            None
        } else if let Some(id) = after_pack(p).filter(|_| { let l = p.to_lowercase(); l.contains("hash") || l.contains("length") || l.starts_with("error checking pack") }) {
            // (a pack's content check failed: missing unless its blobs are stored elsewhere)
            elsewhere(&id, 2).then(|| format!("pack {}'s blobs are stored elsewhere ({p})", short(&id)))
        } else {
            // (a read that failed, or anything not known to be deterministic)
            return Outcome::Indeterminate(p.clone());
        };
        if let Some(why) = verdict {
            return Outcome::Damaged(why);
        }
    }
    Outcome::Missing
}

/// The pack id in a content-check message ("error checking pack <id> : ...", "pack <id>: blob ... hash ..."), if any.
fn after_pack(p: &str) -> Option<String> {
    let rest = p.strip_prefix("error checking pack ").or_else(|| p.strip_prefix("pack "))?;
    let id = rest.split(|c: char| c == ' ' || c == ':' || c == ',').next()?;
    (id.len() >= 8 && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_hexdigit())).then(|| id.to_string())
}

/// One pack an index file names: its id, the size it gives, and the blobs it holds there.
#[derive(Clone, Debug)]
struct IndexedPack {
    id: String,
    size: u64,
    blobs: Vec<String>,
}

/// The choice [`covering_index`] makes, from what it read: of `files` (each index file's id and packs), those that hold
/// a `needed` blob and whose packs are all `stored` at the size they give; every other file is left out. A needed blob
/// none of the chosen holds refuses ("index-damaged"): that includes one held only by a file naming a missing pack,
/// which is never published. (the chosen, sorted; the left out)
fn select_covering(needed: &std::collections::HashSet<String>, files: Vec<(String, Vec<IndexedPack>)>,
                   stored: &BTreeMap<String, u64>) -> Result<(Vec<String>, Vec<String>)> {
    let mut covered: std::collections::HashSet<String> = std::collections::HashSet::new();
    let (mut kept, mut left_out) = (vec![], vec![]);
    for (id, packs) in files {
        let intact = packs.iter().all(|p| stored.get(&p.id) == Some(&p.size));
        let holds: Vec<String> = packs.iter().flat_map(|p| p.blobs.iter().cloned()).filter(|b| needed.contains(b)).collect();
        if intact && !holds.is_empty() {
            covered.extend(holds);
            kept.push(id);
        } else {
            left_out.push(id);
        }
    }
    if let Some(b) = needed.iter().find(|b| !covered.contains(*b)) {
        return Err(prune::stop_err("index-damaged", format!("blob {} that a snapshot needs is in no index file whose packs \
            are all stored; nothing was written. A person should look (`sb-cloud repair-head` lists what fails)", short(b))));
    }
    kept.sort();
    Ok((kept, left_out))
}

pub(crate) fn repair_head(s: &Session, apply: bool, verify: Verify, pick: Option<&str>, expect: Option<&str>,
                          expect_cover: Option<&str>, out: &mut Out) -> Result<i32> {
    writable()?;
    // (--apply reports "applied" on every exit, a refusal's included: false until HEAD is written)
    if apply {
        out.put("applied", false);
    }
    // (--apply: the volume's lease first, before HEAD is read, so no forget, prune or squash runs until HEAD is written;
    //  a credential that can't take it (a VM's) is refused, nothing done)
    let lease = if apply { Some(prune::RepairLease::take(s.c, &s.op)?) } else { None };
    let raw = read_raw_head(&s.op)?;
    // (HEAD's exact stored version, or "absent": what a hub reviews, then binds --apply to with --expect-head)
    let validator = match &raw {
        RawHead::Missing => "absent".to_string(),
        RawHead::Broken { etag, .. } | RawHead::Parsed { etag, .. } => etag.clone(),
    };
    out.put("head_validator", &validator);
    if apply {
        match expect {
            Some(v) if v != validator => {
                out.put("applied", false);
                out.put("error", "head_changed");
                out.put("stale_reason", crate::StaleReason::Moved);
                crate::say_err(&format!("sb-cloud: HEAD isn't the version --expect-head gives (it changed since it was reviewed); nothing was written"));
                return Ok(3);
            }
            Some(_) => {}
            None => crate::say_err(&format!("sb-cloud: warning: --apply without --expect-head; a hub should pass the head_validator of \
                               the dry run it reviewed")),
        }
    }
    // (a forgotten snapshot is never a candidate: HEAD is never re-pointed at history that was removed, #1082)
    let forgotten = s.forgotten()?.clone();
    // (everything from the volume: no local cache, and every index file listed, not HEAD's list)
    let repo = s.c.open_uncached()?;
    out.put("verify", verify.name());

    // (every snapshot: all at once, else one by one, so one that can't be read is reported, not fatal)
    let ids: Vec<String> = repo.list::<rustic_core::repofile::SnapshotId>().map_err(|e| said!(e, "listing snapshots: {e}"))?
        .map(|i| i.to_hex().to_string()).collect();
    let (mut unreadable, mut unread_by) = (vec![], vec![]);
    let snaps: Vec<SnapshotFile> = match repo.get_all_snapshots() {
        Ok(v) => v,
        Err(_) => ids.iter().filter_map(|id| match repo.get_snapshots(&[id.as_str()]) {
            Ok(mut v) => v.pop(),
            Err(e) => { unreadable.push(serde_json::json!({"snapshot": id, "error": e.to_string()})); unread_by.push(e.by()); None }
        }).collect(),
    };
    for u in &unreadable {
        out.say(format!("snapshot {} can't be read: {}", short(u["snapshot"].as_str().unwrap_or("")), u["error"].as_str().unwrap_or("")));
    }
    out.put("unreadable_snapshots", &unreadable);
    // (a snapshot file that can't be read may be the newest: no candidate is judged against what can't be seen, and
    //  its index files would drop out of the list. A forgotten one is history removed: no matter)
    let unseen: Vec<_> = unreadable.iter().filter_map(|u| u["snapshot"].as_str()).zip(&unread_by).filter(|(id, _)| !forgotten.contains(id)).collect();
    // (one that the storage refused first: that is what a person can do something about)
    if let Some((u, by)) = unseen.iter().find(|(_, by)| by.is_some()).or(unseen.first()) {
        out.put("applied", false);
        return Err(prune::stop_for("read-failed", *by, format!("snapshot file {} can't be read, so whether it is newer than \
            the snapshot a repair would choose can't be known: nothing was written and nothing rejected. Run it again; a \
            file that never reads is for a person to look at", short(u))));
    }
    // (an older client's push that couldn't read some files failed without moving HEAD, but stored its snapshot (#1082),
    //  with those files missing: it was never committed, and choosing it would delete them for everyone. Such a
    //  snapshot is no candidate, and it doesn't count as anyone's parent: the snapshot it was taken on top of is still
    //  a head)
    // (depth comes from every snapshot, these included: a commit made on top of one still has its place in history, so
    //  skipping it must not reset its descendants' depth, #1094 Codex)
    let all_parents: BTreeMap<String, Option<String>> = snaps.iter().map(|x| (x.id.to_hex().to_string(), x.parent.map(|p| p.to_hex().to_string()))).collect();
    let depth = depths(&all_parents, &forgotten.depths());
    let (snaps, incomplete): (Vec<SnapshotFile>, Vec<SnapshotFile>) = snaps.into_iter().partition(|x| !crate::incomplete(x));
    for x in &incomplete {
        out.say(format!("snapshot {} is from a push that failed (files it couldn't read are missing): not a candidate", short(&x.id.to_hex())));
    }
    out.put("incomplete_snapshots", incomplete.iter().map(|x| x.id.to_hex().to_string()).collect::<Vec<_>>());
    // (a sub-path folder's own backup: only its part of the volume, grafted into the version its push made. Never HEAD)
    let (parts, snaps): (Vec<SnapshotFile>, Vec<SnapshotFile>) = snaps.into_iter().partition(|x| x.tags.contains("part"));
    if !parts.is_empty() {
        out.say(format!("{} snapshot(s) are sub-path folders' own backups, with only that part of the volume: not candidates", parts.len()));
    }
    out.put("part_snapshots", parts.len());
    let mut records = recorded(&s.op).map_err(|e| {
        out.put("applied", false);
        prune::stop_for("read-failed", &e, format!("what the records say of HEAD couldn't all be read, and the choice goes by it: {e:#}. Nothing was \
            written and nothing rejected"))
    })?;
    match &raw {
        RawHead::Parsed { head, .. } => {
            records.add(&head.snapshot, head.generation);
            records.now = Some((head.snapshot.clone(), head.generation));
        }
        RawHead::Broken { generation, .. } => records.head = *generation,
        RawHead::Missing => {}
    }
    records.removed = forgotten.ids();
    let all_parents = bridged(all_parents, &forgotten.chain, &records.removed);
    let parents: BTreeMap<String, Option<String>> = snaps.iter().map(|x| (x.id.to_hex().to_string(), x.parent.map(|p| p.to_hex().to_string()))).collect();
    let with_children: BTreeSet<String> = parents.values().flatten().cloned().collect();
    let skipped: Vec<String> = snaps.iter().map(|x| x.id.to_hex().to_string()).filter(|id| forgotten.contains(id)).collect();
    if !skipped.is_empty() {
        out.say(format!("skipped: {} forgotten snapshot(s) (removed from history)", skipped.len()));
    }
    out.put("forgotten_skipped", skipped.len());
    // (a snapshot is chosen only once its root is read and shown to hold /volume: a push that found its folder empty
    //  makes a first snapshot without one, then the volume's real snapshot; on create-only storage the first is left,
    //  named by nothing (#1044 with #1093). One shown to hold none is skipped; one whose root can't be read (or every
    //  one, when the index can't be read) is unconfirmed: never chosen, so the check fails closed, #1172 Codex)
    // (the index files read once: candidates and the /volume check see only the intact ones)
    let scan = scan_index(s)?;
    let intact = intact_ids(&scan);
    let not_intact: Vec<&String> = scan.files.iter().map(|(id, _)| id).filter(|id| intact.binary_search(id).is_err()).collect();
    if !not_intact.is_empty() {
        out.say(format!("not read for candidates: {} index file(s) naming packs that are gone or another size", not_intact.len()));
    }
    out.put("index_not_intact", &not_intact);
    let mut no_volume = BTreeSet::new();
    let mut unconfirmed = BTreeSet::new();
    let mut root_by = BTreeMap::new();
    // (read through the intact index files only: a root they don't hold is unconfirmed, and that candidate's own
    //  verdict (judge) then says whether it is missing data or a damaged index)
    match s.c.open_uncached().and_then(|r| r.to_indexed_ids_from_ids(&intact).map_err(|e| said!(e, "{e}"))) {
        Ok(ix) => {
            for x in &snaps {
                let id = x.id.to_hex().to_string();
                match ix.get_tree(&x.tree) {
                    Ok(t) if t.nodes.iter().any(|n| n.is_dir() && *n.name() == *std::ffi::OsStr::new(&crate::VOL[1..])) => {}
                    Ok(_) => { no_volume.insert(id); }
                    Err(e) => {
                        root_by.insert(id.clone(), e.by());
                        unconfirmed.insert(id);
                    }
                }
            }
        }
        Err(e) => {
            out.say(format!("the index can't be read ({e}): no snapshot can be shown to hold /volume, so none is chosen"));
            unconfirmed.extend(snaps.iter().map(|x| x.id.to_hex().to_string()));
            root_by.extend(unconfirmed.iter().map(|id| (id.clone(), e.by())));
        }
    }
    for id in &no_volume {
        out.say(format!("skipped {}: it holds no /volume (a push's first try at an empty folder)", short(id)));
    }
    for id in &unconfirmed {
        out.say(format!("unconfirmed {}: its root can't be read to show it holds /volume; never chosen", short(id)));
    }
    // (what HEAD's list covers: every one but the incomplete)
    let held: Vec<SnapshotFile> = snaps.iter().chain(&parts).cloned().collect();
    out.put("skipped_no_volume", &no_volume);
    out.put("unconfirmed_volume", &unconfirmed);
    let mut cands: Vec<Cand> = snaps.iter().filter(|x| { let id = x.id.to_hex().to_string(); !forgotten.contains(&id) && !no_volume.contains(&id) }).map(|x| {
        let id = x.id.to_hex().to_string();
        Cand {
            tree: x.tree, parent: x.parent.map(|p| p.to_hex().to_string()), time: x.time.timestamp().as_second(),
            host: x.hostname.clone(), depth: depth.get(&id).copied().unwrap_or(1),
            has_children: with_children.contains(&id), generation: records.at.get(&id).copied(), registered: records.old.contains(&id), id,
        }
    }).collect();
    rank(&mut cands);
    // (of every snapshot, those that are no candidate included: a folder may have seen a HEAD at that generation)
    let max_depth = depth.values().copied().max().unwrap_or(0);

    // (HEAD as found)
    let (etag, old_generation, head_snapshot) = match &raw {
        RawHead::Missing => {
            out.say("HEAD: missing");
            out.put("head_found", serde_json::json!({"state": "missing"}));
            (None, None, None)
        }
        RawHead::Broken { etag, why, generation } => {
            out.say(format!("HEAD: can't be read ({why})"));
            out.put("head_found", serde_json::json!({"state": "unreadable", "reason": why, "generation": generation}));
            (Some(etag.clone()), *generation, None)
        }
        RawHead::Parsed { etag, head } => (Some(etag.clone()), Some(head.generation), Some(head.clone())),
    };
    // (later than HEAD's own, every recorded one and the depth of every snapshot: HEAD can have been put back by hand)
    let next_generation = || old_generation.unwrap_or(0).max(max_depth).max(records.last()).checked_add(1)
        .ok_or_else(|| anyhow!("HEAD's generation can't go higher"));
    let mut tried: BTreeMap<String, rustic_core::SnapshotVerification> = BTreeMap::new();
    if let Some(h) = &head_snapshot {
        // (what the verdict below was verified against: HEAD's own list, or (a HEAD with none) the listing, which no
        //  consumer may take for a listed verify)
        let src = if h.index_missing { "listing" } else { "list" };
        out.put("index_source", src);
        match cands.iter().find(|c| c.id == h.snapshot) {
            None if incomplete.iter().any(|x| x.id.to_hex().to_string() == h.snapshot) => {
                out.say(format!("HEAD: generation {}, names snapshot {}, from a push that failed (files it couldn't read are missing)", h.generation, short(&h.snapshot)));
                out.put("head_found", serde_json::json!({"state": "incomplete", "snapshot": h.snapshot, "generation": h.generation}));
                if h.index.is_empty() {
                    out.put("applied", false);
                    return Err(prune::stop_err("head-without-index-list", "HEAD names no index list (written by an older \
                        client) and a snapshot from a push that failed: it can't be migrated as it is, and no other \
                        snapshot is published over it automatically. Nothing was written; a person decides"));
                }
            }
            None => {
                out.say(format!("HEAD: generation {}, names snapshot {}, which isn't in the volume", h.generation, short(&h.snapshot)));
                out.put("head_found", serde_json::json!({"state": "absent-snapshot", "snapshot": h.snapshot, "generation": h.generation, "index_source": src}));
                if h.index.is_empty() {
                    out.put("applied", false);
                    return Err(prune::stop_err("head-without-index-list", "HEAD names no index list (written by an older \
                        client) and a snapshot the volume doesn't have: it can't be migrated as it is, and no other \
                        snapshot is published over it automatically. Nothing was written; a person decides"));
                }
            }
            Some(c) => {
                // (a HEAD with a list is verified against exactly that list: no other index file can stand in)
                // (an empty list too: exactly nothing is visible, and the snapshot can't verify against it)
                // (a HEAD with no list: as a candidate is, intact files first, then the listing)
                // (an index file HEAD's list names that isn't stored: HEAD is broken, whatever the rest says; a reader
                //  opening exactly that list fails)
                let absent: Vec<&String> = h.index.iter().filter(|i| !scan.files.iter().any(|(f, _)| f == *i)).collect();
                let v = if h.index_missing || h.index.is_empty() {
                    // (no usable list (missing, or empty): judged as a candidate is, through the intact files)
                    judge(&repo, c, verify, &intact, &scan)
                } else if !absent.is_empty() {
                    let mut v = rustic_core::SnapshotVerification::default();
                    v.problems = absent.iter().map(|i| format!("index file {} named by HEAD's list isn't stored", short(i))).collect();
                    v.problem_count = v.problems.len() as u64;
                    Ok(v)
                } else {
                    prune::set_index_allow(Some(h.index.iter().cloned().collect()));
                    let v = verified(&repo, c, verify);
                    prune::set_index_allow(None);
                    let by = crate::refusal::refused_read();
                    // (HEAD's own verify failing on a read that failed, or text not known to be deterministic, says
                    //  nothing about it: the repair stops before any other snapshot is considered. Unless the list names a
                    //  pack that is gone: reading that fails each time, and the version is judged below as every other is)
                    let gone = h.index.iter().any(|i| !intact.contains(i));
                    if let Ok(v) = &v {
                        if v.problem_count > 0 && !gone {
                            if let Outcome::Indeterminate(why) = classify(v, &scan) {
                                out.put("applied", false);
                                return Err(prune::stop_for("read-failed", &by, format!("HEAD's snapshot {} couldn't be judged: \
                                    {why}. Nothing was written and no other snapshot considered. Run it again", short(&c.id))));
                            }
                        }
                    }
                    v
                };
                let v = v?;
                // (a HEAD that verifies but names no index list (written by an older client) while the volume has
                //  index files: its list is written once, the same snapshot at the next generation, so pushes and
                //  prunes work from HEAD's list from then on; a prune refuses a volume until then)
                if v.problem_count == 0 && pick.is_none() && h.index.is_empty() {
                    let mut rejected = vec![];
                    let (index, dropped) = covering_or_rejected(s, &repo, &scan, &intact, &held, &cands, &depth, &c.id, &mut rejected, out)?;
                    if !dropped.is_empty() {
                        out.say(format!("left out of the list: {} index file(s) no snapshot needs, or naming packs that are gone or another size", dropped.len()));
                    }
                    out.put("index_dropped", &dropped);
                    if !index.is_empty() {
                        reverify(&repo, c, &index, if apply { Verify::Full } else { verify })?;
                        let hash = put_covering(out, &index);
                        if let Some(code) = plan_changed(out, apply, expect_cover, &hash) {
                            return Ok(code);
                        }
                        out.put("head_found", serde_json::json!({"state": "ok", "snapshot": h.snapshot, "generation": h.generation, "index_list": "missing", "index_source": src}));
                        // (the same version, but without the id of a --last-save push: whoever looks for that one finds none, and has to look at the version)
                        let new = Head { snapshot: h.snapshot.clone(), generation: next_generation()?, host: host(), time: now(), index, index_missing: false, last_save: None };
                        // (HEAD was put back to an earlier version: it stays there, and the later one is said)
                        if let Some((id, g)) = records.at.iter().filter(|(id, g)| **g > h.generation && **id != h.snapshot).max_by_key(|(_, g)| **g) {
                            out.say(format!("(a later version is recorded: {id}, generation {g}. HEAD stays at the one it names; if that is wrong, \
                                run repair-head --apply --snapshot {id} after this)"));
                            out.put("later_recorded", serde_json::json!({"snapshot": id, "generation": g}));
                        }
                        if !apply {
                            out.say(format!("HEAD: generation {}, snapshot {}, verifies, but names no index list: --apply writes it \
                                             (the same snapshot, generation {})", h.generation, short(&h.snapshot), new.generation));
                            out.put("would_set", &new);
                            out.put("applied", false);
                            return Ok(0);
                        }
                        // (on exactly the list-less HEAD read above: a writer that moved it meanwhile makes this exit 3,
                        //  with no retry from the listing)
                        if !move_head(s, &new, etag.as_deref(), lease.as_ref(), &records, &all_parents, expect.is_some(), out)? {
                            return Ok(3);
                        }
                        s.c.save_index_cache(&new.index);
                        out.say(format!("HEAD's index list written ({} index files; snapshot {}, generation {})", new.index.len(), short(&new.snapshot), new.generation));
                        out.put("applied", true);
                        out.put("head", &new);
                        return Ok(0);
                    }
                }
                // (a HEAD with no index list is migrated only as itself: the same snapshot, verified, with the list.
                //  Any other republish (it doesn't verify, or --snapshot chose another) would name a listing's
                //  files for a snapshot nobody reviewed against them: refused, a person decides)
                if h.index.is_empty() && (v.problem_count > 0 || pick.is_some()) {
                    let state = if v.problem_count == 0 { "ok" } else { "fails-verification" };
                    out.put("head_found", serde_json::json!({"state": state, "snapshot": h.snapshot, "generation": h.generation, "index_source": src}));
                    out.put("applied", false);
                    return Err(prune::stop_err("head-without-index-list", "HEAD has no usable index list (none, from an \
                        older client, or an empty one) and doesn't verify against it, or --snapshot names another: only \
                        migrating a HEAD as it is (the same snapshot, verified) is done automatically. Nothing was \
                        written; a person decides"));
                }
                if v.problem_count == 0 && pick.is_none() {
                    out.say(format!("HEAD: generation {}, snapshot {}, verifies ({} verify): nothing to repair", h.generation, short(&h.snapshot), verify.name()));
                    out.put("head_found", serde_json::json!({"state": "ok", "snapshot": h.snapshot, "generation": h.generation, "index_source": src}));
                    out.put("applied", false);
                    return Ok(0);
                }
                if v.problem_count == 0 {
                    out.say(format!("HEAD: generation {}, snapshot {}, verifies ({} verify)", h.generation, short(&h.snapshot), verify.name()));
                    out.put("head_found", serde_json::json!({"state": "ok", "snapshot": h.snapshot, "generation": h.generation, "index_source": src}));
                } else {
                    out.say(format!("HEAD: generation {}, snapshot {}, fails verification: {}", h.generation, short(&h.snapshot), why(&v)));
                    out.put("head_found", serde_json::json!({"state": "fails-verification", "snapshot": h.snapshot, "generation": h.generation, "problems": v.problems, "index_source": src}));
                }
                // (one that fails against HEAD's own list is judged below as every other is)
                if v.problem_count == 0 {
                    tried.insert(c.id.clone(), v);
                }
            }
        }
    }

    // (the choice: the version HEAD named last; else the first that verifies in the list a person chooses from. Those before it that fail are
    //  rejected, and those that fail beside it when a person has to choose. With --snapshot the same walk decides what is
    //  rejected (so the list is the one that the dry run reported), and the named snapshot is chosen)
    let mut rejected: Vec<serde_json::Value> = vec![];
    // (what a person chooses from, the newest first: empty when the choice is known to have been HEAD last, or is named)
    let mut choose: Vec<(Cand, rustic_core::SnapshotVerification, Verify)> = vec![];
    // (so many of each kind are checked and their files counted; the others are only named)
    const CHECKED: usize = 20;
    // (and so many are named, so that a long history doesn't make the output longer than a caller keeps)
    const MORE: usize = 100;
    let mut more: Vec<Cand> = vec![];
    let mut why_ask = String::new();
    let mut reject = |c: &Cand, v: &rustic_core::SnapshotVerification, out: &mut Out| {
        out.say(format!("rejected {} (depth {}, from {}): {}", short(&c.id), c.depth, c.host, why(v)));
        let mut j = cand_json(c, Some(v));
        j["reason"] = serde_json::json!("missing-data");
        if unconfirmed.contains(&c.id) {
            j["unconfirmed_volume"] = serde_json::json!(true);
        }
        rejected.push(j);
    };
    let mut first = |of: &[usize], tried: &mut BTreeMap<String, rustic_core::SnapshotVerification>, out: &mut Out| -> Result<Option<usize>> {
        for &i in of {
            let c = &cands[i];
            if !tried.contains_key(&c.id) {
                tried.insert(c.id.clone(), judge(&repo, c, verify, &intact, &scan)?);
            }
            let v = &tried[&c.id];
            if v.problem_count > 0 {
                reject(c, v, out);
                continue;
            }
            // (its root couldn't be read to show it holds /volume, and it verifies through the intact files anyway: that is
            //  no proof of missing data, so the repair stops, nothing written)
            if unconfirmed.contains(&c.id) {
                out.put("applied", false);
                return Err(prune::stop_for("read-failed", &root_by.remove(&c.id).flatten(), format!("snapshot {} verifies, but its \
                    root couldn't be read to show it holds /volume: no older snapshot is chosen over it, nothing was written and nothing rejected. \
                    Run it again", short(&c.id))));
            }
            return Ok(Some(i));
        }
        Ok(None)
    };
    let o = order(&cands, &all_parents, &records);
    let newer = first(&o.newer, &mut tried, out)?;
    let sure = if newer.is_none() { first(&o.sure, &mut tried, out)? } else { None };
    let rest = if newer.is_none() && sure.is_none() { first(&o.rest, &mut tried, out)? } else { None };
    // (one thing is done without a person: HEAD goes back to the version that it named last, when that is known, and verifies)
    let ask = match (&o.doubt, &o.last) {
        (Some(d), _) => Some(d.clone()),
        (None, Some(last)) if o.newer.is_empty() => sure.is_none_or(|i| cands[i].id != *last)
            .then(|| format!("the version that HEAD named last, {}, fails verification or lacks files", short(last))),
        _ => Some("nothing shows that HEAD named the newest snapshot. It can be a version made by an older sb-cloud, or a push that \
            was refused, stopped or lost the race for HEAD; it may lack files then".to_string()),
    };
    let at = newer.or(sure).or(rest);
    let mut chosen = at.map(|i| cands[i].clone());
    if let (Some(ask), Some(at)) = (ask, at) {
        why_ask = ask;
        // (beside it: the others that may be later or, without records, those at its depth; the version before, which is
        //  the recorded one or, without records, those that another was made from or a folder has, as any of them can be what
        //  HEAD named; and, when the records are in
        //  doubt, those before that one, the one a repair was about to take and the newest known one off that line.
        //  Checked by the index only, so that listing them doesn't read the volume again for each: --snapshot checks
        //  the one it is given as --verify says)
        let after = |of: &[usize]| of.iter().copied().skip_while(|i| *i != at).skip(1).collect::<Vec<_>>();
        let known = |i: &usize| cands[*i].has_children || cands[*i].in_records();
        let next = cands.iter().enumerate().filter(|(_, c)| records.next.iter().any(|n| n.0 == c.id)).map(|(i, _)| i).collect();
        let mut beside = if newer.is_some() { after(&o.newer) } else { after(&o.rest).into_iter().filter(|i| cands[*i].depth == cands[at].depth).collect() };
        if beside.len() > CHECKED {
            beside.sort_by_key(|i| !known(i));
        }
        let doubt = o.doubt.is_some();
        let lists: [(Vec<usize>, usize); 4] = [
            (beside, CHECKED),
            (if o.last.is_some() { o.sure.clone() } else { after(&o.rest).into_iter().filter(known).collect() }, if doubt || o.last.is_none() { CHECKED } else { 1 }),
            (if doubt { next } else { vec![] }, CHECKED),
            (if o.last.is_some() && (doubt || newer.is_none()) { o.rest.iter().copied().filter(known).collect() } else { vec![] }, 1),
        ];
        // (then none is left out unnamed: HEAD can have named one that nothing was made from)
        let mut failed: BTreeSet<String> = tried.iter().filter(|(_, v)| v.problem_count > 0).map(|(id, _)| id.clone()).collect();
        choose.push((cands[at].clone(), tried[&cands[at].id].clone(), verify));
        for (list, most) in lists {
            let mut n = 0;
            for c in list.into_iter().map(|i| &cands[i]) {
                if choose.iter().any(|x| x.0.id == c.id) {
                    continue;
                }
                if n == most {
                    if most == 1 {
                        break;
                    }
                    more.push(c.clone());
                    continue;
                }
                let (v, how) = match tried.get(&c.id) { Some(v) => (v.clone(), verify), None => (judge(&repo, c, Verify::Index, &intact, &scan)?, Verify::Index) };
                // (one that fails is rejected here too: the list for the version that a person names is made without it)
                if v.problem_count > 0 {
                    if failed.insert(c.id.clone()) {
                        reject(c, &v, out);
                    }
                } else if !unconfirmed.contains(&c.id) {
                    choose.push((c.clone(), v, how));
                    n += 1;
                }
            }
        }
        let mut seen: BTreeSet<String> = choose.iter().map(|x| x.0.id.clone()).chain(unconfirmed.iter().cloned()).chain(failed).collect();
        more.extend(cands.iter().cloned());
        more.retain(|c| seen.insert(c.id.clone()));
    }
    if let Some(p) = pick {
        // (the prefix is matched against every snapshot stored, also those that are no candidate (a failed push's, a
        //  forgotten one's), and every forgotten one: one it also names makes it ambiguous, and one that names only such
        //  a snapshot is refused, #1094 and #1292 Codex)
        let named = ids.iter().chain(forgotten.forgotten.iter().map(|t| &t.id)).filter(|id| id.starts_with(p)).collect::<BTreeSet<_>>().len();
        let matching: Vec<&Cand> = cands.iter().filter(|c| c.id.starts_with(p)).collect();
        let c = match (named, matching.as_slice()) {
            (1, [c]) => (*c).clone(),
            (1, []) if forgotten.forgotten.iter().any(|t| t.id.starts_with(p)) => bail!("snapshot {p} was removed from history (forgotten); HEAD can't be set to it"),
            (0, _) => bail!("no snapshot {p} in the volume"),
            (1, []) if parts.iter().any(|x| x.id.to_hex().to_string().starts_with(p)) => bail!("snapshot {p} is a sub-path folder's own \
                backup, with only that part of the volume: it can't be HEAD"),
            (1, []) if no_volume.iter().any(|id| id.starts_with(p)) => bail!("snapshot {p} holds no /volume: it can't be HEAD"),
            (1, []) => bail!("snapshot {p} is from a push that failed (files it couldn't read are missing from it): it can't be HEAD"),
            (n, _) => bail!("{p} names {n} snapshots; give more of the id"),
        };
        if unconfirmed.contains(&c.id) {
            bail!("snapshot {} can't be shown to hold /volume (its root can't be read): HEAD is left as it is", short(&c.id));
        }
        if let Some(j) = rejected.iter().find(|j| j["snapshot"].as_str() == Some(c.id.as_str())) {
            let why = j["problems"].to_string();
            out.put("rejected", &rejected);
            out.put("applied", false);
            bail!("snapshot {} fails verification ({} verify): {why}", short(&c.id), verify.name());
        }
        let v = match tried.remove(&c.id) {
            Some(v) if v.problem_count == 0 => v,
            _ => judge(&repo, &c, verify, &intact, &scan)?,
        };
        if v.problem_count > 0 {
            // (the earlier rejections kept, this one added with its reason)
            let mut j = cand_json(&c, Some(&v));
            j["reason"] = serde_json::json!("missing-data");
            rejected.push(j);
            out.put("rejected", &rejected);
            out.put("applied", false);
            bail!("snapshot {} fails verification ({} verify): {}", short(&c.id), verify.name(), why(&v));
        }
        tried.insert(c.id.clone(), v);
        chosen = Some(c);
        choose.clear();
    }
    out.put("rejected", &rejected);

    let Some(c) = chosen else {
        out.put("applied", false);
        bail!("no snapshot verifies ({} verify, {} tried): HEAD is left as it is", verify.name(), rejected.len());
    };
    if !choose.is_empty() {
        // (their trees through the local cache: it fetches each pack of trees once, where the uncached repository fetches
        //  each tree. The numbers only inform)
        let ix = s.c.open()?.to_indexed_ids_from_ids(&intact).map_err(|e| said!(e, "{e}"))?;
        // (each named in full, the newest first, so that one can be passed to --snapshot as it is)
        out.say(format!("a person has to choose: {why_ask}."));
        let mut list = vec![];
        for (o, v, how) in &choose {
            let mut j = cand_json(o, Some(v));
            let held = holds(&ix, o);
            let time = jiff::Timestamp::from_second(o.time).map(|t| t.to_string()).unwrap_or_default();
            out.say(format!("  {}  {time}  from {}  {}  ({})", o.id, o.host,
                match &held { Ok((n, b)) => format!("{n} file(s), {}", human(*b)), Err(e) => format!("its files can't be listed: {e}") },
                match o.generation {
                    Some(g) => format!("HEAD named it, generation {g}"),
                    None if o.registered => "a folder's record by an older sb-cloud has it".to_string(),
                    None if o.has_children => "other snapshots were made from it".to_string(),
                    None => "not known to have been HEAD".to_string(),
                }));
            j["checked"] = serde_json::json!(how.name());
            j["generation"] = serde_json::json!(o.generation);
            j["files"] = serde_json::json!(held.as_ref().ok().map(|h| h.0));
            j["bytes"] = serde_json::json!(held.as_ref().ok().map(|h| h.1));
            list.push(j);
        }
        if !more.is_empty() {
            out.say(format!("  and {} more, not checked: {}{}", more.len(), more.iter().take(MORE).map(|c| c.id.as_str()).collect::<Vec<_>>().join(", "),
                if more.len() > MORE { ", ..." } else { "" }));
        }
        out.put("choose_more_total", more.len());
        out.put("choose_more", more.iter().take(MORE).map(|c| cand_json(c, None)).collect::<Vec<_>>());
        let named = list.iter().filter_map(|j| j["snapshot"].as_str()).collect::<Vec<_>>().join(", ");
        out.put("choose_from", &list);
        out.put("ambiguous", &list[1..]);
        out.put("applied", false);
        bail!("the choice is ambiguous: {why_ask}. HEAD is left as it is; choose \
               one of {named} with `sb-cloud repair-head --apply --snapshot <id>` (without --apply it shows what that does)");
    }
    let generation = next_generation()?;
    // (the list covers every snapshot the volume holds but those this repair rejected (reported): HEAD goes back
    //  past them, and what only they need may be gone; everything else stays covered)
    let (index, dropped) = covering_or_rejected(s, &repo, &scan, &intact, &held, &cands, &depth, &c.id, &mut rejected, out)?;
    if !dropped.is_empty() {
        out.say(format!("left out of the list: {} index file(s) no snapshot needs, or naming packs that are gone or another size", dropped.len()));
    }
    out.put("index_dropped", &dropped);
    let new = Head { snapshot: c.id.clone(), generation, host: host(), time: now(), index, index_missing: false, last_save: None };
    let v = &tried[&c.id];
    out.say(format!("chosen: {} (depth {}, from {}, t={}): verifies ({} verify: {} trees, {} packs, {})",
        short(&c.id), c.depth, c.host, c.time, verify.name(), v.trees, v.packs, human(v.pack_bytes)));
    out.put("chosen", cand_json(&c, Some(v)));
    // (the verdict a plan is reviewed on, dry run or not: the chosen candidate verified in full against exactly the
    //  validated covering set, the set --apply would publish; reported with its hash, so
    //  an --apply can be checked against the dry run it follows)
    reverify(&repo, &c, &new.index, if apply { Verify::Full } else { verify })?;
    let hash = put_covering(out, &new.index);
    if let Some(code) = plan_changed(out, apply, expect_cover, &hash) {
        return Ok(code);
    }
    if !apply {
        out.say(format!("dry run: --apply would set HEAD to {} (generation {})", short(&c.id), generation));
        out.put("would_set", &new);
        out.put("applied", false);
        return Ok(0);
    }
    // (the id HEAD will name is the snapshot file's own: a HEAD naming anything else would be a new HEAD problem)
    if !snapshot_exists(s, &new.snapshot)? {
        bail!("snapshot {} isn't in the volume as named; HEAD is left as it is", short(&new.snapshot));
    }
    if !move_head(s, &new, etag.as_deref(), lease.as_ref(), &records, &all_parents, expect.is_some(), out)? {
        return Ok(3);
    }
    s.c.save_index_cache(&new.index);
    out.say(format!("HEAD set to {} (generation {})", short(&c.id), generation));
    out.put("applied", true);
    out.put("head", &new);
    Ok(0)
}

/// Moves HEAD to `new`, by CAS on `etag`, and records it: before (so that one stopped in between isn't undone by the next
/// repair, which then asks) and after. False: HEAD had changed, or its lease is lost (an error); nothing was written.
#[allow(clippy::too_many_arguments)]
fn move_head(s: &Session, new: &Head, etag: Option<&str>, lease: Option<&prune::RepairLease>, records: &Recorded,
             all_parents: &BTreeMap<String, Option<String>>, expected: bool, out: &mut Out) -> Result<bool> {
    // (what this leaves aside: what was made from the chosen one or from one that is gone, older clients' bases beside it, and
    //  records that can't be read)
    let on: BTreeSet<String> = line(all_parents, &new.snapshot).into_iter().collect();
    let made_from_it = all_parents.iter().filter(|(_, p)| p.as_ref() == Some(&new.snapshot)).map(|(id, _)| id);
    let passed: BTreeSet<String> = records.passed.iter().chain(made_from_it).chain(&records.old).chain(records.unread.iter().map(|x| &x.1))
        .map(String::as_str).chain(cut_off(all_parents, &new.snapshot, &records.removed)).filter(|id| !on.contains(*id)).map(str::to_string).collect();
    // (said before HEAD moves: a repair that goes back to an earlier version and stops before it records that would be undone
    //  by the next one)
    //  (told apart from another run's of the same repair: the one that loses the race takes back its own only)
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |t| t.subsec_nanos());
    let next = serde_json::json!({"snapshot": new.snapshot, "generation": new.generation, "by": format!("{}.{}.{}.{nanos}", new.host, std::process::id(), new.time)});
    let intent = edit_record(&s.op, |old| {
        let mut v = if old.is_object() { old.clone() } else {
            serde_json::json!({"snapshot": null, "generation": null, "host": new.host, "time": new.time, "repair": false, "passed_over": []})
        };
        let mut all = v["next"].as_array().cloned().unwrap_or_default();
        if !all.contains(&next) {
            all.push(next.clone());
        }
        v["next"] = all.into();
        Some(v)
    });
    // (where the storage refuses LAST_EDIT, the repair has a record of its own in bases/)
    let mut b = [0u8; 16];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom")?, &mut b)?;
    let key = format!("bases/{}.json", b.iter().map(|x| format!("{x:02x}")).collect::<String>());
    let beside = match intent {
        Ok(()) => false,
        Err(e) if e.is::<Refused>() => {
            out.say(format!("(LAST_EDIT couldn't be written, so the repair is recorded in bases/: {})", redact::scrub(&format!("{e:#}"))));
            record_beside(&s.op, &key, new, false, &[&next], &passed).context("no record of the repair could be written; HEAD is left as it is")?;
            true
        }
        Err(e) => return Err(e.context("LAST_EDIT couldn't be written; HEAD is left as it is")),
    };
    // (HEAD wasn't moved by this run)
    let take_back = || {
        let _ = match beside {
            true => record_beside(&s.op, &key, new, false, &[], &passed),
            false => edit_record(&s.op, |old| {
                let mut v = old.clone();
                v["next"].as_array_mut()?.retain(|n| *n != next);
                Some(v)
            }),
        };
    };
    // (tests: everything decided, HEAD not yet written; a forget or another repair may try to run here)
    crate::test_pause("SBCLOUD_TEST_PAUSE_REPAIR_BEFORE_CAS");
    if let Some(l) = lease {
        l.renew().inspect_err(|_| take_back())?;
    }
    race_head(&s.op);
    // (the write is conditional on exactly the version read above, the one --expect-head matched: no retry)
    if !cas_head(&s.op, new, etag)? {
        take_back();
        out.put("applied", false);
        out.put("error", if expected { "head_changed" } else { "stale" });
        out.put("stale_reason", crate::StaleReason::Moved);
        crate::say_err(&format!("sb-cloud: HEAD changed while repair-head ran; nothing was written. Run it again."));
        return Ok(false);
    }
    #[cfg(feature = "test-index-hooks")]
    if beside {
        test_pause("SBCLOUD_TEST_PAUSE_BEFORE_RECORD");
    }
    // (also where LAST_EDIT could be created before HEAD moved, and can't be replaced now)
    let done = if beside { Ok(()) } else { record_edit(&s.op, new, Some(passed.iter().cloned().collect())) };
    let refused = done.as_ref().is_err_and(|e| e.is::<Refused>());
    let done = if beside || refused { record_beside(&s.op, &key, new, true, &[], &passed) } else { done };
    if let Err(e) = done {
        unrecorded(&e, out);
    }
    Ok(true)
}

/// A repair's record where the storage refuses `LAST_EDIT`: what that would say, in `bases/` (its `base` keeps the version, as a
/// folder's does). Written before HEAD moves (`next`), and again after it (`moved`) or once the repair lost the race.
fn record_beside(op: &opendal::Operator, key: &str, new: &Head, moved: bool, next: &[&serde_json::Value], passed: &BTreeSet<String>) -> Result<()> {
    let rec = serde_json::json!({"base": new.snapshot, "snapshot": moved.then_some(&new.snapshot), "generation": moved.then_some(new.generation),
        "host": new.host, "time": new.time, "repair": true, "passed_over": passed, "next": next});
    rt().block_on(async { op.write(key, serde_json::to_vec(&rec)?).await.map_err(|e| said!(e, "{key}: {e}")) })?;
    Ok(())
}

/// Test hook (hooks build only): `SBCLOUD_TEST_HOOK=repair-before-cas:FILE` writes FILE's bytes to HEAD just before
/// the repair's conditional write, as another writer moving HEAD meanwhile would (#1039).
#[cfg(feature = "test-index-hooks")]
fn race_head(op: &opendal::Operator) {
    let Ok(spec) = std::env::var("SBCLOUD_TEST_HOOK") else { return };
    let Some(f) = spec.strip_prefix("repair-before-cas:") else { return };
    if let Ok(b) = std::fs::read(f) {
        let _ = rt().block_on(op.write("HEAD", b));
    }
}
#[cfg(not(feature = "test-index-hooks"))]
fn race_head(_: &opendal::Operator) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(pairs: &[(&str, Option<&str>)]) -> BTreeMap<String, Option<String>> {
        pairs.iter().map(|(a, b)| (a.to_string(), b.map(str::to_string))).collect()
    }

    #[test]
    fn depth_is_the_position_in_history() {
        let d = depths(&p(&[("a", None), ("b", Some("a")), ("c", Some("b")), ("l", Some("b")), ("x", Some("gone"))]), &BTreeMap::new());
        assert_eq!((d["a"], d["b"], d["c"], d["l"]), (1, 2, 3, 3));
        assert_eq!(d["x"], 1, "a parent the volume doesn't have counts as depth 0");
        let d = depths(&p(&[("a", Some("b")), ("b", Some("a"))]), &BTreeMap::new());
        assert!(d["a"] <= 2 && d["b"] <= 2, "a loop is cut");
    }

    fn cand(id: &str, depth: u64, has_children: bool, registered: bool, time: i64) -> Cand {
        Cand { id: id.into(), tree: Default::default(), parent: None, time, host: String::new(), depth, has_children, generation: None, registered }
    }

    #[test]
    fn candidates_are_tried_deepest_then_heads_first_and_not_by_clock() {
        let mut c = vec![
            cand("old-but-late-clock", 2, true, true, 9_999),
            cand("loser", 3, false, false, 500),
            cand("winner", 3, false, true, 400),
            cand("deep", 4, false, false, 1),
        ];
        rank(&mut c);
        let ids: Vec<&str> = c.iter().map(|c| c.id.as_str()).collect();
        assert_eq!(ids, ["deep", "winner", "loser", "old-but-late-clock"]);
    }

    /// Snapshots as (id, parent), what is recorded as (id, generation), the last repair as (id, generation, passed over),
    /// older clients' bases, and what `order` makes of them: newer | sure | rest, and `?` when the records are in doubt.
    fn ordered(all: &[(&str, Option<&str>)], at: &[(&str, u64)], edit: Option<(&str, u64, &[&str])>, old: &[&str]) -> String {
        ordered_with(all, at, edit, old, Recorded::default())
    }

    fn ordered_with(all: &[(&str, Option<&str>)], at: &[(&str, u64)], edit: Option<(&str, u64, &[&str])>, old: &[&str], more: Recorded) -> String {
        let parents = p(all);
        let d = depths(&parents, &BTreeMap::new());
        let mut rec = Recorded { old: old.iter().map(|s| s.to_string()).collect(), ..more };
        for (id, g) in at {
            rec.add(id, *g);
        }
        if let Some((id, g, passed)) = edit {
            rec.add(id, g);
            rec.repair = Some((id.to_string(), g));
            rec.passed = passed.iter().map(|s| s.to_string()).collect();
        }
        if let Some((id, g)) = rec.now.clone() {
            rec.add(&id, g);
        }
        let mut c: Vec<Cand> = all.iter().map(|(id, _)| Cand {
            generation: rec.at.get(*id).copied(), ..cand(id, d[*id], parents.values().flatten().any(|x| x == id), rec.old.contains(*id), 0)
        }).collect();
        rank(&mut c);
        let o = order(&c, &parents, &rec);
        let ids = |v: &[usize]| v.iter().map(|i| c[*i].id.as_str()).collect::<String>();
        format!("{}|{}|{}{}", ids(&o.newer), ids(&o.sure), ids(&o.rest), if o.doubt.is_some() { "?" } else { "" })
    }

    #[test]
    fn the_highest_recorded_generation_comes_first_and_what_was_made_on_top_of_it_is_doubtful() {
        let abc = [("a", None), ("b", Some("a")), ("c", Some("b"))];
        let with = |more: &[(&'static str, Option<&'static str>)]| [&abc[..], more].concat();
        assert_eq!(ordered(&abc, &[("b", 2), ("c", 3)], None, &[]), "|cba|");
        // (a leftover on top of the last version, and one beside it)
        assert_eq!(ordered(&with(&[("x", Some("c")), ("y", Some("b"))]), &[("c", 3)], None, &[]), "x|cba|y");
        // (HEAD moved back to a, then an rm: deeper versions from before don't count, recorded or under one that is)
        assert_eq!(ordered(&with(&[("m", Some("a"))]), &[("c", 3), ("m", 5)], None, &[]), "|ma|cb");
        assert_eq!(ordered(&abc, &[("a", 4), ("c", 3)], None, &[]), "|a|cb");
        // (moved back with nothing recorded of the later ones: doubtful, unless that repair saw them)
        assert_eq!(ordered(&abc, &[("a", 4)], None, &[]), "cb|a|");
        assert_eq!(ordered(&abc, &[], Some(("a", 4, &["b"])), &[]), "|a|cb");
        assert_eq!(ordered(&with(&[("m", Some("a"))]), &[], Some(("a", 4, &["b"])), &[]), "m|a|cb");
        // (what it left aside stays aside once HEAD moved on, but what is made from the last version is never aside)
        // (an older client's folder has one made on what was left aside: it moved HEAD there, maybe)
        assert_eq!(ordered(&abc, &[], Some(("a", 4, &["b"])), &["c"]), "c|a|b");
        assert_eq!(ordered(&abc, &[], Some(("a", 4, &["b", "c"])), &["c"]), "|a|cb");
        assert_eq!(ordered(&abc, &[("a", 5), ("c", 3)], None, &["b"]), "|a|cb");
        assert_eq!(ordered(&with(&[("m", Some("a")), ("n", Some("m"))]), &[("m", 5)], Some(("a", 4, &["b"])), &[]), "n|ma|cb");
        assert_eq!(ordered(&abc, &[("b", 5)], Some(("a", 4, &["b"])), &[]), "c|ba|");
        // (two at one generation, one made from the other or not)
        assert_eq!(ordered(&with(&[("z", Some("a"))]), &[("b", 2), ("z", 2)], None, &[]).chars().last(), Some('?'));
        assert_eq!(ordered(&abc, &[("b", 5), ("c", 5)], None, &[]).chars().last(), Some('?'));
        // (a later version that is gone, right after the last one here too: an rm, say; or two of them; not an earlier one)
        assert_eq!(ordered(&abc, &[("c", 3), ("gone", 4)], None, &[]), "|cba|?");
        assert_eq!(ordered(&abc, &[("c", 3), ("gone", 4), ("gone2", 4)], None, &[]), "|cba|?");
        assert_eq!(ordered(&abc, &[("c", 3), ("gone", 3)], None, &[]), "|cba|?");
        assert_eq!(ordered(&abc, &[("c", 3), ("gone", 2)], None, &[]), "|cba|");
        // (what the last version was made from wasn't HEAD later: gone, an older client's base, or a file that can't be read)
        assert_eq!(ordered(&[("b", Some("gone")), ("c", Some("b"))], &[("c", 3)], None, &["gone"]), "|cb|");
        // (an older client's base that is gone)
        assert_eq!(ordered(&abc, &[("c", 3)], None, &["gone"]), "|cba|?");
        assert_eq!(ordered(&abc, &[], Some(("c", 3, &["gone"])), &["gone"]), "|cba|");
        // (an older client's base: on the line it says nothing new, off it it may be later)
        assert_eq!(ordered(&with(&[("y", Some("a"))]), &[("c", 3)], None, &["a", "y"]), "y|cba|");
        // (nothing recorded; a parent that is gone)
        assert_eq!(ordered(&abc, &[], None, &["c"]), "||cba");
        assert_eq!(ordered(&[("b", Some("gone"))], &[("b", 2)], None, &[]), "|b|");
        // (HEAD moved back to a; what was then left on c, a folder's merge that failed say, wasn't HEAD later)
        assert_eq!(ordered(&with(&[("x", Some("c"))]), &[("a", 4), ("c", 3)], None, &[]), "|a|xcb");
        assert_eq!(ordered(&with(&[("x", Some("c"))]), &[], Some(("a", 4, &["b"])), &[]), "|a|xcb");
        // (made from one that is gone: that one can have been made on top of the last version, not when its line ends there too)
        assert_eq!(ordered(&with(&[("y", Some("gone")), ("z", Some("y"))]), &[("c", 3)], None, &[]), "zy|cba|");
        assert_eq!(ordered(&with(&[("y", Some("gone"))]), &[("c", 3), ("y", 2)], None, &[]), "|cba|y");
        assert_eq!(ordered(&with(&[("y", Some("gone"))]), &[], Some(("c", 3, &["y"])), &[]), "|cba|y");
        assert_eq!(ordered(&[("b", Some("gone")), ("c", Some("b")), ("y", Some("gone"))], &[("c", 3)], None, &[]), "|cb|y");
        // (above the last version at any depth)
        assert_eq!(ordered(&with(&[("x", Some("c"))]), &[("b", 2)], None, &[]), "xc|ba|");
    }

    #[test]
    fn what_cannot_be_known_is_in_doubt_until_a_person_chose() {
        let abc = [("a", None), ("b", Some("a")), ("c", Some("b"))];
        let id = |s: &str, n| Some((s.to_string(), n));
        let doubt = |passed: &[&str], more: Recorded| ordered_with(&abc, &[], Some(("c", 3, passed)), &[], more).ends_with('?');
        assert!(!doubt(&[], Recorded::default()));
        // (a repair that may have moved HEAD: back, to the same one, or before the last record)
        let next = |s: &str, n| Recorded { next: vec![(s.to_string(), n)], ..Default::default() };
        assert!(doubt(&[], next("a", 4)) && !doubt(&[], next("c", 4)) && !doubt(&[], next("a", 3)));
        // (the HEAD found shows that it didn't)
        assert!(!doubt(&[], Recorded { now: id("c", 3), ..next("a", 4) }));
        // (the generation of a damaged HEAD)
        assert!(doubt(&[], Recorded { head: Some(4), ..Default::default() }));
        assert!(!doubt(&[], Recorded { head: Some(3), ..Default::default() }));
        // (it may have, and its version is gone: HEAD says so, or a folder recorded it)
        assert!(doubt(&[], Recorded { now: id("gone", 4), ..next("gone", 4) }));
        assert_eq!(ordered_with(&abc, &[("c", 3), ("gone", 4)], None, &[], next("gone", 4)), "|cba|?");
        assert_eq!(ordered_with(&abc, &[("c", 3)], None, &[], next("a", 2)), "|cba|");
        // (a HEAD with a generation below a recorded one, readable or not)
        assert!(doubt(&[], Recorded { now: id("b", 2), ..Default::default() }) && doubt(&[], Recorded { head: Some(2), ..Default::default() }));
        // (the version a repair went back to is gone: the last one here is what a person passed over)
        assert_eq!(ordered(&abc, &[("c", 3)], Some(("gone", 4, &["c"])), &[]), "|cba|?");
        // (the same in a volume with no records of what is in it)
        let none = |more: Recorded| ordered_with(&abc, &[], None, &["c"], more).ends_with('?');
        assert!(!none(Recorded::default()) && none(next("a", 4)));
        assert!(none(Recorded { now: id("gone", 7), ..Default::default() }) && none(Recorded { now: id("gone", 4), ..Default::default() }));
        assert!(none(Recorded { head: Some(4), ..Default::default() }) && !none(Recorded { head: Some(3), ..Default::default() }));
        // (records that can't be read)
        let unread = || Recorded { unread: vec![("bases/k.json".into(), "bases/k.json 1".into())], ..Default::default() };
        assert!(doubt(&[], unread()) && !doubt(&["bases/k.json 1"], unread()));
        // (that one was passed over, and it has something else in it now)
        assert!(doubt(&["bases/k.json 2"], unread()) && doubt(&["bases/k.json"], unread()));
        // (a HEAD that can be read says itself what was last: what is on top of its version wasn't. What can't be read is asked
        //  about here too)
        let floor = |g| Recorded { floor: Some(g), ..unread() };
        let now = |s: &str, n, more: Recorded| ordered_with(&abc, &[], None, &["c"], Recorded { now: id(s, n), ..more });
        assert_eq!(now("b", 2, Recorded::default()), "|ba|c");
        assert_eq!((now("b", 2, unread()).as_str(), now("b", 2, floor(2)).as_str()), ("c|ba|?", "c|ba|?"));
        assert!(now("gone", 3, Recorded::default()).ends_with('?'));
        // (a generation that can be read in a damaged record, left aside before or not)
        assert!(doubt(&["bases/k.json 1"], floor(4)) && !doubt(&["bases/k.json 1"], floor(3)));
        assert_eq!(Recorded { next: vec![("a".into(), 9)], head: Some(4), ..Default::default() }.last(), 9);
    }

    #[test]
    fn a_damaged_record_is_not_taken_for_a_whole_one_and_its_generation_holds() {
        let (a, b) = ("a".repeat(64), "b".repeat(64));
        let whole = serde_json::json!({"snapshot": a, "generation": 7, "host": "h", "time": 1, "repair": true, "passed_over": [b, "bases/k.json"],
            "next": [{"snapshot": b, "generation": 8, "by": "x"}]});
        let e = Edit::of(&whole).unwrap();
        assert_eq!((e.last, e.repair, e.passed.len(), e.next), (Some((a.clone(), 7)), true, 2, vec![(b.clone(), 8)]));
        // (a repair's, before it moves HEAD where no record was, and what is left when it took its entry back)
        let first = |next| serde_json::json!({"snapshot": null, "generation": null, "host": "h", "time": 1, "repair": false, "passed_over": [], "next": next});
        assert_eq!(Edit::of(&first(serde_json::json!([{"snapshot": b, "generation": 8}]))).unwrap().next.len(), 1);
        assert_eq!(Edit::of(&first(serde_json::json!([]))), Some(Edit { last: None, repair: false, passed: vec![], next: vec![] }));
        for part in ["snapshot", "generation", "host", "time", "repair", "passed_over", "next"] {
            for mut v in [first(serde_json::json!([])), whole.clone()] {
                v.as_object_mut().unwrap().remove(part);
                assert!(Edit::of(&v).is_none() && Edit::is(&v), "without {part}");
            }
        }
        for key in ["snapshot", "generation", "repair", "passed_over", "next"] {
            for bad in [None, Some(serde_json::json!(null)), Some(serde_json::json!("x")), Some(serde_json::json!([5])), Some(serde_json::json!(-1))] {
                let mut v = whole.clone();
                match &bad { None => { v.as_object_mut().unwrap().remove(key); } Some(x) => v[key] = x.clone() }
                assert_eq!(Edit::of(&v), None, "{key}: {bad:?}");
                let g = if matches!((key, &bad), ("next", _)) { 7 } else { 8 };
                assert_eq!(readable_generation(v.to_string().as_bytes()), Some(g), "{key}: {bad:?}");
            }
        }
        for key in ["snapshot", "generation"] {
            let mut v = whole.clone();
            v["next"][0].as_object_mut().unwrap().remove(key);
            assert_eq!(Edit::of(&v), None, "an entry of next without its {key}");
            assert_eq!(Edit::of(&first(v["next"].clone())), None, "the same, alone");
        }
        let id = |s: &str, g: u64| named(&serde_json::json!({"snapshot": s, "generation": g}));
        assert!(id(&a, GENERATIONS - 1).is_some() && GENERATIONS < HEAD_GENERATIONS && id(&a, GENERATIONS).is_none() && id(&a, u64::MAX).is_none());
        assert!(id(&"A".repeat(64), 1).is_none() && id(&a[1..], 1).is_none() && id(&format!("aaaaaaaé{}", &a[..55]), 1).is_none());
        for v in ["{}", "null", "[]", "5", r#"{"generation":9}"#] {
            assert_eq!(Edit::of(&serde_json::from_str(v).unwrap()), None, "{v}");
        }
        let g = |s: &str| readable_generation(s.as_bytes());
        assert_eq!((g(r#"{"generation":12,"host":"#), g(r#"{"generation" : 3, "x": {"generation":5}"#)), (Some(12), Some(5)));
        assert_eq!((g(r#"{"generation":"#), g(r#"{"generation":null}"#), g(r#"{"generation":99999999999999999999}"#), g("")), (None, None, None, None));
        assert_eq!(g(&format!(r#"{{"generation":{}}}"#, u64::MAX)), None, "one more than it has to be possible");
        // (a damaged one stays one, and its generation in it, whatever a repair adds to it and takes back)
        let mut null = whole.clone();
        null["next"] = serde_json::json!(null);
        for (b, g) in [(null.to_string(), Some(7)), (r#"{"next":{"generation":9}}"#.into(), Some(9)), ("{}".into(), None), (r#"{"snap"#.into(), None), (r#"{"generation":4,"#.into(), Some(4))] {
            let mut v = mark_damaged(b.as_bytes());
            v["next"] = serde_json::json!([]);
            assert_eq!((Edit::of(&v), readable_generation(v.to_string().as_bytes())), (None, g), "{b}");
            assert_eq!(mark_damaged(v.to_string().as_bytes()), v, "marked twice");
        }
        assert_eq!(mark_damaged(whole.to_string().as_bytes()), whole);
        // (a folder's isn't one)
        assert!(!Edit::is(&serde_json::json!({"base": a, "host": "h", "time": 1, "head": {"snapshot": a, "generation": 1}, "prefix": "d"})));
        let mut r = Recorded::default();
        r.damaged("LAST_EDIT".into(), br#"{"generation":9}"#);
        r.damaged("bases/k.json".into(), br#"{"head":{"generation":4}}"#);
        assert_eq!((r.last(), r.unread.len()), (9, 2));
        let mark = |b: &[u8]| { let mut r = Recorded::default(); r.damaged("k".into(), b); r.unread.remove(0).1 };
        assert!(mark(b"{") == mark(b"{") && mark(b"{") != mark(b"{}"));
    }

    /// 20,000 versions, one repaired back to every 100th: no time to speak of.
    #[test]
    fn a_long_history_is_put_in_order_quickly() {
        let id = |n: u64| format!("{n:064}");
        let parents: BTreeMap<String, Option<String>> = (1..=20_000).map(|n| (id(n), (n > 1).then(|| id(n - 1)))).collect();
        let mut rec = Recorded::default();
        for n in (100..=20_000).step_by(100) {
            rec.add(&id(n), n);
        }
        rec.add(&id(50), 20_001);
        let mut c: Vec<Cand> = (1..=20_000).map(|n| cand(&id(n), n, n < 20_000, false, 0)).collect();
        rank(&mut c);
        let t = std::time::Instant::now();
        let o = order(&c, &parents, &rec);
        assert_eq!((o.newer.len(), o.sure.len(), o.rest.len()), (0, 50, 19_950));
        assert!(t.elapsed().as_secs() < 10, "{:?}", t.elapsed());
    }

    #[test]
    fn a_line_goes_on_across_what_retention_removed() {
        let entry = |id: &str, depth, gap| retention::ChainEntry { id: id.into(), depth, gap };
        let removed = |ids: &[&str]| ids.iter().map(|s| s.to_string()).collect::<BTreeSet<String>>();
        // (a..f was the history; b, d and e were forgotten and deleted, y was left on d by a push that lost the race)
        let all = p(&[("a", None), ("c", Some("b")), ("f", Some("e")), ("y", Some("d"))]);
        let chain = [entry("f", 6, true), entry("c", 3, true), entry("a", 1, false)];
        let r = removed(&["b", "d", "e"]);
        let b = bridged(all.clone(), &chain, &r);
        assert_eq!((line(&b, "f"), b["y"].as_deref()), (["f", "c", "a"].map(String::from).to_vec(), Some("d")));
        let rec = |at: &str, g| { let mut r2 = Recorded { removed: r.clone(), ..Default::default() }; r2.add(at, g); r2 };
        assert_eq!(ordered_with(&b.iter().map(|(a, b)| (a.as_str(), b.as_deref())).collect::<Vec<_>>(), &[("f", 6)], None, &[], rec("f", 6)), "|fca|y");
        // (HEAD named f at the last forget, and only c is recorded: a person chooses)
        assert_eq!(ordered_with(&b.iter().map(|(a, b)| (a.as_str(), b.as_deref())).collect::<Vec<_>>(), &[("c", 3)], None, &[], rec("c", 3)), "f|ca|y");
        // (one whose parent is gone, and not by a forget, is still asked about)
        assert_eq!(cut_off(&b, "f", &removed(&["b", "e"])), ["y"]);
        // (forgotten and not deleted yet: passed by as well; an entry that is gone, or forgotten since, is no one's parent)
        let all = p(&[("a", None), ("b", Some("a")), ("c", Some("b")), ("d", Some("c"))]);
        let chain = [entry("d", 4, false), entry("c", 3, false), entry("b", 2, false), entry("x", 1, false), entry("a", 1, false)];
        assert_eq!(line(&bridged(all.clone(), &chain, &removed(&["b", "c"])), "d"), ["d", "a"]);
        assert_eq!(bridged(all.clone(), &chain, &removed(&[])), all, "nothing removed, nothing changed");
        // (removed, with no older one kept: it stays the parent that is gone)
        assert_eq!(bridged(p(&[("c", Some("b"))]), &[entry("c", 3, true)], &removed(&["b"]))["c"].as_deref(), Some("b"));
    }

    #[test]
    fn depth_goes_on_from_what_forget_recorded_across_removed_history() {
        // (k's parent was forgotten and deleted; forget recorded k at depth 40: its children rank above an orphan of
        //  depth 3, as before the deletion)
        let known: BTreeMap<String, u64> = [("k".to_string(), 40)].into();
        let d = depths(&p(&[("k", Some("deleted")), ("h", Some("k")), ("o1", None), ("o2", Some("o1")), ("o3", Some("o2"))]), &known);
        assert_eq!((d["k"], d["h"], d["o3"]), (40, 41, 3));
    }

    fn ipk(id: &str, size: u64, blobs: &[&str]) -> IndexedPack {
        IndexedPack { id: id.into(), size, blobs: blobs.iter().map(|b| b.to_string()).collect() }
    }

    #[test]
    fn the_final_verify_fails_closed_on_an_unreadable_index_file_even_with_no_problems() {
        let c = Cand { id: "c".repeat(64), tree: Default::default(), parent: None, time: 0, host: String::new(), depth: 1,
                       has_children: false, generation: None, registered: false };
        let class = |r: Result<()>| r.err().and_then(|e| e.downcast_ref::<prune::Stop>().map(|s| s.class));
        let ok = rustic_core::SnapshotVerification::default();
        assert!(reverify_verdict(&ok, None, &c).is_ok());
        let mut unreadable = ok.clone();
        unreadable.unreadable_index_files = vec!["index file x: read failed".into()];
        assert_eq!(class(reverify_verdict(&unreadable, None, &c)), Some("read-failed"));
        let mut failed_read = ok.clone();
        failed_read.problems = vec!["pack 1234abcd (/volume/x) can't be read: timeout".into()];
        failed_read.problem_count = 1;
        assert_eq!(class(reverify_verdict(&failed_read, None, &c)), Some("read-failed"));
        let mut missing = ok.clone();
        missing.problems = vec!["blob 1234abcd is not in the index".into()];
        missing.problem_count = 1;
        assert_eq!(class(reverify_verdict(&missing, None, &c)), Some("index-damaged"));
    }

    #[test]
    fn a_rejection_needs_missing_data_in_whatever_order_the_index_files_come() {
        let b = "b".repeat(64);
        let mut vi = rustic_core::SnapshotVerification::default();
        vi.problems = vec![format!("file /volume/f blob {} is not in the index", &b[..8])];
        vi.problem_count = 1;
        // (a mixed file: b's pack stored, another pack gone; an orphan maps b to a gone pack)
        let mixed = ("m".to_string(), vec![ipk("p1", 10, &[&b]), ipk("p2", 20, &[])]);
        let orphan = ("o".to_string(), vec![ipk("p3", 30, &[&b])]);
        let stored: BTreeMap<String, u64> = [("p1".to_string(), 10)].into_iter().collect();
        for files in [vec![mixed.clone(), orphan.clone()], vec![orphan.clone(), mixed.clone()]] {
            let scan = IndexScan { files, stored: stored.clone() };
            assert!(matches!(classify(&vi, &scan), Outcome::Damaged(_)), "b is stored: index damage, never a rejection");
        }
        // (b only in gone packs, or in a pack of another size: missing data, in either order)
        let resized: BTreeMap<String, u64> = [("p1".to_string(), 11)].into_iter().collect();
        for files in [vec![mixed.clone(), orphan.clone()], vec![orphan.clone(), mixed.clone()]] {
            let scan = IndexScan { files: files.clone(), stored: resized.clone() };
            assert_eq!(classify(&vi, &scan), Outcome::Missing, "no stored copy: missing data");
            let scan = IndexScan { files, stored: BTreeMap::new() };
            assert_eq!(classify(&vi, &scan), Outcome::Missing);
        }
        // (a root tree likewise: an unreadable root with a stored copy is index damage)
        let mut root = rustic_core::SnapshotVerification::default();
        root.problems = vec![format!("tree {} (/) is not in the index", &b[..8])];
        root.problem_count = 1;
        for files in [vec![mixed.clone(), orphan.clone()], vec![orphan.clone(), mixed.clone()]] {
            let scan = IndexScan { files, stored: stored.clone() };
            assert!(matches!(classify(&root, &scan), Outcome::Damaged(_)));
        }
        // (more problems than are listed: those that are decide, and nothing is proven without one)
        let mut many = vi.clone();
        many.problem_count = 60;
        let gone = IndexScan { files: vec![mixed.clone(), orphan.clone()], stored: BTreeMap::new() };
        assert_eq!(classify(&many, &gone), Outcome::Missing);
        assert!(matches!(classify(&many, &IndexScan { files: vec![mixed, orphan], stored }), Outcome::Damaged(_)));
        many.problems.clear();
        assert!(matches!(classify(&many, &gone), Outcome::Indeterminate(_)));
        // (a prefix collision: two full ids share the problem's 8 digits, one stored, one gone: damaged, never missing)
        let (b1, b2) = (format!("{}{}", &b[..8], "1".repeat(56)), format!("{}{}", &b[..8], "2".repeat(56)));
        let files = vec![("x".to_string(), vec![ipk("q1", 5, &[&b1])]), ("y".to_string(), vec![ipk("q2", 6, &[&b2])])];
        let one: BTreeMap<String, u64> = [("q1".to_string(), 5)].into_iter().collect();
        assert!(matches!(classify(&vi, &IndexScan { files, stored: one }), Outcome::Damaged(_)));
        // (a read that failed is never proof)
        let mut rf = rustic_core::SnapshotVerification::default();
        rf.problems = vec![format!("tree {} (/) can't be read: injected read failure", &b[..8])];
        rf.problem_count = 1;
        assert!(matches!(classify(&rf, &IndexScan { files: vec![], stored: BTreeMap::new() }), Outcome::Indeterminate(_)));
        // (a path holding " blob <id> " is never taken for the id: the word before the anchored suffix is)
        let mut trick = rustic_core::SnapshotVerification::default();
        trick.problems = vec![format!("file /volume/a blob {} b blob {} is not in the index", &b1[..8], "ffffffff")];
        trick.problem_count = 1;
        let files = vec![("x".to_string(), vec![ipk("q1", 5, &[&b1])])];
        let one: BTreeMap<String, u64> = [("q1".to_string(), 5)].into_iter().collect();
        assert_eq!(classify(&trick, &IndexScan { files, stored: one }), Outcome::Missing);
        // (an index file the verify couldn't read: indeterminate)
        let mut ui = vi.clone();
        ui.unreadable_index_files = vec!["index file x: read failed".into()];
        assert!(matches!(classify(&ui, &IndexScan { files: vec![], stored: BTreeMap::new() }), Outcome::Indeterminate(_)));
        // (unfamiliar text: indeterminate)
        let mut odd = vi.clone();
        odd.problems = vec!["something new".into()];
        assert!(matches!(classify(&odd, &IndexScan { files: vec![], stored: BTreeMap::new() }), Outcome::Indeterminate(_)));
        // (a pack gone, another pack sharing its 8-digit prefix stored and holding the blob: damaged, never missing)
        let (pg, ps) = (format!("{}{}", "abcdef01", "0".repeat(56)), format!("{}{}", "abcdef01", "1".repeat(56)));
        let mut gone = rustic_core::SnapshotVerification::default();
        gone.problems = vec!["pack abcdef01 is missing".into()];
        gone.problem_count = 1;
        let files = vec![("g".to_string(), vec![ipk(&pg, 7, &[&b])]), ("s".to_string(), vec![ipk(&ps, 8, &[&b])])];
        let st: BTreeMap<String, u64> = [(ps.clone(), 8)].into_iter().collect();
        assert!(matches!(classify(&gone, &IndexScan { files: files.clone(), stored: st.clone() }), Outcome::Damaged(_)));
        // (a content check failed on a stored pack: its own copy doesn't count, a second one does)
        let mut bad = rustic_core::SnapshotVerification::default();
        bad.problems = vec![format!("error checking pack {} : hash mismatch", &ps[..8])];
        bad.problem_count = 1;
        let alone = vec![("s".to_string(), vec![ipk(&ps, 8, &[&b])])];
        assert_eq!(classify(&bad, &IndexScan { files: alone, stored: st.clone() }), Outcome::Missing);
        let both: BTreeMap<String, u64> = [(ps.clone(), 8), (pg.clone(), 7)].into_iter().collect();
        assert!(matches!(classify(&bad, &IndexScan { files, stored: both }), Outcome::Damaged(_)));
        // (a directory named to look like a parse failure, and a read that failed: never proof)
        let mut crafted = rustic_core::SnapshotVerification::default();
        crafted.problems = vec![format!("tree {} (/volume/x) doesn't parse: y) can't be read: timeout", &b[..8])];
        crafted.problem_count = 1;
        assert!(matches!(classify(&crafted, &IndexScan { files: vec![], stored: BTreeMap::new() }), Outcome::Indeterminate(_)));
        // (a corrupt blob in a pack, as the fork writes it: "pack <id>, blob ...: Hash mismatch")
        let mut hm = rustic_core::SnapshotVerification::default();
        hm.problems = vec![format!("pack {}, blob {}: Hash mismatch", &ps[..8], &b[..8])];
        hm.problem_count = 1;
        let alone = vec![("s".to_string(), vec![ipk(&ps, 8, &[&b])])];
        assert_eq!(classify(&hm, &IndexScan { files: alone, stored: st.clone() }), Outcome::Missing);
        // (each marker text inside a name, on a read that failed: indeterminate, never proof)
        for name in ["a doesn't parse: b", "a doesn't match its id", "a is not in the index", "a blob ffffffff b", "a) can't be read: b"] {
            let mut v = rustic_core::SnapshotVerification::default();
            v.problems = vec![format!("tree {} (/volume/{name}) can't be read: timeout", &b[..8])];
            v.problem_count = 1;
            assert!(matches!(classify(&v, &IndexScan { files: vec![], stored: BTreeMap::new() }), Outcome::Indeterminate(_)), "{name}");
        }
        // (and a marker inside a name on a real "not in the index" line: the kind is the last suffix)
        let mut v = rustic_core::SnapshotVerification::default();
        v.problems = vec![format!("tree {} (/volume/x) doesn't match its id) is not in the index", &b[..8])];
        v.problem_count = 1;
        assert_eq!(classify(&v, &IndexScan { files: vec![], stored: BTreeMap::new() }), Outcome::Missing);
        // (a parse message holding ") " itself: ambiguous, refused)
        let mut v = rustic_core::SnapshotVerification::default();
        v.problems = vec![format!("tree {} (/volume/x) doesn't parse: expected value (line 1) column 2", &b[..8])];
        v.problem_count = 1;
        assert!(matches!(classify(&v, &IndexScan { files: vec![], stored: BTreeMap::new() }), Outcome::Indeterminate(_)));
        // (no fork message ends with the user path: each structural kind is matched by its fixed suffix, so a path
        //  holding one of those suffixes inside an unknown line stays indeterminate)
        for text in [" has a null id", " has no content list", " has no subtree", " has a null subtree"] {
            let mut v = rustic_core::SnapshotVerification::default();
            let lead = if text.contains("subtree") { "directory" } else { "file" };
            v.problems = vec![format!("{lead} /volume/x{text} y something the fork never writes")];
            v.problem_count = 1;
            assert!(matches!(classify(&v, &IndexScan { files: vec![], stored: BTreeMap::new() }), Outcome::Indeterminate(_)), "{text}");
        }
        // (and the real forms, as the fork writes them, are structural: missing data)
        for line in ["file /volume/x blob 3 has a null id", "file /volume/x has no content list",
                     "directory /volume/d has no subtree", "directory /volume/d has a null subtree"] {
            let mut v = rustic_core::SnapshotVerification::default();
            v.problems = vec![line.into()];
            v.problem_count = 1;
            assert_eq!(classify(&v, &IndexScan { files: vec![], stored: BTreeMap::new() }), Outcome::Missing, "{line}");
        }
    }

    fn pack(id: &str, size: u64, blobs: &[&str]) -> IndexedPack {
        IndexedPack { id: id.into(), size, blobs: blobs.iter().map(|b| b.to_string()).collect() }
    }

    #[test]
    fn a_mixed_index_file_is_never_published_and_refuses_when_it_alone_held_a_needed_blob() {
        // (index file "mixed": a needed blob b1 in pack p1, stored; an unneeded blob b2 in pack p2, gone)
        let needed: std::collections::HashSet<String> = ["b1".to_string()].into_iter().collect();
        let stored: BTreeMap<String, u64> = [("p1".to_string(), 100), ("p3".to_string(), 300)].into_iter().collect();
        let mixed = ("mixed".to_string(), vec![pack("p1", 100, &["b1"]), pack("p2", 200, &["b2"])]);
        // (alone: b1 is in no intact file, so the list can't be written)
        let e = select_covering(&needed, vec![mixed.clone()], &stored).unwrap_err();
        assert_eq!(e.downcast_ref::<prune::Stop>().map(|s| s.class), Some("index-damaged"));
        // (with an intact file holding b1 too: published without the mixed file, which is reported left out)
        let other = ("intact".to_string(), vec![pack("p3", 300, &["b1"])]);
        let (kept, left) = select_covering(&needed, vec![mixed, other], &stored).unwrap();
        assert_eq!(kept, vec!["intact".to_string()]);
        assert_eq!(left, vec!["mixed".to_string()]);
        // (a pack of another size counts as missing; a file holding nothing needed is left out)
        let wrong = ("wrong".to_string(), vec![pack("p1", 99, &["b1"])]);
        assert!(select_covering(&needed, vec![wrong], &stored).is_err());
        let unneeded = ("unneeded".to_string(), vec![pack("p3", 300, &["b9"])]);
        let ok_file = ("ok".to_string(), vec![pack("p1", 100, &["b1"])]);
        let (kept, left) = select_covering(&needed, vec![unneeded, ok_file], &stored).unwrap();
        assert_eq!((kept, left), (vec!["ok".to_string()], vec!["unneeded".to_string()]));
    }

    #[test]
    fn a_head_problem_says_what_to_run() {
        let e: anyhow::Error = HeadProblem("HEAD is missing".into()).into();
        let e = e.context("push");
        assert!(e.downcast_ref::<HeadProblem>().is_some());
        assert!(HeadProblem("x".into()).to_string().contains("repair-head --apply"));
    }
}
