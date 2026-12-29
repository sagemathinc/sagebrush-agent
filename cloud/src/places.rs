//! Other disks below a synced folder: another disk mounted there, a folder of elsewhere bound there, a btrfs subvolume.
//!
//! What is missing under such a place wasn't deleted because it is missing: the disk isn't mounted, or it is another one, or an older state of
//! it. So a folder's entry says which places there were, and which ones ([`Place`]), and each command compares that with what is there
//! ([`judge`]). Under a place that isn't the one of the entry ([`State`]) nothing counts as deleted: a push keeps what HEAD has there
//! ([`kept`]), a sync merges that part two-way, and only what the folder had as a whole is gone by for the rest.

use super::*;

/// One place, in a folder's entry.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
pub(crate) struct Place {
    /// Relative to the folder ([`written`])
    pub path: String,
    /// None: it is known that there is a place, and not that it has all of the entry's version (its disk was away, or lacks some of it)
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<PlaceId>,
}

/// Which one it is: the number and the time of its top folder, with a tag there as the synced folder itself has one ([`DirId`]). Where none
/// can be written (a disk that is read-only, say, or a mounted file), or the system doesn't tell that time, it is only the same while it stays mounted: [`is`].
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug, Default)]
pub(crate) struct PlaceId {
    pub inode: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub born_ns: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mount: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tag: Option<String>,
    /// As in [`DirId`]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub or_tag: Option<String>,
    /// As in [`FolderState`]
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub old_tag: bool,
}

/// A place that is there now.
#[derive(Clone, PartialEq, Debug, Default)]
pub(crate) struct Found {
    pub rel: PathBuf,
    pub file: bool,
    pub inode: u64,
    pub born_ns: Option<i64>,
    pub mount: Option<String>,
    dev: u64,
    /// The mount's number, which another one can have later
    mnt: Option<u64>,
    /// Whether its filesystem keeps a file's number and the exact time of its last change
    exact: bool,
}

/// Why nothing that is missing under a place counts as deleted.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum State {
    /// The entry has it, and it isn't there now
    Away,
    /// It is there now, and wasn't then
    New,
    /// It isn't the one of the entry, or that can't be told
    Another,
}

/// What the next entry says of a place that isn't the one of this one. (Else: that there is a place, and not which: [`Place::id`])
#[derive(Clone, Copy, PartialEq, Debug)]
enum Then {
    /// It has all of that version
    Has,
    /// Its disk is away, and what that has is that version's part there too
    Keeps,
    /// Nothing: the version has nothing there, or the folder itself has it now
    Nothing,
}

#[derive(Clone, Default)]
pub(crate) struct Looked {
    found: Vec<Found>,
    /// Those, held open
    held: Held,
    /// The entry's
    was: Vec<Place>,
    bad: Vec<(PathBuf, State)>,
    /// The tags with which places are those of the entry
    tags: BTreeMap<PathBuf, String>,
    then: BTreeMap<PathBuf, Then>,
    /// The versions, by their full ids, of which `then` was said: of any other it says nothing
    of: Vec<String>,
    /// Under which of the bad ones that are there something of the version that was compared is missing
    lacking: bool,
}

/// The folder and the top of each disk in it, held open from the first look until what was read is compared ([`changed`]): one that goes away and
/// comes back meanwhile has the same number, and its mount can get the same one too, but not while it is held (so `umount` says that it is busy).
#[cfg(target_os = "linux")]
#[derive(Clone, Default)]
struct Held {
    outer: Option<std::sync::Arc<std::fs::File>>,
    tops: Vec<(PathBuf, std::sync::Arc<std::fs::File>)>,
}
#[cfg(not(target_os = "linux"))]
#[derive(Clone, Default)]
struct Held;

/// By the folder's path; None: nothing has looked yet.
static LOOKED: std::sync::Mutex<BTreeMap<PathBuf, Looked>> = std::sync::Mutex::new(BTreeMap::new());

pub(crate) fn looked(dir: &Path) -> Option<Looked> {
    LOOKED.lock().unwrap_or_else(|e| e.into_inner()).get(dir).cloned()
}

impl Looked {
    /// What was said of the place `p` for the version `id`
    fn then_for(&self, p: &Path, id: Option<&str>) -> Option<Then> {
        self.then.get(p).copied().filter(|_| id.is_some_and(|id| self.of.iter().any(|v| v == id)))
    }

    fn is_bad(&self, p: &Path) -> bool {
        self.bad.iter().any(|b| b.0 == p)
    }
}

/// What was said of the places for one version is so for `id` too, which has the same of the folder: HEAD's next one, made of what was read there and what is
/// kept of HEAD, or another with the same at the folder's path.
pub(crate) fn also(dir: &Path, id: &str) {
    change(dir, |l| if !l.of.is_empty() && !l.of.iter().any(|v| v == id) {
        l.of.push(id.to_string());
    });
}

fn change(dir: &Path, f: impl FnOnce(&mut Looked)) {
    if let Some(l) = LOOKED.lock().unwrap_or_else(|e| e.into_inner()).get_mut(dir) {
        f(l);
    }
}

/// A path as text that says it exactly: a byte that isn't text, and a backslash, as \ooo.
fn written(p: &Path) -> String {
    let mut out = String::new();
    for part in p.as_os_str().as_encoded_bytes().utf8_chunks() {
        out.push_str(&part.valid().replace('\\', "\\134"));
        for b in part.invalid() {
            out.push_str(&format!("\\{b:03o}"));
        }
    }
    out
}

/// What [`written`] and /proc/self/mountinfo write.
fn unwritten(text: &[u8]) -> PathBuf {
    let (mut path, mut rest) = (vec![], text);
    while let Some((b, tail)) = rest.split_first() {
        let code = tail.get(..3).and_then(|t| std::str::from_utf8(t).ok()).and_then(|t| u8::from_str_radix(t, 8).ok()).filter(|_| *b == b'\\');
        path.push(code.unwrap_or(*b));
        rest = if code.is_some() { &tail[3..] } else { tail };
    }
    #[cfg(unix)]
    return PathBuf::from(<std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(path));
    #[cfg(not(unix))]
    PathBuf::from(String::from_utf8_lossy(&path).into_owned())
}

/// The mounts of /proc/self/mountinfo: each one's number and place.
#[cfg(any(target_os = "linux", test))]
fn mounts(info: &[u8]) -> Vec<(u64, PathBuf)> {
    info.split(|b| *b == b'\n').filter_map(|line| {
        let mut fields = line.split(|b| *b == b' ');
        let id = std::str::from_utf8(fields.next()?).ok()?.parse().ok()?;
        Some((id, unwritten(fields.nth(3)?)))
    }).collect()
}

#[cfg(target_os = "linux")]
mod system {
    use super::*;
    use std::os::{fd::AsRawFd, unix::ffi::OsStrExt, unix::fs::MetadataExt};

    fn statfs(p: &Path) -> Option<libc::statfs> {
        let path = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
        // SAFETY: a zeroed statfs is valid, the path is NUL-terminated, and the kernel writes one statfs.
        unsafe {
            let mut st: libc::statfs = std::mem::zeroed();
            (libc::statfs(path.as_ptr(), &mut st) == 0).then_some(st)
        }
    }

    const EXT: u64 = 0xef53;
    const BTRFS: u64 = 0x9123_683e;
    const XFS: u64 = 0x5846_5342;
    const TMPFS: u64 = 0x0102_1994;
    const OVERLAY: u64 = 0x794c_7630;
    const ZFS: u64 = 0x2fc1_2fc1;
    const NFS: u64 = 0x6969;
    const FUSE: u64 = 0x6573_5546;

    fn kind_of(st: &libc::statfs) -> u64 {
        st.f_type as u64 & 0xffff_ffff
    }

    /// (One that can't be looked at is there, and nothing is known of it)
    fn found(dir: &Path, rel: PathBuf, mount: bool) -> Option<Found> {
        let p = dir.join(&rel);
        let md = match std::fs::symlink_metadata(&p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
            Err(_) => return Some(Found { rel, ..Default::default() }),
            Ok(md) => md,
        };
        let (inode, born) = stat_which(None, &p, false).unwrap_or_default();
        let unique = mount_at(libc::AT_FDCWD, &p, true);
        Some(Found {
            file: !md.is_dir(),
            inode,
            born_ns: ns(born),
            mount: unique.filter(|_| mount).and_then(|id| Some(format!("{}:{id}", system_start()?))),
            dev: md.dev(),
            mnt: unique.or_else(|| mount_at(libc::AT_FDCWD, &p, false)),
            exact: statfs(&p).is_some_and(|st| matches!(kind_of(&st), EXT | BTRFS | XFS | ZFS | TMPFS)),
            rel,
        })
    }

    pub(super) fn look(dir: &Path) -> Result<Vec<Found>> {
        const MOUNTS: &str = "/proc/self/mountinfo";
        // (the list is by paths, and what is there is asked of the folder that is held: another one can be at its path)
        let own = if opened(dir).is_some() { Some(inside(dir).at("can't read", dir)?) } else { None };
        let info = test_errno("SBCLOUD_TEST_FAIL_MOUNTS").map_or_else(|| std::fs::read(MOUNTS), Err).ok().filter(|info| !info.is_empty())
            .ok_or_else(|| anyhow!("{MOUNTS} can't be read, so which other disks are mounted in {} isn't known: what is missing there could be on one \
                that isn't mounted now. Nothing was done", dir.display()))?;
        let folder: &Path = own.as_deref().unwrap_or(dir);
        let mut all: BTreeMap<PathBuf, Found> = BTreeMap::new();
        for (id, at) in mounts(&info) {
            let Ok(rel) = at.strip_prefix(dir).map(Path::to_path_buf) else { continue };
            // (one that another mount hides is in that list too)
            if rel.as_os_str().is_empty() || all.contains_key(&rel) || mount_at(libc::AT_FDCWD, &folder.join(&rel), false).is_some_and(|now| now != id) {
                continue;
            }
            if let Some(f) = found(folder, rel.clone(), true) {
                all.insert(rel, f);
            }
        }
        // (a subvolume of btrfs isn't mounted, and has a device number of its own all the same. These have none)
        let plain = |p: &Path| statfs(p).is_some_and(|st| matches!(kind_of(&st), EXT | XFS | TMPFS | OVERLAY | ZFS | NFS | FUSE));
        if !plain(folder) || all.keys().any(|rel| !plain(&folder.join(rel))) {
            let mut stack = vec![(PathBuf::new(), std::fs::metadata(folder).at("can't look at", dir)?.dev())];
            while let Some((rel, dev)) = stack.pop() {
                // (a folder that can't be read stops a push by itself)
                let Ok(entries) = std::fs::read_dir(folder.join(&rel)) else { continue };
                for e in entries.filter_map(|e| e.ok()).filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
                    let rel = rel.join(e.file_name());
                    let (now, inode) = match std::fs::symlink_metadata(e.path()) {
                        Ok(md) => (md.dev(), md.ino()),
                        Err(_) => continue,
                    };
                    // (2: the empty folder that a snapshot has where the subvolume had another one)
                    if now != dev && inode != 2 && !all.contains_key(&rel) {
                        if let Some(f) = found(folder, rel.clone(), false) {
                            all.insert(rel.clone(), f);
                        }
                    }
                    stack.push((rel, now));
                }
            }
        }
        Ok(all.into_values().collect())
    }

    /// The number of the mount that `f` was opened on: no other mount has it while `f` is open.
    fn mount_held(f: &std::fs::File) -> std::io::Result<u64> {
        if let Some(id) = mount_at(f.as_raw_fd(), Path::new(""), false) {
            return Ok(id);
        }
        // (before Linux 5.8)
        let info = std::fs::read_to_string(format!("/proc/self/fdinfo/{}", f.as_raw_fd()))?;
        info.lines().find_map(|l| l.strip_prefix("mnt_id:")?.trim().parse().ok()).ok_or_else(|| std::io::Error::other("the system doesn't tell its mount's number"))
    }

    /// `rel` in the folder `at`, or the path itself, only held: a file too, without the permission to read it.
    fn only_hold(at: Option<&std::fs::File>, rel: &Path) -> std::io::Result<std::fs::File> {
        let path = std::ffi::CString::new(rel.as_os_str().as_bytes())?;
        let mut more = true;
        loop {
            // SAFETY: the path is NUL-terminated, and the call takes no other pointer.
            let fd = unsafe { libc::openat(at.map_or(libc::AT_FDCWD, |f| f.as_raw_fd()), path.as_ptr(), libc::O_NOFOLLOW | libc::O_PATH | libc::O_CLOEXEC) };
            let e = std::io::Error::last_os_error();
            match own_opened_fd(fd) {
                Some(fd) => return Ok(std::fs::File::from(fd)),
                None if fd >= 0 => return Err(std::io::Error::other("standard input, output or errors aren't open")),
                None if e.kind() == std::io::ErrorKind::Interrupted => {}
                // (a folder can have more disks in it than files may be open at first)
                None if e.raw_os_error() == Some(libc::EMFILE) && std::mem::take(&mut more) => all_the_files()?,
                None => return Err(e),
            }
        }
    }

    /// As many open files as this process may have.
    fn all_the_files() -> std::io::Result<()> {
        // SAFETY: a zeroed rlimit is valid, and the kernel reads and writes that one only.
        let ok = unsafe {
            let mut l: libc::rlimit = std::mem::zeroed();
            libc::getrlimit(libc::RLIMIT_NOFILE, &mut l) == 0 && {
                l.rlim_cur = l.rlim_max;
                libc::setrlimit(libc::RLIMIT_NOFILE, &l) == 0
            }
        };
        if ok { Ok(()) } else { Err(std::io::Error::last_os_error()) }
    }

    fn gone(e: &std::io::Error) -> bool {
        matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory)
    }

    /// Holds the places `all` of `dir`. Another one there than was found is one that has changed.
    pub(super) fn hold_all(dir: &Path, all: &[Found]) -> Result<Held> {
        if all.is_empty() {
            return Ok(Held::default());
        }
        let not = |f: &Found, e| said!(e, "the disk at {} can't be held open while the folder is read, so it isn't sure that it stays there: {e}. Nothing was done", dir.join(&f.rel).display());
        let outer = opened(dir).map_or_else(|| hold_dir(dir), Ok).at("can't look at", dir)?.held.ok_or_else(|| anyhow!("{} isn't held open", dir.display()))?;
        let mut tops = vec![];
        // (one that can't be looked at stops the reading by itself)
        for f in all.iter().filter(|f| f.inode != 0) {
            let top = match only_hold(Some(&outer), &f.rel) {
                Err(e) if gone(&e) => return Err(Stop::Changed(dir.to_path_buf()).into()),
                top => top.map_err(|e| not(f, e))?,
            };
            let md = top.metadata().map_err(|e| not(f, e))?;
            mount_held(&top).map_err(|e| not(f, e))?;
            let mnt = mount_at(top.as_raw_fd(), Path::new(""), true).or_else(|| mount_at(top.as_raw_fd(), Path::new(""), false));
            if (md.dev(), md.ino(), mnt) != (f.dev, f.inode, f.mnt) {
                return Err(Stop::Changed(dir.to_path_buf()).into());
            }
            tops.push((f.rel.clone(), top.into()));
        }
        Ok(Held { outer: Some(outer), tops })
    }

    /// Whether each of them is where it was. Asked of the folder that is held, since what was read is what that one had: when it went away itself and is
    /// back, its path has the disks again, and it hasn't. And of its path, by which the record and the tags are written.
    pub(super) fn stayed(dir: &Path, held: &Held) -> Result<bool> {
        let Some(outer) = &held.outer else { return Ok(true) };
        let which = |f: &std::fs::File| Ok::<_, std::io::Error>((mount_held(f)?, f.metadata()?.dev(), f.metadata()?.ino()));
        for (rel, top) in &held.tops {
            let (own, path) = (which(top), dir.join(rel));
            let own = own.at("can't look at", &path)?;
            for now in [only_hold(Some(outer), rel), only_hold(None, &path)] {
                match now.and_then(|now| which(&now)) {
                    Ok(now) if now == own => {}
                    Err(e) if !gone(&e) => return Err(e).at("can't look at", &path)?,
                    _ => return Ok(false),
                }
            }
        }
        Ok(true)
    }

    /// The top of the place `rel`, as it has been held since the first look.
    pub(super) fn top(dir: &Path, held: &Held, rel: &Path) -> Option<MadeDir> {
        held.tops.iter().find(|t| t.0 == rel).map(|t| MadeDir { path: dir.join(rel), held: Some(t.1.clone()), disks: Default::default() })
    }

    /// The disk at `at` in the folder `dir`, opened to wait for it later: by its top where that is held.
    pub(crate) fn opened_disk(dir: &Path, at: &Path) -> Option<std::fs::File> {
        let top = looked(dir).and_then(|l| at.strip_prefix(dir).ok().and_then(|rel| top(dir, &l.held, rel))).and_then(|t| t.held);
        let Some(top) = top else { return open_disk(at) };
        // (as in `open_disk`)
        top.metadata().ok().filter(|m| m.is_dir() || m.is_file())?;
        std::os::unix::fs::OpenOptionsExt::custom_flags(std::fs::OpenOptions::new().read(true), libc::O_NONBLOCK | libc::O_NOCTTY).open(by_proc(&top).ok()??).ok()
    }
}

/// The places below `dir`, which may not be there.
#[cfg(target_os = "linux")]
fn look(dir: &Path) -> Result<Vec<Found>> {
    if opened(dir).is_none() && !dir.exists() { Ok(vec![]) } else { system::look(dir) }
}
#[cfg(not(target_os = "linux"))]
fn look(_: &Path) -> Result<Vec<Found>> {
    Ok(vec![])
}

#[cfg(target_os = "linux")]
use system::{hold_all, stayed};
#[cfg(target_os = "linux")]
pub(crate) use system::opened_disk;
#[cfg(not(target_os = "linux"))]
fn hold_all(_: &Path, _: &[Found]) -> Result<Held> {
    Ok(Held)
}
#[cfg(not(target_os = "linux"))]
fn stayed(_: &Path, _: &Held) -> Result<bool> {
    Ok(true)
}

/// Whether the place `now`, which has the tag `tag`, is the one of `id` ([`same_one`]). `or`: tags that are as good as its own ([`Publishing::tags`]). The top of a
/// mount can't be made anew while that is mounted, so where the filesystem doesn't keep when it was made, not knowing that on both sides is as good as the same time: only
/// for a place without a tag, which has to be on that very mount then.
fn is(id: &PlaceId, now: &Found, tag: Option<&str>, or: &[String]) -> bool {
    let tags = id.tag.as_deref().map(|its| [Some(its), id.or_tag.as_deref()].into_iter().flatten().chain(or.iter().map(|t| &**t)).collect());
    let (born, born_now) = if id.tag.is_none() && (id.born_ns, now.born_ns) == (None, None) { (Some(0), Some(0)) } else { (id.born_ns, now.born_ns) };
    same_one(&Told { inode: id.inode, born, tags, mount: id.mount.as_deref() }, &Now { inode: now.inode, born: born_now, tag, mount: now.mount.as_deref() })
}

/// The same places, and of none is it known which it is.
pub(crate) fn unknown(was: Option<Vec<Place>>) -> Option<Vec<Place>> {
    was.map(|all| all.into_iter().map(|p| Place { id: None, ..p }).collect())
}

/// What each place is by the entry's list `was`: `tag` reads the one that a place has.
fn compare(was: &[Place], found: &[Found], or: &[String], enough: bool, tag: impl Fn(&Found) -> Option<String>) -> Looked {
    let mut l = Looked { found: found.to_vec(), was: was.to_vec(), ..Default::default() };
    for p in was {
        let rel = unwritten(p.path.as_bytes());
        if !found.iter().any(|f| f.rel == rel) {
            l.bad.push((rel, State::Away));
        }
    }
    for f in found {
        let has = tag(f);
        match was.iter().find(|p| unwritten(p.path.as_bytes()) == f.rel) {
            None => l.bad.push((f.rel.clone(), State::New)),
            Some(Place { id: Some(id), .. }) if is(id, f, has.as_deref(), or) && (enough || !id.old_tag) => {
                l.tags.extend(has.map(|tag| (f.rel.clone(), tag)));
            }
            Some(_) => l.bad.push((f.rel.clone(), State::Another)),
        }
    }
    l.bad.sort_by(|a, b| a.0.cmp(&b.0));
    // (a disk in a disk that is away is away with it)
    let away: Vec<PathBuf> = l.bad.iter().filter(|b| b.1 == State::Away).map(|b| b.0.clone()).collect();
    l.bad.retain(|b| b.1 != State::Away || !away.iter().any(|a| b.0 != *a && b.0.starts_with(a)));
    l
}

/// Compares the places below `dir` with the folder's entry `f`, for all that this command does there. None: it isn't gone by an entry. `or` and
/// `enough`: see [`by_entry`].
pub(crate) fn judge(dir: &Path, f: Option<&FolderState>, or: &[String], enough: bool) -> Result<()> {
    let found = look(dir)?;
    let held = hold_all(dir, &found)?;
    let mut l = match f.and_then(|f| Some((f, f.other_disks.as_ref().or(f.was_disks.as_ref())?))) {
        None => Looked { found, ..Default::default() },
        Some((f, was)) => compare(was, &found, or, enough, |p| tag_at(dir, &held, p, &f.client)),
    };
    l.held = held;
    LOOKED.lock().unwrap_or_else(|e| e.into_inner()).insert(dir.to_path_buf(), l);
    Ok(())
}

/// The same for a marked folder, by the places `was` of its mark. None: what they were isn't known, only where the folder's entry `f` had some.
pub(crate) fn judge_marked(dir: &Path, was: Option<&[Place]>, f: Option<&FolderState>) -> Result<()> {
    let found = look(dir)?;
    let held = hold_all(dir, &found)?;
    let of_entry = || f.and_then(|f| f.other_disks.as_ref().or(f.was_disks.as_ref())).into_iter().flatten().map(|p| Place { path: p.path.clone(), id: None }).collect();
    let mut l = compare(&was.map_or_else(of_entry, <[Place]>::to_vec), &found, &[], true, |_| None);
    l.held = held;
    LOOKED.lock().unwrap_or_else(|e| e.into_inner()).insert(dir.to_path_buf(), l);
    Ok(())
}

/// What a mark of the folder keeps of its places: all that the entry or the mark before it had, `was`, and that this command found. The folder isn't recorded
/// any more, and HEAD goes on, so nothing here is a disk's tag: a place is known only while the very mount stays there that had all of each version that
/// the mark can stand for, `of`.
pub(crate) fn for_mark(dir: &Path, was: Option<&[Place]>, of: &[&str]) -> Option<Vec<Place>> {
    let Some(l) = looked(dir) else { return was.map(<[Place]>::to_vec) };
    let mut all: BTreeMap<String, Option<PlaceId>> = was.unwrap_or_default().iter().chain(&l.was).map(|p| (p.path.clone(), None)).collect();
    for f in &l.found {
        let good = !l.is_bad(&f.rel) || !of.is_empty() && of.iter().all(|id| l.then_for(&f.rel, Some(id)) == Some(Then::Has));
        all.insert(written(&f.rel), mounted(dir, &l.held, &f.rel).filter(|_| good).map(|mount| PlaceId { inode: f.inode, born_ns: f.born_ns, mount: Some(mount), ..Default::default() }));
    }
    Some(all.into_iter().map(|(path, id)| Place { path, id }).collect())
}

/// The mount of the place `rel`, where that alone tells it from an older copy: [`mount_of`].
#[cfg(target_os = "linux")]
fn mounted(dir: &Path, held: &Held, rel: &Path) -> Option<String> {
    mount_of(&system::top(dir, held, rel)?)
}
#[cfg(not(target_os = "linux"))]
fn mounted(_: &Path, _: &Held, _: &Path) -> Option<String> {
    None
}

#[cfg(target_os = "linux")]
fn tag_at(dir: &Path, held: &Held, f: &Found, client: &str) -> Option<String> {
    if f.file { None } else { read_tag(&system::top(dir, held, &f.rel)?, client).ok().flatten() }
}
#[cfg(not(target_os = "linux"))]
fn tag_at(_: &Path, _: &Held, _: &Found, _: &str) -> Option<String> {
    None
}

/// Whether any other disk is below `dir`: the tags that they have are in no version, see [`is_tag`].
pub(crate) fn any(dir: &Path) -> bool {
    looked(dir).is_some_and(|l| !l.found.is_empty())
}

/// The places below `dir` under which nothing counts as deleted.
pub(crate) fn bad(dir: &Path) -> Vec<(PathBuf, State)> {
    looked(dir).map(|l| l.bad).unwrap_or_default()
}

/// The same, without those that are in another one.
fn outermost(bad: &[(PathBuf, State)]) -> Vec<(PathBuf, State)> {
    bad.iter().filter(|(p, _)| !bad.iter().any(|(q, _)| p != q && p.starts_with(q))).cloned().collect()
}

/// What a `sync` doesn't write into the folder, of all that is `listed`: what isn't there, in the place of a disk that is away. Asked once, here: the plan
/// and the writing go by the same answer, also when that disk is there again by then.
pub(crate) fn left_out(dir: &Path, sync: bool, listed: impl Iterator<Item = PathBuf>) -> Result<std::sync::Arc<std::collections::BTreeSet<PathBuf>>> {
    let away: Vec<PathBuf> = bad(dir).into_iter().filter(|b| sync && b.1 == State::Away).map(|b| b.0).collect();
    let mut out = std::collections::BTreeSet::new();
    if !away.is_empty() {
        let folder = inside(dir).at("can't read", dir)?;
        out.extend(listed.filter(|p| under(p, &away) && std::fs::symlink_metadata(folder.join(p)).is_err()));
    }
    Ok(std::sync::Arc::new(out))
}

fn under(p: &Path, all: &[PathBuf]) -> bool {
    all.iter().any(|a| p.starts_with(a))
}

/// Those places and the folders above them. When nothing is in them they say no more than that a disk belongs there: with --fail-on-empty they aren't
/// something that the folder has, as any other empty folder is.
fn places_only(dir: &Path) -> std::collections::BTreeSet<PathBuf> {
    bad(dir).iter().flat_map(|(p, _)| p.ancestors().filter(|a| !a.as_os_str().is_empty()).map(Path::to_path_buf)).collect()
}

/// Whether the folder `dir`, asked at `at`, has nothing but such ones.
pub(crate) fn only_places(dir: &Path, at: &Path) -> bool {
    fn none(at: &Path, rel: &Path, places: &std::collections::BTreeSet<PathBuf>) -> bool {
        std::fs::read_dir(at.join(rel)).is_ok_and(|mut all| all.all(|e| e.is_ok_and(|e| {
            let rel = rel.join(e.file_name());
            places.contains(&rel) && e.file_type().is_ok_and(|t| t.is_dir()) && none(at, &rel, places)
        })))
    }
    let places = places_only(dir);
    !places.is_empty() && none(at, Path::new(""), &places)
}

/// What a backup's walk is asked for them, by the paths that it gives, and how many of them it found.
static WALK: std::sync::Mutex<(std::collections::BTreeSet<PathBuf>, u64)> = std::sync::Mutex::new((std::collections::BTreeSet::new(), 0));

/// A walk of the folder `dir` begins, which names its files beneath `at`. Whether it has any to ask about.
pub(crate) fn walk(dir: &Path, at: &Path) -> bool {
    let places: std::collections::BTreeSet<PathBuf> = if super::fail_on_empty() { places_only(dir).iter().map(|p| at.join(p)).collect() } else { Default::default() };
    let any = !places.is_empty();
    *WALK.lock().unwrap_or_else(|e| e.into_inner()) = (places, 0);
    any
}

/// The walk found the folder `path`.
pub(crate) fn walked(path: &Path) {
    let mut walk = WALK.lock().unwrap_or_else(|e| e.into_inner());
    walk.1 += u64::from(walk.0.contains(path));
}

/// How many of them the last walk found.
pub(crate) fn met() -> u64 {
    WALK.lock().unwrap_or_else(|e| e.into_inner()).1
}

/// Names them: on stderr once, and in --json. `then`: what this command does with what is missing there.
pub(crate) fn say(dir: &Path, then: &str, out: &mut Out) {
    static SAID: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(vec![]);
    let bad = bad(dir);
    if bad.is_empty() {
        return;
    }
    out.put("other_disks", bad.iter().map(|(p, s)| serde_json::json!({"path": format!("/{}", p.display()), "state": s})).collect::<Vec<_>>());
    let mut said = SAID.lock().unwrap_or_else(|e| e.into_inner());
    if said.iter().any(|d| d == dir) {
        return;
    }
    said.push(dir.to_path_buf());
    for (p, state) in &bad {
        let p = plain_path(&dir.join(p).to_string_lossy());
        say_err(&match state {
            State::Away => format!("sb-cloud: warning: another disk was at {p} when the folder was last synced, and isn't there now: {then}. If it isn't mounted, mount it"),
            State::New => format!("sb-cloud: warning: another disk is at {p}, and wasn't there when the folder was last synced: {then}"),
            State::Another => format!("sb-cloud: warning: the disk at {p} isn't known to have what the folder last matched (another disk or folder, or an older state of it): {then}"),
        });
    }
}

/// The local changes `all` without what is missing under those places.
pub(crate) fn ours(dir: &Path, all: Vec<(char, String)>) -> Vec<(char, String)> {
    let regions: Vec<PathBuf> = bad(dir).into_iter().map(|b| b.0).collect();
    all.into_iter().filter(|(k, p)| *k != '-' || !under(Path::new(p), &regions)).collect()
}

pub(crate) const KEPT: &str = "what is missing there doesn't count as deleted";

/// The same for a push with --force. (With --delete-from-head too: its number is that of the files that go, and these don't. `rm` takes them out)
pub(crate) const STAYS: &str = "what is missing there stays in HEAD";

/// Why a command stopped for such a place: exit 1, `--json` `refused`.
#[derive(Debug)]
pub(crate) enum Stop {
    /// What is mounted below the folder changed while it was read
    Changed(PathBuf),
    /// A place that isn't the one of the entry has files that aren't as HEAD has them
    Differs { dir: PathBuf, prefix: Option<String>, places: Vec<(PathBuf, State)>, files: Vec<String>, force: bool },
    /// A pull with --delete would remove files under one
    Extra { dir: PathBuf, files: Vec<String> },
}

impl Stop {
    pub(crate) fn kind(&self) -> &'static str {
        match self {
            Stop::Changed(_) => "disks-changed",
            Stop::Differs { .. } | Stop::Extra { .. } => "other-disk",
        }
    }
}

fn some_of(files: &[String]) -> String {
    let shown: Vec<_> = files.iter().take(5).map(|f| plain_path(f)).collect();
    format!("{}{}", shown.join(", "), if files.len() > 5 { format!(" and {} more", files.len() - 5) } else { String::new() })
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Stop::Changed(dir) => write!(f, "a disk below {} was mounted or unmounted while the folder was read, so what was read isn't sure: nothing was done. Try again", dir.display()),
            Stop::Differs { dir, prefix, places, files, force } => {
                let away = places.iter().all(|p| p.1 == State::Away);
                let named: Vec<_> = places.iter().map(|(p, _)| plain_path(&dir.join(p).to_string_lossy())).collect();
                write!(f, "{} file(s) under {} aren't as HEAD has them ({}), and {}. Which of the two is the newer one can't be told, so nothing at all was pushed. ",
                    files.len(), named.join(", "), some_of(files),
                    if away { "the disk that was there isn't mounted" } else { "the disk there isn't known to have what the folder last matched" })?;
                write!(f, "{}", if away { "Mount it, then push again" } else { "If it isn't the right disk, unmount it, or mount the right one, then push again" })?;
                match prefix {
                    // (one of a path isn't merged)
                    Some(p) => write!(f, ". Or pull into a new folder ({}), compare the two, and copy there the files you changed or added here", pull_new(Some(p), dir, "NEW"))?,
                    None => write!(f, ". Or `{}`: it merges that part, and stops where both have a file and they differ", dir_cmd("sync", dir))?,
                }
                if *force { Ok(()) } else { write!(f, ". Only if the folder has the right ones: `{} --force` pushes those, and what is missing there stays in HEAD", dir_cmd("push", dir)) }
            }
            Stop::Extra { dir, files } => write!(f, "--delete would remove {} file(s) in {} ({}) from a disk that isn't known to have what the folder last matched, so \
                nothing was changed. Pull without --delete, or remove them first (a disk's own folder can't be removed: unmount it)", files.len(), dir.display(), some_of(files)),
        }
    }
}

impl std::error::Error for Stop {}

/// Whether other places are below `dir` than when this command looked first, before it read the folder, or one of those was away meanwhile.
pub(crate) fn changed(dir: &Path) -> Result<bool> {
    #[cfg(feature = "test-index-hooks")]
    {
        // (as if that had happened, the given number of times)
        static TIMES: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        if std::env::var("SBCLOUD_TEST_DISKS_CHANGED").ok().and_then(|n| n.parse().ok()).is_some_and(|n: usize| TIMES.fetch_add(1, std::sync::atomic::Ordering::Relaxed) < n) {
            return Ok(true);
        }
    }
    let Some(l) = looked(dir) else { return Ok(false) };
    let key = |all: &[Found]| all.iter().map(|f| (f.rel.clone(), f.inode, f.dev, f.mnt)).collect::<Vec<_>>();
    Ok(key(&look(dir)?) != key(&l.found) || !stayed(dir, &l.held)?)
}

pub(crate) fn still(dir: &Path) -> Result<()> {
    if changed(dir)? { Err(Stop::Changed(dir.to_path_buf()).into()) } else { Ok(()) }
}

/// A sync's pull goes on with the look `then`, by which the sync found nothing to push: nobody has compared what is on a disk that came after it.
/// (With what that one holds, so that a disk which went away and came back isn't taken for one that stayed)
pub(crate) fn go_on(dir: &Path, then: Looked) -> Result<()> {
    LOOKED.lock().unwrap_or_else(|e| e.into_inner()).insert(dir.to_path_buf(), then);
    still(dir)
}

/// Once a version was written into the folder: with another disk there since, it isn't known where its files are.
pub(crate) fn stayed_while_written(dir: &Path) -> Result<()> {
    if changed(dir)? {
        bail!("a disk below {} was mounted or unmounted while its files were written, so it isn't recorded as synced", dir.display());
    }
    Ok(())
}

/// Runs `f` once more by itself when the first try has stopped with [`Stop::Changed`], once in a command.
pub(crate) fn twice<T>(mut f: impl FnMut() -> Result<T>) -> Result<T> {
    static AGAIN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    match f() {
        Err(e) if matches!(e.downcast_ref(), Some(Stop::Changed(_))) && !AGAIN.swap(true, std::sync::atomic::Ordering::Relaxed) => {
            say_err("sb-cloud: a disk below the folder was mounted or unmounted while it was read: reading it once more");
            f()
        }
        done => done,
    }
}

/// The counts of files (new, changed, not modified) of the dry backup `dry` of the folder against the version `snap`, at volume path `root`. The
/// library compares nothing below a folder of another filesystem than the root's, and counts all files there as new: so each such one is compared
/// by itself. (Not one whose files' numbers and times say less, FAT say: two disks can have a file with the same ones there, and other content)
pub(crate) fn count<S: rustic_core::IndexedIds>(s: &Session, repo: &Repository<S>, dir: &Path, root: &str, snap: &str, dry: &mut SnapshotFile, hash: bool) -> Result<()> {
    if changes(dry) == 0 || !any(dir) {
        return Ok(());
    }
    let same = snapshot(repo, snap)?.tree == dry.tree;
    let Some(m) = dry.summary.as_mut() else { return Ok(()) };
    let all = [m.files_new, m.files_changed, m.files_unmodified];
    // (which walks each of them, too: what is said of the folder's own walk stays)
    let walk = WALK.lock().unwrap_or_else(|e| e.into_inner()).clone();
    [m.files_new, m.files_changed, m.files_unmodified] = if same { [0, 0, all.iter().sum()] } else {
        below(s, repo, &inside(dir).at("can't read", dir)?, root, snap, all, hash, &looked(dir).map(|l| l.found).unwrap_or_default())?
    };
    *WALK.lock().unwrap_or_else(|e| e.into_inner()) = walk;
    Ok(())
}

/// [`count`] for the folder `at`, which is one of its filesystem's own, where a dry backup counted `all`.
#[allow(clippy::too_many_arguments)]
fn below<S: rustic_core::IndexedIds>(s: &Session, repo: &Repository<S>, at: &Path, root: &str, snap: &str, all: [u64; 3], hash: bool, found: &[Found]) -> Result<[u64; 3]> {
    let mut sum = all;
    for p in apart(device(at)?, found) {
        if p.file || !p.exact {
            continue;
        }
        let Some(name) = p.rel.to_str() else { continue };
        let (at, root) = (at.join(&p.rel), format!("{root}/{name}"));
        let own = backup_at_in(s, repo, &at, &root, Some(snap), true, hash, false)?;
        let Some(m) = own.summary.as_ref() else { return Ok(all) };
        let own = [m.files_new, m.files_changed, m.files_unmodified];
        // (as many as were found there before, unless something changed meanwhile)
        let Some(rest) = sum[0].checked_sub(own.iter().sum()) else { return Ok(all) };
        let inside: Vec<Found> = found.iter().filter(|f| f.rel != p.rel).filter_map(|f| Some(Found { rel: f.rel.strip_prefix(&p.rel).ok()?.to_path_buf(), ..f.clone() })).collect();
        let own = below(s, repo, &at, &root, snap, own, hash, &inside)?;
        sum = [rest + own[0], sum[1] + own[1], sum[2] + own[2]];
    }
    Ok(sum)
}

/// The places of `found` on another filesystem than `dev`, without those that are in another one of them.
fn apart(dev: u64, found: &[Found]) -> Vec<&Found> {
    let all: Vec<&Found> = found.iter().filter(|f| f.dev != dev).collect();
    all.iter().filter(|f| !all.iter().any(|o| o.rel != f.rel && f.rel.starts_with(&o.rel))).copied().collect()
}

fn device(at: &Path) -> Result<u64> {
    let md = std::fs::metadata(at).at("can't look at", at)?;
    #[cfg(unix)]
    return Ok(std::os::unix::fs::MetadataExt::dev(&md));
    #[cfg(not(unix))]
    {
        let _ = md;
        Ok(0)
    }
}

/// Whether the folder has what the version `snap` has at volume path `root`, but for what is missing under the places of [`bad`]: the dry backup
/// that says so then, as one that found nothing changed. (What it finds of them is for the entry of that version)
pub(crate) fn quiet(s: &Session, dir: &Path, snap: &str, root: &str, hash: bool) -> Result<Option<SnapshotFile>> {
    let bad = bad(dir);
    let regions: Vec<PathBuf> = outermost(&bad).into_iter().map(|b| b.0).collect();
    let mut dry = backup_at(s, dir, root, Some(snap), true, hash)?;
    if changes(&dry) > 0 {
        return Ok(None);
    }
    let kind = |d: bool, l: bool| if d { 'd' } else if l { 'l' } else { 'f' };
    let mut there: BTreeMap<PathBuf, (char, Option<u32>)> = BTreeMap::new();
    let own = with_trees!(s, repo => {
        let sn = snapshot(repo, snap)?;
        let Some(node) = node_at(repo, &sn, root)? else { return Ok(None) };
        let mut o = LsOptions::default();
        o.recursive = true;
        for item in repo.ls(&node, &o).map_err(|e| said!(e, "{e}"))? {
            let (p, n) = item.map_err(|e| said!(e, "{e}"))?;
            there.insert(p, (kind(n.is_dir(), n.is_symlink()), n.meta.mode.map(recorded_mode_bits)));
        }
        root != VOL && folder_meta_differs(dir, &node)?
    });
    let folder = inside(dir).at("can't read", dir)?;
    let (mut stack, mut seen) = (vec![PathBuf::new()], 0);
    let away: Vec<PathBuf> = bad.iter().filter(|b| b.1 == State::Away).map(|b| b.0.clone()).collect();
    while let Some(rel) = stack.pop() {
        let at = dir.join(&rel);
        for e in std::fs::read_dir(folder.join(&rel)).at("can't read", &at)? {
            let e = e.at("can't read", &at)?;
            let (rel, md) = (rel.join(e.file_name()), std::fs::symlink_metadata(e.path()).at("can't look at", &at.join(e.file_name()))?);
            let link = md.file_type().is_symlink();
            #[cfg(unix)]
            let mode = Some(std::os::unix::fs::PermissionsExt::mode(&md.permissions()) & 0o7777);
            #[cfg(not(unix))]
            let mode = None;
            // (the place itself is that of a disk that isn't there: its own mode says nothing)
            let same = there.get(&rel).is_some_and(|(k, m)| *k == kind(md.is_dir(), link) && (link || m.is_none() || mode.is_none() || *m == mode || away.contains(&rel)));
            if !same {
                return Ok(None);
            }
            seen += 1;
            if md.is_dir() {
                stack.push(rel);
            }
        }
    }
    let missing: Vec<&PathBuf> = if seen == there.len() { vec![] } else { there.keys().filter(|p| std::fs::symlink_metadata(folder.join(p)).is_err()).collect() };
    if own || missing.iter().any(|p| !under(p, &regions)) {
        return Ok(None);
    }
    change(dir, |l| {
        l.lacking = false;
        if l.of != [snap] {
            (l.then, l.of) = (BTreeMap::new(), vec![snap.to_string()]);
        }
        for (p, state) in &bad {
            let lacks = missing.iter().any(|m| m.starts_with(p));
            let then = match state {
                State::Away if !there.contains_key(p) => Then::Nothing,
                // (the folder itself has all those files: they are its own, and a disk there is a new one)
                State::Away if !lacks && there.iter().any(|(q, (kind, _))| *kind != 'd' && q.starts_with(p)) => Then::Nothing,
                State::Away => Then::Keeps,
                _ if !lacks => Then::Has,
                // (but for what is in one that is away)
                _ => {
                    l.lacking |= missing.iter().any(|m| m.starts_with(p) && !under(m, &away));
                    l.then.remove(p);
                    continue;
                }
            };
            l.then.insert(p.clone(), then);
        }
    });
    dry.id = Default::default();
    Ok(Some(dry))
}

/// After a push onto a version that isn't the entry's (--force): others can have changed what is on a disk that is away, so the one that comes back isn't known.
pub(crate) fn unsure(dir: &Path) {
    change(dir, |l| l.then.retain(|_, then| *then != Then::Keeps));
}

/// The places of [`bad`], for a message.
pub(crate) fn named(dir: &Path) -> Option<String> {
    let all: Vec<_> = bad(dir).iter().map(|(p, _)| plain_path(&dir.join(p).to_string_lossy())).collect();
    (!all.is_empty()).then(|| all.join(", "))
}

/// Whether [`quiet`] found something missing at a place whose disk is there.
pub(crate) fn lacking(dir: &Path) -> bool {
    looked(dir).is_some_and(|l| l.lacking)
}

/// Whether a sync has to run once more, see [`fill`].
static FILL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// After the push of a path's folder in a sync: files may be missing at a place whose disk is there.
pub(crate) fn fill(dir: &Path) {
    if bad(dir).iter().any(|b| b.1 != State::Away) {
        FILL.store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

pub(crate) fn to_fill() -> bool {
    FILL.swap(false, std::sync::atomic::Ordering::Relaxed)
}

/// Set while a push stores what it read of a folder with [`bad`] places, which isn't what it publishes.
pub(crate) static PART: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// What a push of the folder publishes, `ours` being what was read of it: that, and what `head` has under the places of [`bad`] and the folder
/// doesn't, at volume path `root`. Refuses where a file there differs. `store`: as a version (else only its trees); one that has nothing new isn't
/// one ([`unchanged`]). `force`: such a file is the folder's.
#[allow(clippy::too_many_arguments)]
pub(crate) fn kept(s: &Session, dir: &Path, prefix: Option<&str>, head: &str, ours: SnapshotFile, force: bool, store: bool) -> Result<SnapshotFile> {
    let (all, root) = (bad(dir), prefix.map_or_else(|| VOL.to_string(), |p| format!("{VOL}/{p}")));
    let regions = outermost(&all);
    let nothing_new = unchanged(&ours);
    let repo = &s.c.indexed()?;
    let theirs = snapshot(repo, head)?;
    let (mut differ, mut edits, mut chains, mut count) = (vec![], vec![], BTreeMap::<PathBuf, rustic_core::repofile::Node>::new(), 0);
    let mut then = BTreeMap::new();
    let volume = |p: &Path| Path::new(&root[1..]).join(p);
    for (p, state) in &regions {
        let at = format!("{root}/{}", p.to_str().ok_or_else(|| anyhow!("{} has a name that isn't UTF-8, and its disk isn't the one of the last sync: nothing was pushed", dir.join(p).display()))?);
        let (h, o) = (node_at(repo, &theirs, &at)?, node_at(repo, &ours, &at)?);
        let inside: Vec<_> = all.iter().filter(|b| b.0.starts_with(p)).cloned().collect();
        let away = *state == State::Away;
        let Some(h) = h else {
            // (HEAD has nothing there. A disk that comes back is a new one then)
            then.extend(inside.into_iter().filter(|b| b.1 != State::Away || o.is_none()).map(|b| (b.0, if b.1 == State::Away { Then::Nothing } else { Then::Has })));
            continue;
        };
        // (a file where the folder was that the place is in: HEAD's can't stay beside it)
        if let Some(file) = in_file(repo, &ours, &root, p)? {
            differ.push(file.to_string_lossy().into_owned());
            continue;
        }
        let mut c = Compare { repo, force, edits: vec![], differ: vec![], own: false };
        match &o {
            None => {
                count += entries(repo, &h)?;
                // (its folder, and those above that are missing too, without what else HEAD has in them)
                let top = p.ancestors().take_while(|a| !a.as_os_str().is_empty()).filter_map(|a| a.to_str().map(|t| (a, t)))
                    .map(|(a, t)| node_at(repo, &ours, &format!("{root}/{t}")).map(|n| n.is_none().then(|| a.to_path_buf())))
                    .collect::<Result<Vec<_>>>()?.into_iter().flatten().last().expect("the place itself is missing");
                if !chains.contains_key(&top) {
                    let n = node_at(repo, &theirs, &format!("{root}/{}", top.display()))?.ok_or_else(|| anyhow!("HEAD has no /{}", top.display()))?;
                    let wanted: Vec<PathBuf> = regions.iter().map(|r| r.0.clone()).collect();
                    chains.insert(top.clone(), trimmed(repo, n, &top, &wanted)?);
                }
            }
            // (the empty file that a mounted one was put on)
            Some(o) if away && h.is_file() && o.is_file() && o.meta.size == 0 => edits.push((p.clone(), h.clone())),
            Some(o) => {
                c.nodes(&h, o, Path::new(""))?;
                for e in &c.edits {
                    count += entries(repo, e.node.as_ref().expect("only what is missing"))?;
                }
                if h.is_dir() && o.is_dir() && c.differ.is_empty() && (away || !c.edits.is_empty()) {
                    // (its folder is the disk's own, which is away: HEAD's)
                    let mut n = if away { h.clone() } else { o.clone() };
                    let sub = o.subtree.ok_or_else(|| anyhow!("no tree at {at}"))?;
                    n.subtree = Some(if c.edits.is_empty() { sub } else { repo.edit_tree_paths(sub, &c.edits).map_err(|e| said!(e, "{e}"))? });
                    edits.push((p.clone(), n));
                }
            }
        }
        differ.extend(c.differ.iter().map(|f| p.join(f).to_string_lossy().into_owned()));
        let whole = o.is_some() && c.edits.is_empty() && !edits.iter().any(|e| e.0 == *p && away && h.is_file());
        let own = away && whole && entries(repo, &h)? > 0;
        for (q, st) in inside {
            match st {
                // (as in `quiet`)
                State::Away if own && q == *p => drop(then.insert(q, Then::Nothing)),
                State::Away if !c.own => drop(then.insert(q, Then::Keeps)),
                State::Away => {}
                _ if whole => drop(then.insert(q, Then::Has)),
                _ => {}
            }
        }
    }
    if !differ.is_empty() {
        let hit = regions.iter().filter(|r| differ.iter().any(|f| Path::new(f).starts_with(&r.0) || r.0.starts_with(f))).cloned().collect();
        return Err(Stop::Differs { dir: dir.to_path_buf(), prefix: prefix.map(String::from), places: hit, files: differ, force }.into());
    }
    // (of the next version too, once that has its id: see `also`)
    change(dir, |l| (l.then, l.of) = (then, vec![head.to_string()]));
    if nothing_new && edits.is_empty() && chains.is_empty() {
        return Ok(ours);
    }
    let mut snap = ours;
    if !edits.is_empty() || !chains.is_empty() {
        let edits: Vec<_> = edits.into_iter().chain(chains).map(|(p, n)| rustic_core::PathEdit { path: volume(&p), node: Some(n) }).collect();
        // (the trees just written are in an index that is read anew)
        snap.tree = s.c.indexed()?.edit_tree_paths(snap.tree, &edits).map_err(|e| said!(e, "{e}"))?;
    }
    if !store {
        return Ok(snap);
    }
    let repo = &s.c.indexed()?;
    if theirs.description == snap.description && (snap.tree == theirs.tree || same_entries(repo, theirs.tree, snap.tree)?) {
        snap.id = Default::default();
        return Ok(snap);
    }
    if let Some(m) = snap.summary.as_mut() {
        // (how many files the version has: see `deleted_since_at`)
        m.total_files_processed += count;
    }
    let mut tags = rustic_core::StringList::default();
    for t in snap.tags.iter().filter(|t| *t != "part") {
        tags.add(t.clone());
    }
    snap.tags = tags;
    snap.id = repo.save_snapshot(&snap).map_err(|e| said!(e, "save snapshot: {e}"))?;
    Ok(snap)
}

/// What is no folder in the version `ours`, above the place `p`: that can't be there then.
fn in_file<S: rustic_core::IndexedTree>(repo: &Repository<S>, ours: &SnapshotFile, root: &str, p: &Path) -> Result<Option<PathBuf>> {
    for a in p.ancestors().skip(1).filter(|a| !a.as_os_str().is_empty()) {
        if let Some(n) = node_at(repo, ours, &format!("{root}/{}", a.display()))? {
            return Ok((!n.is_dir()).then(|| a.to_path_buf()));
        }
    }
    Ok(None)
}

/// How many files the node is, or has below it.
fn entries<S: rustic_core::IndexedTree>(repo: &Repository<S>, n: &rustic_core::repofile::Node) -> Result<u64> {
    if !n.is_dir() {
        return Ok(1);
    }
    let mut o = LsOptions::default();
    o.recursive = true;
    let mut files = 0;
    for item in repo.ls(n, &o).map_err(|e| said!(e, "{e}"))? {
        files += u64::from(!item.map_err(|e| said!(e, "{e}"))?.1.is_dir());
    }
    Ok(files)
}

/// HEAD's folder `n` at `at`, with nothing in it but the places of `wanted` and the folders that they are in.
fn trimmed<S: rustic_core::IndexedTree>(repo: &Repository<S>, mut n: rustic_core::repofile::Node, at: &Path, wanted: &[PathBuf]) -> Result<rustic_core::repofile::Node> {
    let mut edits = vec![];
    let mut stack: Vec<(PathBuf, Option<rustic_core::TreeId>)> = if wanted.iter().any(|w| w == at) { vec![] } else { vec![(PathBuf::new(), n.subtree)] };
    while let Some((rel, id)) = stack.pop() {
        let Some(id) = id else { continue };
        for c in repo.get_tree(&id).map_err(|e| said!(e, "{e}"))?.nodes {
            let below = rel.join(c.name());
            let path = at.join(&below);
            if wanted.contains(&path) {
                continue;
            }
            if c.is_dir() && wanted.iter().any(|w| w.starts_with(&path)) {
                stack.push((below, c.subtree));
            } else {
                edits.push(rustic_core::PathEdit { path: below, node: None });
            }
        }
    }
    if let (Some(id), false) = (n.subtree, edits.is_empty()) {
        n.subtree = Some(repo.edit_tree_paths(id, &edits).map_err(|e| said!(e, "{e}"))?);
    }
    Ok(n)
}

struct Compare<'a, S> {
    repo: &'a Repository<S>,
    /// A file that differs is the folder's. (Not where HEAD has a folder: what is in that one would go)
    force: bool,
    /// What HEAD has and the folder doesn't, each with all that is in it
    edits: Vec<rustic_core::PathEdit>,
    differ: Vec<PathBuf>,
    /// Whether the folder has something that HEAD doesn't
    own: bool,
}

impl<S: rustic_core::IndexedTree> Compare<'_, S> {
    fn nodes(&mut self, h: &rustic_core::repofile::Node, o: &rustic_core::repofile::Node, at: &Path) -> Result<()> {
        if !(h.is_dir() && o.is_dir()) {
            // (not when it was written, nor who owns it)
            if (!self.force || h.is_dir()) && (&h.node_type, &h.content, h.meta.mode, node_xattrs(h)) != (&o.node_type, &o.content, o.meta.mode, node_xattrs(o)) {
                self.differ.push(at.to_path_buf());
            }
            return Ok(());
        }
        let (Some(a), Some(b)) = (h.subtree, o.subtree) else { return Ok(()) };
        if a == b {
            return Ok(());
        }
        let load = |id| Ok::<_, anyhow::Error>(self.repo.get_tree(&id).map_err(|e| said!(e, "{e}"))?.nodes);
        let (a, b) = (load(a)?, load(b)?);
        self.own |= b.iter().any(|o| !a.iter().any(|h| h.name() == o.name()));
        let mine: std::collections::HashMap<_, _> = b.iter().map(|n| (n.name().to_os_string(), n)).collect();
        for h in &a {
            let at = at.join(h.name());
            match mine.get(&h.name().to_os_string()) {
                Some(o) => self.nodes(h, o, &at)?,
                None => self.edits.push(rustic_core::PathEdit { path: at, node: Some(h.clone()) }),
            }
        }
        Ok(())
    }
}

/// Whether the version `snap` has a folder at every one of those places that is there: else a pull of it would remove that folder.
pub(crate) fn all_in(s: &Session, dir: &Path, snap: &str) -> Result<bool> {
    let (repo, folder) = (s.repo()?, inside(dir).at("can't read", dir)?);
    let sn = snapshot(repo, snap)?;
    for (p, _) in bad(dir).into_iter().filter(|b| b.1 != State::Away) {
        if !p.to_str().map_or(Ok(None), |p| node_at(repo, &sn, &format!("{VOL}/{p}")))?.is_some_and(|n| n.is_dir() == folder.join(&p).is_dir()) {
            return Ok(false);
        }
    }
    Ok(true)
}

/// The merge's base without what it has under those places: so that part is merged two-way.
pub(crate) fn less(repo: &Repo, tree: rustic_core::TreeId, dir: &Path) -> Result<rustic_core::TreeId> {
    let mut edits = vec![];
    for (p, _) in outermost(&bad(dir)) {
        let path = Path::new(&VOL[1..]).join(&p);
        // (what isn't there can't be taken out)
        let (mut id, mut there) = (Some(tree), true);
        for c in path.components() {
            let n = match id {
                Some(t) => repo.get_tree(&t).map_err(|e| said!(e, "{e}"))?.nodes.into_iter().find(|n| n.name() == c.as_os_str()),
                None => None,
            };
            there = n.is_some();
            id = n.and_then(|n| n.subtree);
        }
        if there {
            edits.push(rustic_core::PathEdit { path, node: None });
        }
    }
    if edits.is_empty() { Ok(tree) } else { repo.edit_tree_paths(tree, &edits).map_err(|e| said!(e, "{e}")) }
}

/// The folder has all of the version `of` now (a pull's, or what a merge stored of it): so do all its places that are there. Those whose disk is away have
/// it only when nothing changed there between `base`, which the disk has, and that version; without one, that isn't so.
/// `filled`: what is missing was written into the folder itself, which has no other disk there any more.
pub(crate) fn has_all(s: &Session, dir: &Path, prefix: Option<&str>, of: &str, base: Option<&str>, filled: bool) -> Result<()> {
    let root = prefix.filter(|p| !p.is_empty()).map_or_else(|| VOL.to_string(), |p| format!("{VOL}/{p}"));
    let mut then = BTreeMap::new();
    for (p, state) in bad(dir) {
        if state != State::Away {
            then.insert(p, Then::Has);
        } else if filled {
            then.insert(p, Then::Nothing);
        } else if let (Some(base), Some(at)) = (base, p.to_str()) {
            let at = format!("{root}/{at}");
            let repo = &s.c.indexed()?;
            let (a, b) = (node_at(repo, &snapshot(repo, base)?, &at)?, node_at(repo, &snapshot(repo, of)?, &at)?);
            match (a, b) {
                (_, None) => drop(then.insert(p, Then::Nothing)),
                (Some(a), Some(b)) if entry_key(&a) == entry_key(&b) && match (a.subtree, b.subtree) {
                    (Some(a), Some(b)) => a == b || same_entries(repo, a, b)?,
                    (a, b) => a == b,
                } => drop(then.insert(p, Then::Keeps)),
                _ => {}
            }
        }
    }
    change(dir, |l| (l.then, l.of) = (then, vec![of.to_string()]));
    Ok(())
}

/// Refuses when a pull with --delete, which restores `listed`, would remove something under one of those places.
pub(crate) fn no_extra(dir: &Path, listed: impl Iterator<Item = PathBuf>) -> Result<()> {
    let here: Vec<PathBuf> = bad(dir).into_iter().filter(|b| b.1 != State::Away).map(|b| b.0).collect();
    if here.is_empty() {
        return Ok(());
    }
    let listed: std::collections::BTreeSet<PathBuf> = listed.filter(|p| under(p, &here)).collect();
    let folder = inside(dir).at("can't read", dir)?;
    let (mut stack, mut extra) = (outermost(&bad(dir)).into_iter().map(|b| b.0).filter(|p| here.contains(p)).collect::<Vec<_>>(), vec![]);
    while let Some(rel) = stack.pop() {
        let (at, own) = (folder.join(&rel), dir.join(&rel));
        if !listed.contains(&rel) {
            // (its folder itself stays in any case: it can't be removed)
            extra.push(rel.to_string_lossy().into_owned());
        } else if at.is_dir() && !at.is_symlink() {
            for e in std::fs::read_dir(&at).at("can't read", &own)? {
                stack.push(rel.join(e.at("can't read", &own)?.file_name()));
            }
        }
    }
    if extra.is_empty() { Ok(()) } else { Err(Stop::Extra { dir: dir.to_path_buf(), files: extra }.into()) }
}

/// The largest that an entry's list can get ([`reserve_note`]).
pub(crate) fn largest(dir: &Path) -> (Vec<Place>, usize) {
    let l = looked(dir).unwrap_or_default();
    let tag = Some("0".repeat(32));
    let id = PlaceId { inode: u64::MAX, born_ns: Some(i64::MIN), mount: Some("0".repeat(64)), tag: tag.clone(), or_tag: tag, old_tag: true };
    let paths: std::collections::BTreeSet<String> = l.found.iter().map(|f| written(&f.rel)).chain(l.was.iter().map(|p| p.path.clone())).collect();
    (paths.into_iter().map(|path| Place { path, id: Some(id.clone()) }).collect(), l.tags.len())
}

/// The tags with which places are those of the folder's entry.
#[cfg(target_os = "linux")]
pub(crate) fn tags(dir: &Path) -> Vec<String> {
    looked(dir).map(|l| l.tags.iter().filter(|t| !l.is_bad(t.0)).map(|t| t.1.clone()).collect()).unwrap_or_default()
}

/// The places that get a tag, and which, for [`give`].
#[cfg(target_os = "linux")]
#[derive(Default)]
pub(crate) struct Give(Vec<(PathBuf, String)>);

/// What the folder's next entry, of the version `of`, says of its places: `tag` is the one that they get. One that isn't known gets a tag of its own: with
/// `tag` it would be that of the entry before, by the note of a version that doesn't become HEAD. `anyway`: see [`write_tag_anyway`].
#[cfg(target_os = "linux")]
pub(crate) fn next(dir: &Path, client: &str, of: Option<&str>, tag: &str, anyway: bool) -> Result<(Vec<Place>, Give)> {
    if looked(dir).is_none() {
        judge(dir, None, &[], true)?;
    }
    let l = looked(dir).unwrap_or_default();
    let (mut all, mut give) = (vec![], Give::default());
    let then = |p: &Path| l.then_for(p, of);
    for p in &l.was {
        let rel = unwritten(p.path.as_bytes());
        if l.found.iter().any(|f| f.rel == rel) {
            continue;
        }
        // (one in a disk that is away goes with it)
        let of = l.bad.iter().find(|b| b.1 == State::Away && rel.starts_with(&b.0)).map_or(&*rel, |b| &*b.0);
        match then(of) {
            Some(Then::Nothing) => {}
            Some(_) => all.push(p.clone()),
            None => all.push(Place { path: p.path.clone(), id: None }),
        }
    }
    for f in &l.found {
        let known = !l.is_bad(&f.rel);
        let (good, tag) = (known || then(&f.rel) == Some(Then::Has), if known { tag.to_string() } else { random_name() });
        let mut place = Place { path: written(&f.rel), id: None };
        let mut id = PlaceId { inode: f.inode, born_ns: f.born_ns, mount: f.mount.clone(), ..Default::default() };
        if good && f.file {
            place.id = Some(id);
        } else if let Some(at) = system::top(dir, &l.held, &f.rel).filter(|_| good) {
            // (as in `next_tag`)
            if let Ok((inode, born)) = stat_which(at.held.as_deref(), &at.path, true) {
                (id.inode, id.born_ns) = (inode, ns(born));
            }
            let had = read_tag(&at, client).ok().flatten();
            // (a tag alone doesn't tell it from a copy: see `same_one`)
            if id.born_ns.is_none() {
            } else if had.as_deref() != Some(&*tag) {
                let tried = had.clone().unwrap_or_else(random_name);
                let wrote = if anyway { write_tag_anyway(&at, client, &tried) } else { write_tag(&at, client, &tried) }.and_then(|()| flush_tag(&at));
                match wrote {
                    Ok(()) => {
                        id.tag = Some(tag.clone());
                        give.0.push((f.rel.clone(), tag));
                    }
                    Err(e) if no_tag_yet(&e) && had.is_some() && l.tags.get(&f.rel) == had.as_ref() => (id.tag, id.old_tag) = (had, true),
                    Err(e) if no_tag_yet(&e) || matches!(e.raw_os_error(), Some(libc::ENOTSUP | libc::ENOSYS)) => {}
                    Err(e) => return Err(e).at_with(&at.path, || format!("the tag of {} can't be written", at.path.display())).map_err(Into::into),
                }
            } else {
                id.tag = had;
            }
            place.id = Some(id);
        }
        all.push(place);
    }
    all.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((all, give))
}

/// Gives the places of `next` their tags, and says in `all` which can have either ([`PlaceId::or_tag`]): whether any can. `all`: see [`next`].
#[cfg(target_os = "linux")]
pub(crate) fn give(dir: &Path, client: &str, next: &Give, all: &mut [Place], anyway: bool) -> Result<bool> {
    let l = looked(dir).unwrap_or_default();
    let mut unsure = false;
    for (rel, tag) in &next.0 {
        // (the one whose files were read, wherever it is by now)
        let Some(at) = system::top(dir, &l.held, rel) else { continue };
        let done = if anyway { write_tag_anyway(&at, client, tag) } else { write_tag(&at, client, tag) }.and_then(|()| flush_tag(&at));
        match done {
            Ok(()) => change(dir, |l| drop(l.tags.insert(rel.clone(), tag.clone()))),
            Err(e) if no_tag_yet(&e) => {
                if let Some(id) = all.iter_mut().find(|p| p.path == written(rel)).and_then(|p| p.id.as_mut()) {
                    id.or_tag = l.tags.get(rel).cloned();
                }
                unsure = true;
            }
            Err(e) => return Err(e).at_with(&at.path, || format!("the tag of {} can't be written", at.path.display())).map_err(Into::into),
        }
    }
    Ok(unsure)
}

/// The places get back the tags `tags` that they had: what was noted didn't become HEAD. (One that doesn't isn't known then)
pub(crate) fn give_back(dir: &Path, client: &str, tags: &BTreeMap<PathBuf, String>) {
    #[cfg(target_os = "linux")]
    for (rel, tag) in tags {
        let Some(at) = looked(dir).and_then(|l| system::top(dir, &l.held, rel)) else { continue };
        if read_tag(&at, client).ok().flatten().as_ref() != Some(tag) && write_tag(&at, client, tag).and_then(|()| flush_tag(&at)).is_ok() {
            change(dir, |l| drop(l.tags.insert(rel.clone(), tag.clone())));
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = (dir, client, tags);
}

pub(crate) fn tagged_places(dir: &Path) -> BTreeMap<PathBuf, String> {
    looked(dir).map(|l| l.tags).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(rel: &str, inode: u64, born: i64) -> Found {
        Found { rel: rel.into(), inode, born_ns: Some(born), mount: Some("b:7".into()), ..Default::default() }
    }

    fn of(rel: &str, id: PlaceId) -> Place {
        Place { path: rel.into(), id: Some(id) }
    }

    fn states(was: &[Place], now: &[Found], tag: Option<&str>, or: &[String], enough: bool) -> Vec<(String, State)> {
        compare(was, now, or, enough, |_| tag.map(String::from)).bad.into_iter().map(|(p, s)| (p.display().to_string(), s)).collect()
    }

    #[test]
    fn places_of_another_filesystem() {
        let f = |rel: &str, dev| Found { rel: rel.into(), dev, ..Default::default() };
        // (b is the folder's own filesystem, bound there; a/in is counted with a, whatever it is of)
        let all = [f("a", 2), f("a/in", 3), f("a/own", 1), f("b", 1), f("b/c", 2), f("ab", 2)];
        let names: Vec<_> = apart(1, &all).iter().map(|f| f.rel.display().to_string()).collect();
        assert_eq!(names, ["a", "b/c", "ab"]);
    }

    #[test]
    fn each_place_is_the_one_of_the_entry_or_says_why_not() {
        let id = PlaceId { inode: 2, born_ns: Some(5), tag: Some("t".into()), ..Default::default() };
        let was = [of("data", id.clone())];
        let now = [at("data", 2, 5)];
        assert_eq!(states(&was, &now, Some("t"), &[], true), []);
        let one = |s| vec![("data".to_string(), s)];
        assert_eq!(states(&was, &[], None, &[], true), one(State::Away));
        assert_eq!(states(&[], &now, Some("t"), &[], true), one(State::New));
        // (an older state of it; another one with the same numbers; one that was made anew)
        assert_eq!(states(&was, &now, Some("older"), &[], true), one(State::Another));
        assert_eq!(states(&was, &now, None, &[], true), one(State::Another));
        assert_eq!(states(&was, &[at("data", 2, 6)], Some("t"), &[], true), one(State::Another));
        assert_eq!(states(&was, &[at("data", 3, 5)], Some("t"), &[], true), one(State::Another));
        // (a push that was stopped before HEAD moved gave it another tag)
        assert_eq!(states(&was, &now, Some("noted"), &["noted".into()], true), []);
        let or = [of("data", PlaceId { or_tag: Some("o".into()), ..id.clone() })];
        assert_eq!(states(&or, &now, Some("o"), &[], true), []);
        // (not renewed: enough for a push, not for a sync)
        let old = [of("data", PlaceId { old_tag: true, ..id.clone() })];
        assert_eq!(states(&old, &now, Some("t"), &[], true), []);
        assert_eq!(states(&old, &now, Some("t"), &[], false), one(State::Another));
        // (one that isn't known to have the version)
        assert_eq!(states(&[Place { path: "data".into(), id: None }], &now, Some("t"), &[], true), one(State::Another));
    }

    #[test]
    fn a_place_without_a_tag_is_known_by_its_mount() {
        let id = PlaceId { inode: 2, born_ns: Some(5), mount: Some("b:7".into()), ..Default::default() };
        let now = [at("data", 2, 5)];
        let other = [("data".to_string(), State::Another)];
        assert_eq!(states(&[of("data", id.clone())], &now, None, &[], true), []);
        // (an older copy of a disk has the same number, time and filesystem)
        assert_eq!(states(&[of("data", PlaceId { mount: Some("b:8".into()), ..id.clone() })], &now, None, &[], true), other);
        assert_eq!(states(&[of("data", PlaceId { mount: None, ..id.clone() })], &now, None, &[], true), other);
        assert_eq!(states(&[of("data", id.clone())], &[Found { mount: None, ..now[0].clone() }], None, &[], true), other);
        // (a filesystem that doesn't keep when its top was made: known on both sides or on neither, and with a tag it has to be known)
        let (timeless, nowhen) = (PlaceId { born_ns: None, ..id.clone() }, Found { born_ns: None, ..now[0].clone() });
        assert_eq!(states(&[of("data", timeless.clone())], &[nowhen.clone()], None, &[], true), []);
        assert_eq!(states(&[of("data", timeless.clone())], &now, None, &[], true), other);
        assert_eq!(states(&[of("data", id.clone())], &[nowhen.clone()], None, &[], true), other);
        assert_eq!(states(&[of("data", PlaceId { mount: Some("b:8".into()), ..timeless.clone() })], &[nowhen.clone()], None, &[], true), other);
        assert_eq!(states(&[of("data", PlaceId { tag: Some("t".into()), ..timeless })], &[nowhen], Some("t"), &[], true), other);
        // (one that can't be looked at)
        assert_eq!(states(&[of("data", PlaceId::default())], &[Found { rel: "data".into(), ..Default::default() }], None, &[], true), other);
    }

    #[test]
    fn a_disk_in_a_disk_that_is_away_isnt_named() {
        let was = [Place { path: "a".into(), id: None }, Place { path: "a/b".into(), id: None }, Place { path: "ab".into(), id: None }];
        assert_eq!(states(&was, &[], None, &[], true), [("a".to_string(), State::Away), ("ab".to_string(), State::Away)]);
        let bad = [(PathBuf::from("a"), State::New), (PathBuf::from("a/b"), State::Away), (PathBuf::from("ab"), State::New)];
        assert_eq!(outermost(&bad).iter().map(|b| b.0.display().to_string()).collect::<Vec<_>>(), ["a", "ab"]);
    }

    #[test]
    fn the_mounts_are_read_with_their_names() {
        let info = b"36 35 98:0 /mnt1 /mnt2 rw,noatime master:1 - ext3 /dev/root rw\n40 36 0:41 / /h/my\\040disk\\134x rw - tmpfs t rw\n\nnonsense\n";
        assert_eq!(mounts(info), [(36, PathBuf::from("/mnt2")), (40, PathBuf::from("/h/my disk\\x"))]);
    }

    #[cfg(unix)]
    #[test]
    fn a_path_is_written_exactly() {
        use std::os::unix::ffi::OsStrExt;
        for p in [&b"data"[..], b"a b/\xc3\xa9", b"x\\y", b"\xff\\377\n"] {
            let p = Path::new(std::ffi::OsStr::from_bytes(p));
            assert_eq!(unwritten(written(p).as_bytes()), p);
        }
        assert_eq!(written(Path::new("a b/é")), "a b/é");
    }
}
