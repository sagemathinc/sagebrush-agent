//! `forget`, `prune` and `squash` (#1082 PR ii): the hub's retention and removal commands. Each is a dry run unless
//! `--apply`, and prints the exact plan with a reason for every snapshot. The rules are in `retention.rs`; this file
//! reads the volume, applies the plan in an order that always leaves a readable repository, and is the only code that
//! deletes:
//!
//! 1. Take the volume's prune lease (`prune.lock`, create-only; an expired one is taken over by CAS on its ETag).
//! 2. Read HEAD (with its ETag), the forgotten list, every snapshot (with LastModified), `bases/` and the Trash, and
//!    the server's clock (R2's `Date` header): every age is measured on it, never on this host's clock.
//! 3. Plan. A dry run stops here.
//! 4. Re-read HEAD (exit 3 if it moved), then write the forgotten list (tombstones first, so a crash leaves a
//!    consistent view), and for squash take the lost entries out of the Trash.
//! 5. Delete the forgotten snapshots' files that may go (at once on the plain layout or with --immediate, else past
//!    the lock age), then drop their tombstones.
//! 6. Prune (rustic's, with the plan's kept set as the live set: every other snapshot counts as dropped even while
//!    its file exists). It writes new index files and repacked packs create-only, then deletes superseded index files,
//!    then (after HEAD's ETag is re-checked and HEAD's index list is set, by CAS, to the index files that remain) packs
//!    no remaining index names, each through [`Gate`]: by age on the server's clock (an index file younger than the
//!    threshold is one of the newest, always kept), and a refused delete (403/409) kept for the next run.
//!
//! The locked layout (#1044) isn't in this base: `--lock-age` states the bucket's lock age instead of
//! `Conf.locked`/`repo_op()`. When #1044 lands, the lock age comes from the volume's layout, the repository's keys
//! from `repo_op()`, and `--lock-age` goes.

use super::*;
use crate::refusal::{as_refused, of_read, of_storage, Cause};
use crate::retention::{self, Ages, Decision, Forgotten, Keep, PlanIn, Snap, Tombstone};
use rustic_core::{BytesList, FileType, Id, ReadBackend, RusticError, RusticResult, WriteBackend};
use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, OnceLock};

/// A command that stopped on purpose: `class` is what --json says (never a raw error), `code` the exit code.
#[derive(Debug)]
pub(crate) struct Stop {
    pub class: &'static str,
    pub msg: String,
    /// Who refused, when it stopped for that.
    pub by: Option<Refusal>,
}

impl std::fmt::Display for Stop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.msg)
    }
}

impl std::error::Error for Stop {}

/// [`stop`] for the rest of the CLI: an error with a fixed class for --json.
pub(crate) fn stop_err(class: &'static str, msg: impl Into<String>) -> anyhow::Error {
    stop(class, msg)
}

fn stop(class: &'static str, msg: impl Into<String>) -> anyhow::Error {
    Stop { class, msg: msg.into(), by: None }.into()
}

/// [`stop`] for the error `e`.
pub(crate) fn stop_for(class: &'static str, e: &(impl Cause + ?Sized), msg: impl Into<String>) -> anyhow::Error {
    Stop { class, msg: msg.into(), by: e.by() }.into()
}

// ---------- the repository's backend: deletes only through a plan's gate ----------

pub(crate) type GateSlot = OnceLock<Gate>;

/// Every repository sb-cloud opens goes through this. Without a gate (every command but forget, prune and squash) a
/// delete is refused. With one, a delete is the gate's decision, and packs and index files are written create-only.
#[derive(Clone)]
pub(crate) struct Guarded {
    inner: Arc<s3::S3Backend>,
    /// The storage server, whose clock is read before this process's first write (see [`write_start`]).
    clock: ClockSrc,
    gate: Option<Arc<GateSlot>>,
}

impl Guarded {
    pub fn new(inner: s3::S3Backend, gate: Option<Arc<GateSlot>>, clock: ClockSrc) -> Self {
        Guarded { inner: Arc::new(inner), gate, clock }
    }
    /// The storage server's clock, read once per process before its first write (under the lock, so every write
    /// starts after the reading, #1184).
    fn started(&self) -> RusticResult<()> {
        let mut start = WRITE_START.lock().unwrap_or_else(|e| e.into_inner());
        if start.is_none() {
            let t = server_date(&self.clock).map_err(|why| {
                RusticError::new(rustic_core::ErrorKind::Backend, "The storage server's clock couldn't be read, so nothing was written: {why}.")
                    .attach_context("why", why)
            })?;
            *start = Some(t);
        }
        Ok(())
    }
    fn gate(&self) -> RusticResult<&Gate> {
        match self.gate.as_ref().map(|g| g.get()) {
            Some(Some(g)) => Ok(g),
            Some(None) => Err(RusticError::new(rustic_core::ErrorKind::Backend, "Nothing is deleted or written before the plan is made.")),
            None => Err(RusticError::new(rustic_core::ErrorKind::Backend,
                "Deletes are refused here: only forget, prune and squash open a repository that may delete.")),
        }
    }
}

/// Tests, hooks build only: SBCLOUD_TEST_FAIL_READ=<pack id prefix> makes every read of such a pack fail, as a network
/// error would. `any@N`: only the command's Nth read of a pack, whichever that is, and stderr says that it did; `snapshot@N`:
/// of a snapshot file.
#[cfg(feature = "test-index-hooks")]
fn injected_read_failure(tpe: FileType, id: &Id) -> RusticResult<()> {
    static READS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let fails = match std::env::var("SBCLOUD_TEST_FAIL_READ") {
        Ok(p) if !p.is_empty() => match p.split_once('@') {
            Some((kind, n)) => {
                tpe == (if kind == "snapshot" { FileType::Snapshot } else { FileType::Pack })
                    && n.parse() == Ok(READS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1)
            }
            None => tpe == FileType::Pack && id.to_hex().starts_with(p.as_str()),
        },
        _ => false,
    };
    if !fails {
        return Ok(());
    }
    crate::say_err(&format!("(test: a read of {} {} fails)", if tpe == FileType::Pack { "pack" } else { "snapshot" }, &id.to_hex()[..8]));
    Err(RusticError::new(rustic_core::ErrorKind::Backend, "injected read failure (a test)"))
}
#[cfg(not(feature = "test-index-hooks"))]
fn injected_read_failure(_: FileType, _: &Id) -> RusticResult<()> {
    Ok(())
}

impl ReadBackend for Guarded {
    fn location(&self) -> String {
        self.inner.location()
    }
    fn list_with_size(&self, tpe: FileType) -> RusticResult<Vec<(Id, u32)>> {
        let all = self.inner.list_with_size(tpe)?;
        // (while an allow-list is set, the index files are exactly those: a verification against HEAD's list (or a
        //  list about to be published) never sees another index file, so none can hide a missing dependency)
        if tpe != FileType::Index {
            return Ok(all);
        }
        Ok(filter_index_ids(all, INDEX_ALLOW.lock().unwrap_or_else(|e| e.into_inner()).as_ref()))
    }
    fn read_full(&self, tpe: FileType, id: &Id) -> RusticResult<bytes::Bytes> {
        injected_read_failure(tpe, id)?;
        of_read(self.inner.read_full(tpe, id))
    }
    fn read_partial(&self, tpe: FileType, id: &Id, cacheable: bool, offset: u32, length: u32) -> RusticResult<bytes::Bytes> {
        injected_read_failure(tpe, id)?;
        of_read(self.inner.read_partial(tpe, id, cacheable, offset, length))
    }
    fn warmup_path(&self, tpe: FileType, id: &Id) -> String {
        self.inner.warmup_path(tpe, id)
    }
}

impl WriteBackend for Guarded {
    fn create(&self) -> RusticResult<()> {
        self.inner.create().map_err(of_storage)
    }
    fn write_bytes(&self, tpe: FileType, id: &Id, cacheable: bool, content: BytesList) -> RusticResult<()> {
        if self.gate.is_some() && matches!(tpe, FileType::Pack | FileType::Index) {
            return self.gate()?.create_only(tpe, id, content);
        }
        if tpe != FileType::Config {
            self.started()?;
        }
        // (tests: a push's packs and index files are stored, its snapshot not yet; a prune may run here)
        if tpe == FileType::Snapshot {
            crate::test_pause("SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT");
        }
        // (tests: a push's first packs are stored, no index file names them yet)
        if tpe == FileType::Index && WRITTEN_INDEX.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
            crate::test_pause("SBCLOUD_TEST_PAUSE_BEFORE_INDEX");
        }
        if tpe == FileType::Index {
            crate::marker::record_index(id.to_hex().as_str());
        }
        let size = content.size() as u64;
        self.inner.write_bytes(tpe, id, cacheable, content).map_err(of_storage)?;
        match tpe {
            FileType::Index => {
                WRITTEN_INDEX.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_hex().to_string());
            }
            FileType::Pack => {
                WRITTEN_PACKS.lock().unwrap_or_else(|e| e.into_inner()).insert(id.to_hex().to_string(), size);
            }
            _ => {}
        }
        Ok(())
    }
    fn remove(&self, tpe: FileType, id: &Id, _cacheable: bool) -> RusticResult<()> {
        self.gate()?.remove(tpe, id)
    }
}

/// Every index file this process wrote: a push's own, which its HEAD retry requires to be still there (#1184).
static WRITTEN_INDEX: std::sync::Mutex<std::collections::BTreeSet<String>> = std::sync::Mutex::new(std::collections::BTreeSet::new());

/// The index files this process wrote (see [`WRITTEN_INDEX`]).
pub(crate) fn written_index() -> std::collections::BTreeSet<String> {
    WRITTEN_INDEX.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// The index files a repository's listing shows, when set (see `Guarded::list_with_size`).
static INDEX_ALLOW: Mutex<Option<BTreeSet<String>>> = Mutex::new(None);

/// The index files a listing shows: only those in `allow` when it is set.
fn filter_index_ids(all: Vec<(Id, u32)>, allow: Option<&BTreeSet<String>>) -> Vec<(Id, u32)> {
    match allow {
        Some(a) => all.into_iter().filter(|(id, _)| a.contains(&id.to_hex().to_string())).collect(),
        None => all,
    }
}

/// Index listings show only `allow` (None: all) until set again.
pub(crate) fn set_index_allow(allow: Option<BTreeSet<String>>) {
    *INDEX_ALLOW.lock().unwrap_or_else(|e| e.into_inner()) = allow;
}

/// Every pack this process wrote, with its size: a publish requires each still stored at that size (#1184).
static WRITTEN_PACKS: Mutex<std::collections::BTreeMap<String, u64>> = Mutex::new(std::collections::BTreeMap::new());

/// The packs this process wrote (see [`WRITTEN_PACKS`]).
pub(crate) fn written_packs() -> std::collections::BTreeMap<String, u64> {
    WRITTEN_PACKS.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// The storage server's clock before this process's first write to the repository (None: it wrote nothing).
static WRITE_START: Mutex<Option<jiff::Timestamp>> = Mutex::new(None);

/// See [`WRITE_START`].
pub(crate) fn write_start() -> Option<jiff::Timestamp> {
    *WRITE_START.lock().unwrap_or_else(|e| e.into_inner())
}

/// The repository's key for a file, under the volume's prefix.
fn repo_key(tpe: FileType, hex: &str) -> Option<String> {
    Some(match tpe {
        FileType::Pack => format!("repo/data/{}/{hex}", &hex[..2]),
        FileType::Index => format!("repo/index/{hex}"),
        FileType::Snapshot => format!("repo/snapshots/{hex}"),
        _ => return None,
    })
}

/// A delete refused by the bucket (its lock: 403, or 409): kept, for the next run.
fn refused(e: &opendal::Error) -> bool {
    let t = e.to_string();
    e.kind() == opendal::ErrorKind::PermissionDenied || t.contains("status: 409") || t.contains("ObjectLocked")
}

/// What prune may delete, decided per object as rustic asks.
/// HEAD's new list after a prune: the replaced HEAD's, plus the index files this prune wrote, less those it retires
/// (sorted, never a listing). None when that would be empty: whatever the plan retired, HEAD's snapshot needs index
/// files, so nothing is published.
fn new_head_list(head_index: &[String], written: &[String], retired: &BTreeSet<String>) -> Option<Vec<String>> {
    let now: Vec<String> = head_index.iter().chain(written.iter()).filter(|h| !retired.contains(*h)).cloned()
        .collect::<BTreeSet<String>>().into_iter().collect();
    (!now.is_empty()).then_some(now)
}

/// Which of the index files a prune would retire (`retiring`) must stay: a retired file stays unless every pack it names
/// that stays (isn't in `packs_going`) is named by a file in the new list: HEAD's (`head_index`) less those retired, or
/// one of this prune's own (`own_packs`). One whose packs weren't recorded (`index_packs` has no entry) stays. Keeping one can
/// make another covered, so it runs to a fixed point (it shrinks the retired set each round, so it ends).
fn still_needed_index(retiring: &BTreeSet<String>, head_index: &[String], index_packs: &BTreeMap<String, BTreeSet<String>>,
                      own_packs: &BTreeMap<String, BTreeSet<String>>, packs_going: &BTreeSet<String>)
                      -> BTreeSet<String> {
    let mut going = retiring.clone();
    let mut kept = BTreeSet::new();
    loop {
        let covers = |p: &String| -> bool {
            head_index.iter().filter(|f| !going.contains(*f))
                .any(|f| index_packs.get(f).is_some_and(|ps| ps.contains(p)))
                || own_packs.values().any(|ps| ps.contains(p))
        };
        let uncovered: Vec<String> = going.iter()
            .filter(|g| index_packs.get(*g).map_or(true, |ps| ps.iter().any(|p| !packs_going.contains(p) && !covers(p))))
            .cloned().collect();
        if uncovered.is_empty() {
            return kept;
        }
        for u in uncovered {
            going.remove(&u);
            kept.insert(u);
        }
    }
}

/// Each pack of an index file's section, and its blobs.
fn pack_blobs(packs: &[rustic_core::repofile::IndexPack]) -> BTreeMap<String, Vec<rustic_core::BlobId>> {
    packs.iter().map(|p| (p.id.to_hex().to_string(), p.blobs.iter().map(|b| b.id).collect())).collect()
}

/// An index file read after the plan: the packs it names live (readers find blobs only in these) and the packs it
/// marks to delete later (named, so kept by this run, but no reader finds a blob in one), each with its blobs.
pub(crate) struct IndexRead<B = rustic_core::BlobId> {
    pub live: BTreeMap<String, Vec<B>>,
    pub marked: BTreeMap<String, Vec<B>>,
}

impl<B> IndexRead<B> {
    fn named(&self) -> impl Iterator<Item = &String> {
        self.live.keys().chain(self.marked.keys())
    }
}

/// The packs each of this prune's own files covers, for `still_needed_index`: those it names live, and those it marks
/// to delete unless `outside` holds them (a marked pack's blobs are unused: no reader needs a copy of them, so a file
/// naming it live may retire; one `copies_outside_head` holds isn't, and readers don't find blobs in a marked pack).
fn coverage_packs<B>(own: &BTreeMap<String, IndexRead<B>>, outside: &BTreeSet<String>) -> BTreeMap<String, BTreeSet<String>> {
    own.iter().map(|(w, r)| (w.clone(), r.live.keys().chain(r.marked.keys().filter(|p| !outside.contains(*p))).cloned().collect()))
        .collect()
}

/// Which of the `candidates` (packs about to be deleted, or marked to delete by this prune's own files; each with its
/// blobs) hold a blob whose other live copy is only in a pack the new list doesn't show: named live by an index file
/// outside HEAD's list (`listed`: each listed index file before the prune, its live packs and their blobs), with the
/// blob not live in any file the new list keeps (HEAD's less the `retiring`, plus this prune's own, `own_live`).
/// Rustic's plan sees every listed file, so it may keep that copy and let the visible one go: such a pack is neither
/// deleted nor counted as covering, and HEAD's snapshot still finds the blob.
fn copies_outside_head<B: Ord + Clone>(head_index: &[String], retiring: &BTreeSet<String>,
                                       listed: &BTreeMap<String, BTreeMap<String, Vec<B>>>,
                                       own_live: &BTreeMap<String, Vec<B>>,
                                       candidates: &BTreeMap<String, Vec<B>>) -> BTreeSet<String> {
    let mut visible: BTreeSet<&B> = own_live.values().flatten().collect();
    for f in head_index.iter().filter(|f| !retiring.contains(*f)) {
        if let Some(ps) = listed.get(f) {
            visible.extend(ps.values().flatten());
        }
    }
    let mut outside: BTreeSet<&B> = BTreeSet::new();
    for ps in listed.iter().filter(|(f, _)| !head_index.contains(f)).map(|(_, ps)| ps) {
        for (_, bs) in ps.iter().filter(|(p, _)| !candidates.contains_key(*p)) {
            outside.extend(bs.iter().filter(|b| !visible.contains(b)));
        }
    }
    candidates.iter().filter(|(_, bs)| bs.iter().any(|b| outside.contains(b))).map(|(p, _)| p.clone()).collect()
}

pub(crate) struct Gate {
    op: opendal::Operator,
    head_etag: String,
    clock: Clock,
    ages: Ages,
    /// Packs' and index files' LastModified, listed before planning (anything newer is too new).
    modified: BTreeMap<String, Option<jiff::Timestamp>>,
    sizes: BTreeMap<String, u64>,
    /// Each index file before the prune, and the packs it names.
    index_packs: BTreeMap<String, BTreeSet<String>>,
    /// Each index file before the prune, the packs it names live, and their blobs.
    index_blobs: BTreeMap<String, BTreeMap<String, Vec<rustic_core::BlobId>>>,
    st: Mutex<GateState>,
}

#[derive(Default, Debug)]
struct GateState {
    index_checked: bool,
    /// HEAD isn't, or can't be shown to be, as this prune found or left it: nothing more is deleted, exit 3. `Moved` only when a
    /// change was seen.
    head_moved: Option<StaleReason>,
    /// HEAD's new list of index files would have been empty, with HEAD at the same version.
    no_list: bool,
    /// The volume's lease was lost after the compare-and-swap (it expired, and someone else took it): nothing more
    /// is deleted, exit 3.
    lease_lost: bool,
    /// One of this prune's own index files isn't stored as it was written: HEAD wasn't moved and nothing was deleted, exit 3.
    /// (Which one, and why.)
    own_unread: Option<(String, String)>,
    /// The re-check right before the pack deletes couldn't be done (index/ or HEAD unreadable, HEAD malformed): every
    /// pack was kept, exit 3.
    inconclusive: bool,
    /// Packs allowed to go, deleted by `finish`.
    pending: Vec<(String, String)>,
    /// Index files allowed to go, deleted by `finish` only once HEAD's index list no longer names them (its CAS won).
    pending_index: Vec<(String, String)>,
    /// The index files this prune wrote: HEAD's new list is the replaced HEAD's, plus these, less the retired.
    written_index: BTreeSet<String>,
    /// HEAD's index list was rewritten.
    head_index: bool,
    deleted_index: BTreeSet<String>,
    packs_deleted: u64,
    pack_bytes_deleted: u64,
    index_deleted: u64,
    packs_kept: BTreeMap<&'static str, u64>,
    pack_bytes_kept: u64,
    index_kept: BTreeMap<&'static str, u64>,
}

impl GateState {
    /// Why something is kept once `head_moved` is set.
    fn head_stop(&self) -> &'static str {
        match self.head_moved {
            Some(StaleReason::Moved) => "head-moved",
            _ if self.no_list => "no-index-list",
            _ => "head-unread",
        }
    }
}

impl Gate {
    fn create_only(&self, tpe: FileType, id: &Id, content: BytesList) -> RusticResult<()> {
        let key = repo_key(tpe, &id.to_hex()).expect("a pack or index");
        let buf: Vec<bytes::Bytes> = content.into_vec();
        if tpe == FileType::Index {
            self.st.lock().unwrap().written_index.insert(id.to_hex().to_string());
        }
        // (content-addressed: an object already there under this id holds these bytes)
        rt().block_on(async {
            match self.op.write_with(&key, buf).if_not_exists(true).await {
                Ok(_) => Ok(()),
                Err(e) if e.kind() == opendal::ErrorKind::ConditionNotMatch => Ok(()),
                Err(e) => Err(as_refused(&e, RusticError::new(rustic_core::ErrorKind::Backend, "Writing a {what} failed: {kind}.")
                    .attach_context("what", if tpe == FileType::Pack { "pack" } else { "index file" })
                    .attach_context("kind", e.kind().to_string()))),
            }
        })
    }

    fn remove(&self, tpe: FileType, id: &Id) -> RusticResult<()> {
        let hex = id.to_hex().to_string();
        let (kind, key) = match tpe {
            FileType::Pack => ("pack", repo_key(tpe, &hex).unwrap()),
            FileType::Index => ("index", repo_key(tpe, &hex).unwrap()),
            _ => return Err(RusticError::new(rustic_core::ErrorKind::Backend, "Prune deletes packs and index files only.")),
        };
        let mut st = self.st.lock().unwrap();
        if st.head_moved.is_some() {
            let why = st.head_stop();
            self.keep(&mut st, kind, &key, why);
            return Ok(());
        }
        // (HEAD re-read before the first index file is deleted: a push that moved it meanwhile may use what was
        //  planned as dropped)
        if kind == "index" && !st.index_checked {
            st.index_checked = true;
            test_pause("SBCLOUD_TEST_PAUSE_BEFORE_INDEX_DELETES");
            st.head_moved = head_changed(&self.op, &self.head_etag);
            if st.head_moved.is_some() {
                let why = st.head_stop();
                self.keep(&mut st, kind, &key, why);
                return Ok(());
            }
        }
        if kind == "pack" && self.named(&st, &hex) {
            self.keep(&mut st, kind, &key, "named");
            return Ok(());
        }
        // (an index file younger than the threshold is one of the newest: always kept)
        if !self.ages.may_delete(self.modified.get(&key).copied().flatten(), self.clock.now()) {
            self.keep(&mut st, kind, &key, if kind == "pack" { "grace" } else { "newest" });
            return Ok(());
        }
        if kind == "pack" {
            // (packs go last, in `finish`: after HEAD names the index files that remain, so a reader that loads
            //  HEAD's list (and a stale local copy of an index file prune deleted) never looks for a deleted pack)
            st.pending.push((hex, key));
            return Ok(());
        }
        // (index files go in `finish` too, and only after this prune's compare-and-swap of HEAD's index list won: a
        //  push that loaded one then either published first (the CAS loses and nothing is deleted) or loses its own
        //  CAS to this one. No order leaves a HEAD naming a removed index file. For the packs' plan it counts as gone)
        st.deleted_index.insert(hex.clone());
        st.pending_index.push((hex, key));
        Ok(())
    }

    fn keep(&self, st: &mut GateState, kind: &str, key: &str, why: &'static str) {
        if kind == "pack" {
            *st.packs_kept.entry(why).or_default() += 1;
            st.pack_bytes_kept += self.sizes.get(key).copied().unwrap_or(0);
        } else {
            *st.index_kept.entry(why).or_default() += 1;
        }
    }

    /// The index files index/ lists now, or HEAD's list names now, that this prune didn't know when it planned (one
    /// it read then, or wrote itself): written since, by a push or an add-only repair. None: index/ or HEAD couldn't
    /// be read, so nothing is known and nothing is deleted on a guess.
    fn unknown_index(&self, st: &GateState) -> Option<BTreeSet<String>> {
        let known = |id: &str| self.index_packs.contains_key(id) || st.written_index.contains(id) || st.deleted_index.contains(id);
        let listed = list_meta(&self.op, "repo/index/").ok()?;
        let mut out: BTreeSet<String> = listed.iter().filter_map(|(k, _, _)| k.rsplit('/').next())
            .filter(|id| !known(id)).map(str::to_string).collect();
        // (HEAD must parse, with a usable index list: anything else is inconclusive, as a failed read is)
        let head = crate::parse_head(&rt().block_on(self.op.read("HEAD")).ok()?.to_vec()).ok()?;
        if head.index_missing || head.index.is_empty() {
            return None;
        }
        out.extend(head.index.into_iter().filter(|id| !known(id)));
        Some(out)
    }

    /// An error unless index file `id` is stored with the bytes that its id is the hash of (read from the storage: the
    /// repository's own read can come from this machine's cache, which has what was written).
    fn stored_index(&self, id: &str) -> Result<()> {
        use sha2::Digest;
        let b = rt().block_on(self.op.read(&format!("repo/index/{id}"))).map_err(|e| said!(e, "repo/index/{id} can't be read: {}", e.kind()))?;
        let hash = hex::encode(sha2::Sha256::digest(b.to_vec()));
        if hash == id { Ok(()) } else { Err(anyhow!("repo/index/{id} holds other bytes: nothing names it, so delete it first")) }
    }

    /// A remaining index file (one that was there before the prune and wasn't deleted) names the pack.
    fn named(&self, st: &GateState, hex: &str) -> bool {
        self.index_packs.iter().any(|(ix, packs)| !st.deleted_index.contains(ix) && packs.contains(hex))
    }

    /// [`head_changed`] by content: None while HEAD, read now, is `expect` (snapshot, generation and index list).
    fn head_isnt(&self, expect: &Head) -> Option<StaleReason> {
        let read = match rt().block_on(self.op.read("HEAD")) {
            Ok(b) => crate::parse_head(&b.to_vec()).ok(),
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => return Some(StaleReason::Moved),
            Err(_) => None,
        };
        #[cfg(feature = "test-index-hooks")]
        let read = read.filter(|_| !crate::head_unreadable_hook());
        let Some(h) = read else { return Some(StaleReason::Other) };
        let (mut a, mut b) = (h.index.clone(), expect.index.clone());
        a.sort();
        b.sort();
        let same = h.snapshot == expect.snapshot && h.generation == expect.generation && a == b && !h.index_missing;
        (!same).then_some(StaleReason::Moved)
    }

    /// Ok(false): the bucket refused (its lock), kept for the next run.
    fn delete(&self, key: &str) -> RusticResult<bool> {
        // (tests, hooks build only: SBCLOUD_TEST_REFUSE_DELETE=index (or data) makes the bucket refuse those deletes)
        #[cfg(feature = "test-index-hooks")]
        if std::env::var("SBCLOUD_TEST_REFUSE_DELETE").is_ok_and(|k| key.contains(&format!("/{k}/"))) {
            return Ok(false);
        }
        match rt().block_on(self.op.delete(key)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => Ok(true),
            Err(e) if refused(&e) => Ok(false),
            Err(e) => Err(as_refused(&e, RusticError::new(rustic_core::ErrorKind::Backend, "Deleting a file of the repository failed: {kind}.")
                .attach_context("kind", e.kind().to_string()))),
        }
    }

    /// After rustic's prune: HEAD re-read (moved: every pack is kept, exit 3); HEAD's index list set to the index
    /// files that remain (by CAS on HEAD as planned: snapshot and generation unchanged); then the packs deleted.
    fn finish(&self, head: &Head, read_index: &dyn Fn(&str) -> Result<IndexRead>, still_ours: &dyn Fn() -> bool) -> Result<Option<Head>> {
        let mut st = self.st.lock().unwrap();
        let mut pending = std::mem::take(&mut st.pending);
        // (only index files the replaced HEAD named are retired: one it didn't name (a push's, written and not yet
        //  published, or a crashed one's) is never deleted here, and the packs it names stay named)
        let (pending_index, orphans): (Vec<(String, String)>, Vec<(String, String)>) =
            std::mem::take(&mut st.pending_index).into_iter().partition(|(h, _)| head.index.contains(h));
        for (hex, key) in orphans {
            st.deleted_index.remove(&hex);
            self.keep(&mut st, "index", &key, "not-in-head");
        }
        // (a retired index file is retired only if every pack it names that stays is named by a file in the new list (the
        //  replaced HEAD's less the retired, plus this prune's own): the plan sees every listed index file, and one no
        //  HEAD names (a crashed earlier run's, never published) must never stand in for files HEAD names. One that
        //  isn't covered stays in the list, and stays)
        // (tests: this prune's index files written, not yet read back)
        test_pause("SBCLOUD_TEST_PAUSE_BEFORE_OWN_INDEX_READ");
        // (each of this prune's own must be stored as it was written before HEAD may name it: one that is gone, or holds
        //  other bytes, would make HEAD's list one that no reader can load. HEAD stays as it is then, and nothing is deleted)
        let mut own: BTreeMap<String, IndexRead> = BTreeMap::new();
        for w in st.written_index.clone() {
            match self.stored_index(&w).and_then(|()| read_index(&w)) {
                Ok(r) => { own.insert(w, r); }
                Err(e) => {
                    st.own_unread = Some((w, e.to_string()));
                    for (hex, key) in pending_index {
                        st.deleted_index.remove(&hex);
                        self.keep(&mut st, "index", &key, "new-index-unread");
                    }
                    for (_, key) in pending {
                        self.keep(&mut st, "pack", &key, "new-index-unread");
                    }
                    return Ok(None);
                }
            }
        }
        let retiring: BTreeSet<String> = pending_index.iter().map(|(h, _)| h.clone()).collect();
        // (a pack about to go, or one this prune's own files mark to delete, holding a blob whose other live copy only
        //  an index file outside HEAD's list shows (a push that lost its race, or a crashed one's): the plan sees that
        //  copy, readers of HEAD don't. Such a pack isn't deleted and doesn't count as covering, so the file naming
        //  it live stays in the list, and HEAD's snapshot still finds the blob)
        let own_live: BTreeMap<String, Vec<rustic_core::BlobId>> =
            own.values().flat_map(|r| r.live.iter().map(|(p, b)| (p.clone(), b.clone()))).collect();
        let mut candidates: BTreeMap<String, Vec<rustic_core::BlobId>> =
            own.values().flat_map(|r| r.marked.iter().map(|(p, b)| (p.clone(), b.clone()))).collect();
        let going_now: BTreeSet<&String> = pending.iter().map(|(h, _)| h).collect();
        for (hex, bs) in self.index_blobs.values().flatten().filter(|(h, _)| going_now.contains(h)) {
            candidates.entry(hex.clone()).or_insert_with(|| bs.clone());
        }
        let outside = copies_outside_head(&head.index, &retiring, &self.index_blobs, &own_live, &candidates);
        let (held, go): (Vec<(String, String)>, Vec<(String, String)>) =
            pending.into_iter().partition(|(h, _)| outside.contains(h));
        pending = go;
        for (_, key) in held {
            self.keep(&mut st, "pack", &key, "copy-outside-head");
        }
        let packs_going: BTreeSet<String> = pending.iter().map(|(h, _)| h.clone()).collect();
        let own_packs = coverage_packs(&own, &outside);
        let still_needed = still_needed_index(&retiring, &head.index, &self.index_packs, &own_packs, &packs_going);
        let (keep, pending_index): (Vec<(String, String)>, Vec<(String, String)>) =
            pending_index.into_iter().partition(|(h, _)| still_needed.contains(h));
        for (hex, key) in keep {
            st.deleted_index.remove(&hex);
            self.keep(&mut st, "index", &key, "still-needed");
        }
        let going: BTreeSet<String> = pending_index.iter().map(|(h, _)| h.clone()).collect();
        let mut rewritten = None;
        test_pause("SBCLOUD_TEST_PAUSE_BEFORE_PACK_DELETES");
        if st.head_moved.is_none() && !head.index.is_empty() {
            // (HEAD's new list: the replaced HEAD's, plus the index files this prune wrote, less those it retires;
            //  never a listing, so no other writer's unpublished index file is adopted)
            let written: Vec<String> = st.written_index.iter().cloned().collect();
            let mut was = head.index.clone();
            was.sort();
            // (never an empty list: whatever the plan retired, HEAD's snapshot needs index files. Then nothing is
            //  published and everything is kept, exit 3)
            match new_head_list(&head.index, &written, &going) {
                None => {
                    let changed = head_changed(&self.op, &self.head_etag);
                    st.no_list = changed.is_none();
                    st.head_moved = changed.or(Some(StaleReason::Other));
                }
                Some(now) if now != was => {
                    let new = Head { index: now, index_missing: false, ..head.clone() };
                    if cas_head(&self.op, &new, Some(&self.head_etag))? {
                        st.head_index = true;
                        rewritten = Some(new);
                    } else {
                        st.head_moved = Some(StaleReason::Moved);
                    }
                }
                Some(_) => st.head_moved = head_changed(&self.op, &self.head_etag),
            }
        } else if st.head_moved.is_none() {
            st.head_moved = head_changed(&self.op, &self.head_etag);
        }
        // (tests: HEAD's list rewritten (or not), the retired index files not yet deleted)
        test_pause("SBCLOUD_TEST_PAUSE_AFTER_HEAD_REWRITE");
        // (the lease still this prune's, before any delete: one taken over (expired) means another process may be
        //  writing HEAD (a repair), so nothing is deleted)
        if st.head_moved.is_none() && !still_ours() {
            st.lease_lost = true;
        }
        // (the index files: only now, with HEAD's list no longer naming them (or HEAD as planned), and none if HEAD
        //  moved. One the bucket refuses stays, and so do the packs it names)
        for (hex, key) in pending_index {
            if st.lease_lost {
                st.deleted_index.remove(&hex);
                self.keep(&mut st, "index", &key, "lease-lost");
                continue;
            }
            if st.head_moved.is_some() {
                st.deleted_index.remove(&hex);
                let why = st.head_stop();
                self.keep(&mut st, "index", &key, why);
                continue;
            }
            // (the lease checked (renewed) right before EVERY index delete too)
            if !still_ours() {
                st.lease_lost = true;
                st.deleted_index.remove(&hex);
                self.keep(&mut st, "index", &key, "lease-lost");
                continue;
            }
            match self.delete(&key).map_err(|e| stop_for("delete-failed", &e, format!("{e}; the repository is readable, run again")))? {
                true => {
                    st.index_deleted += 1;
                    if st.index_deleted == 1 {
                        // (tests: one index file deleted, the others not yet)
                        test_pause("SBCLOUD_TEST_PAUSE_AFTER_FIRST_INDEX_DELETE");
                    }
                }
                false => {
                    st.deleted_index.remove(&hex);
                    self.keep(&mut st, "index", &key, "refused");
                }
            }
        }
        test_pause("SBCLOUD_TEST_PAUSE_AFTER_INDEX_DELETES");
        if st.head_moved.is_none() && !st.lease_lost && !pending.is_empty() && !still_ours() {
            st.lease_lost = true;
        }
        // (right before the pack deletes: index/ listed again and HEAD read again. An index file this prune didn't
        //  know when it planned (written since: a push's, or an add-only repair's adopting packs that just lost their
        //  index file) may name a pack about to go, and this prune can't read it; then every pack is kept, for the
        //  next run. A file it knew keeps the packs it names, as before)
        // (each such file is read, and the packs it names are kept; one that can't be read, or a listing that fails,
        //  keeps every pack)
        let mut named_after: BTreeSet<String> = BTreeSet::new();
        let mut keep_all = false;
        // (a grace shorter than the default (--no-push-in-flight only) is outside the age bound that makes a push
        //  publishing after this prune's CAS harmless: HEAD is read once more, and if it isn't the one this prune
        //  left, every pack is kept, exit 3)
        let reduced = self.ages.threshold() < crate::retention::GRACE_DEFAULT;
        let expect = rewritten.clone().unwrap_or_else(|| head.clone());
        if st.head_moved.is_none() && !st.lease_lost && !pending.is_empty() && reduced {
            st.head_moved = self.head_isnt(&expect);
        }
        if st.head_moved.is_none() && !st.lease_lost && !pending.is_empty() {
            match self.unknown_index(&st) {
                None => keep_all = true,
                // (and this prune's own new index files: the packs they name stay, whatever rustic planned)
                Some(ids) => for id in ids.into_iter().chain(st.written_index.iter().cloned()) {
                    match read_index(&id) {
                        Ok(r) => named_after.extend(r.named().cloned()),
                        Err(_) => keep_all = true,
                    }
                },
            }
        }
        if keep_all {
            st.inconclusive = true;
        }
        // (tests: index/ listed again and HEAD read again, the packs not yet deleted)
        test_pause("SBCLOUD_TEST_PAUSE_AFTER_RELIST");
        // (the lease checked once more after the re-list, right before the first pack delete: one taken over meanwhile
        //  deletes nothing, exit 3)
        if st.head_moved.is_none() && !st.lease_lost && !pending.is_empty() && !still_ours() {
            st.lease_lost = true;
        }
        let mut first = true;
        for (hex, key) in pending {
            // (the reduced wait: HEAD read again before every pack delete, a tripwire for a writer that shouldn't be
            //  there; once it moved, every pack left is kept, exit 3)
            if st.head_moved.is_none() && reduced {
                st.head_moved = self.head_isnt(&expect);
            }
            if st.lease_lost {
                self.keep(&mut st, "pack", &key, "lease-lost");
            } else if st.head_moved.is_some() {
                let why = st.head_stop();
                self.keep(&mut st, "pack", &key, why);
            } else if keep_all {
                self.keep(&mut st, "pack", &key, "index-unread");
            } else if named_after.contains(&hex) {
                self.keep(&mut st, "pack", &key, "named-after-plan");
            } else if self.named(&st, &hex) {
                self.keep(&mut st, "pack", &key, "named");
            } else if !still_ours() {
                // (the lease checked (renewed) right before EVERY pack delete: one taken over deletes nothing more)
                st.lease_lost = true;
                self.keep(&mut st, "pack", &key, "lease-lost");
            } else if self.delete(&key).map_err(|e| stop_for("delete-failed", &e, format!("{e}; the repository is readable, run again")))? {
                st.packs_deleted += 1;
                st.pack_bytes_deleted += self.sizes.get(&key).copied().unwrap_or(0);
                if first {
                    first = false;
                    // (tests: one pack deleted, the others not yet)
                    test_pause("SBCLOUD_TEST_PAUSE_AFTER_FIRST_PACK_DELETE");
                }
            } else {
                self.keep(&mut st, "pack", &key, "refused");
            }
        }
        Ok(rewritten)
    }
}

// ---------- reclaim: index files no HEAD names, past the age bound (#1211) ----------

/// What a reclaim would remove (pure, unit-tested): the index files no HEAD names that are older than `bound`, with
/// every pack they name (live or marked) either gone or older than `bound` too; and the packs only such files name,
/// stored and older than `bound`. A pack any other listed index file names stays (HEAD's, a younger one's), and so
/// does every file and pack if any listed file couldn't be read (`None`): it could name anything.
#[derive(Debug, Default, PartialEq)]
struct ReclaimPlan {
    index: BTreeSet<String>,
    packs: BTreeSet<String>,
    /// Why nothing is planned, when something couldn't be read.
    inconclusive: Option<String>,
}

fn reclaim_plan(head: &BTreeSet<String>, files: &BTreeMap<String, (Option<i64>, Option<BTreeSet<String>>)>,
                packs: &BTreeMap<String, Option<i64>>, now: i64, bound: i64, threshold: i64) -> ReclaimPlan {
    // (old enough: past the reclaim's own bound AND deletable as any unreferenced object is (`Ages::may_delete`: past
    //  max(grace, lock age + margin), so a locked layout's lock age is waited out too)
    let old = |t: &Option<i64>| t.is_some_and(|t| now - t >= bound && (now - t > threshold || (threshold == 0 && now - t >= 0)));
    let candidate = |f: &String, (m, ps): &(Option<i64>, Option<BTreeSet<String>>)| -> bool {
        !head.contains(f) && old(m) && ps.as_ref().is_some_and(|ps| ps.iter().all(|p| packs.get(p).map_or(true, old)))
    };
    let index: BTreeSet<String> = files.iter().filter(|(f, v)| candidate(f, v)).map(|(f, _)| f.clone()).collect();
    if let Some(f) = files.iter().find(|(f, (_, ps))| !index.contains(*f) && ps.is_none()).map(|(f, _)| f) {
        return ReclaimPlan { inconclusive: Some(format!("index file {} couldn't be read", short(f))), ..Default::default() };
    }
    let kept: BTreeSet<&String> = files.iter().filter(|(f, _)| !index.contains(*f)).flat_map(|(_, (_, ps))| ps.iter().flatten()).collect();
    let mut out: BTreeSet<String> = index.iter().flat_map(|f| files[f].1.iter().flatten())
        .filter(|p| !kept.contains(p) && packs.get(*p).is_some_and(old)).cloned().collect();
    // (and a stored pack no listed index file names at all, past the same bounds: what an interrupted reclaim (its
    //  index files deleted, its lease lost before the packs) or a push that stopped before writing any index file
    //  left. Rustic's prune marks such packs only when it rewrites some index file, so they could stay for ever)
    let named: BTreeSet<&String> = files.values().flat_map(|(_, ps)| ps.iter().flatten()).collect();
    out.extend(packs.iter().filter(|(p, t)| !named.contains(p) && old(t)).map(|(p, _)| p.clone()));
    ReclaimPlan { index, packs: out, inconclusive: None }
}

/// The re-check right before the reclaim's pack deletes (pure, unit-tested): from HEAD's list now (`head_index`), the
/// files planned for removal, the files the plan knew (`known`), the index ids listed now and a reader of a file's
/// packs, the packs to keep (every pack a file written since the plan names) and why nothing may be deleted, if so:
/// HEAD naming a planned file, or a new file that can't be read. A known id listed again is skipped: index files are
/// content-addressed, so one deleted and written again names the same packs (and HEAD naming it is caught above).
fn relist_decision<T>(head_index: &[String], planned: &BTreeSet<String>, known: &BTreeMap<String, T>, listed: &[String],
                      read: &dyn Fn(&str) -> Option<BTreeSet<String>>) -> (BTreeSet<String>, Option<String>) {
    let mut keep = BTreeSet::new();
    let mut why = head_index.iter().find(|f| planned.contains(*f)).map(|f| format!("HEAD now names index file {}", short(f)));
    for id in listed.iter().filter(|id| !known.contains_key(*id)) {
        match read(id) {
            Some(p) => keep.extend(p),
            None => why = why.or(Some(format!("index file {} (written since the plan) couldn't be read", short(id)))),
        }
    }
    (keep, why)
}

/// HEAD's list naming an index file that isn't stored: the packs it named are then named by nothing listed, and a
/// delete would make a volume that `repair-head` could still rebuild a permanent loss. Forget, prune, squash and the
/// reclaim refuse (exit 5, a HEAD problem) before deleting anything. None: every file HEAD names is listed.
fn head_index_missing(op: &opendal::Operator, head: &Head) -> Result<Option<String>> {
    let listed: BTreeSet<String> = list_meta(op, "repo/index/")?.into_iter()
        .filter_map(|(k, _, _)| k.rsplit('/').next().map(str::to_string)).collect();
    Ok(head.index.iter().find(|f| !listed.contains(*f)).cloned())
}

/// The reclaim (`prune --reclaim`): under the prune's lease, after it. Index files no HEAD names can belong to a push
/// in flight; past the publish bound plus the grace (on the storage server's clock) none can publish them, nor reuse
/// their packs, so the files go first, then (index/ listed and HEAD read again) the packs only they named. The lease
/// is checked before every delete; a lost lease or an inconclusive re-check keeps everything left, exit 3.
fn reclaim(s: &Session, o: &Opts, clock: &Clock, lease: Option<&Lease>, out: &mut Out) -> Result<i32> {
    let now = clock.now();
    let bound = (crate::retention::GRACE_DEFAULT - crate::PUBLISH_AGE_MARGIN) + o.ages.grace.max(crate::retention::GRACE_DEFAULT);
    let HeadRef { head, .. } = read_head(&s.op, "repo/", || Ok(true))?;
    let head = head.ok_or_else(|| stop("nothing-pushed", "nothing pushed yet: nothing to reclaim"))?;
    if crate::legacy_head(&head) {
        return Err(stop("head-without-index-list", "HEAD names no index list: run `sb-cloud repair-head --apply` first; nothing was reclaimed"));
    }
    if let Some(f) = head_index_missing(&s.op, &head)? {
        return Err(HeadProblem(format!("HEAD names index file {}, which isn't stored: run `sb-cloud repair-head` first; nothing was reclaimed", short(&f))).into());
    }
    let head_ids: BTreeSet<String> = head.index.iter().cloned().collect();
    let repo = s.c.open_gated(Arc::new(OnceLock::new()))?;
    let read_packs = |id: &str| -> Option<BTreeSet<String>> {
        let iid: rustic_core::Id = id.parse().ok()?;
        let ix: rustic_core::repofile::IndexFile = repo.get_file(&rustic_core::repofile::IndexId::from(iid)).ok()?;
        Some(ix.packs.iter().chain(ix.packs_to_delete.iter()).map(|p| p.id.to_hex().to_string()).collect())
    };
    let ts = |m: &Option<jiff::Timestamp>| m.map(|t| t.as_second());
    let mut index_keys: BTreeMap<String, String> = BTreeMap::new();
    let mut files: BTreeMap<String, (Option<i64>, Option<BTreeSet<String>>)> = BTreeMap::new();
    for (k, m, _) in list_meta(&s.op, "repo/index/")? {
        let Some(id) = k.rsplit('/').next().map(str::to_string) else { continue };
        let ps = read_packs(&id);
        files.insert(id.clone(), (ts(&m), ps));
        index_keys.insert(id, k);
    }
    let (pack_list, sizes) = pack_ages(&s.op)?;
    let pack_keys: BTreeMap<String, String> = pack_list.keys().filter_map(|k| k.rsplit('/').next().map(|h| (h.to_string(), k.clone()))).collect();
    let packs: BTreeMap<String, Option<i64>> = pack_list.iter().filter_map(|(k, (m, _))| k.rsplit('/').next().map(|h| (h.to_string(), ts(m)))).collect();
    let mut plan = reclaim_plan(&head_ids, &files, &packs, now.as_second(), bound, o.ages.threshold());
    // (a stored snapshot file (a push that stopped after writing it, one retention keeps for any reason, or one on the
    //  forgotten list whose file is still stored) may need what a planned file names: rustic's prune keeps a large
    //  index file as it is, so its packs can stay named only there. Every stored snapshot, HEAD's history included, is
    //  verified (index level) against the files that would remain; one that doesn't verify holds the whole reclaim
    //  until its file is gone. Anything that can't be read stops it: nothing is reclaimed, exit 3)
    let mut held: Vec<String> = vec![];
    // (run whenever anything would go, loose packs included: a pack no listed file names may be what an add-only
    //  repair needs to recover a snapshot whose index file was lost out of band, and such a snapshot fails here)
    if !plan.index.is_empty() || !plan.packs.is_empty() {
        test_pause("SBCLOUD_TEST_PAUSE_BEFORE_RECLAIM_SNAPSHOTS");
        // (rustic lists snapshots/ and reads every listed file, failing on the first that can't be read, decrypted or
        //  parsed: a listing that fails or any such file stops the reclaim, never one with the snapshots it could
        //  read. SBCLOUD_TEST_FAIL_LIST=snapshots, hooks build only, makes the listing fail here)
        let read_all = || -> std::result::Result<Vec<SnapshotFile>, ()> {
            #[cfg(feature = "test-index-hooks")]
            if std::env::var("SBCLOUD_TEST_FAIL_LIST").is_ok_and(|k| k == "snapshots") {
                return Err(());
            }
            repo.get_all_snapshots().map_err(|_| ())
        };
        let all: BTreeMap<String, SnapshotFile> = match read_all() {
            Ok(v) => v.into_iter().map(|x| (x.id.to_hex().to_string(), x)).collect(),
            Err(()) => {
                plan = ReclaimPlan { inconclusive: Some("the snapshot files couldn't all be listed and read".to_string()), ..Default::default() };
                BTreeMap::new()
            }
        };
        let remaining: BTreeSet<String> = files.keys().filter(|f| !plan.index.contains(*f)).cloned().collect();
        // (every stored snapshot file, whatever retention or the forgotten list says of it: the next prune counts each
        //  one still stored as used (a forgotten one whose file a lock or the bucket keeps too), so this is a superset of
        //  what any retention rule keeps, with no separate rule to drift from it)
        for (id, snap) in all.iter().filter(|_| plan.inconclusive.is_none()) {
            set_index_allow(Some(remaining.clone()));
            let v = repo.verify_snapshot(snap.tree, false);
            set_index_allow(None);
            match v {
                Ok(v) if v.problem_count == 0 && v.unreadable_index_files.is_empty() => {}
                // (held only when it verifies with every listed file: one that doesn't (already broken, or a tree that
                //  can't be read) stops the reclaim, exit 3, so it is never counted as needing nothing)
                Ok(v) if v.unreadable_index_files.is_empty() => match repo.verify_snapshot(snap.tree, false) {
                    Ok(f) if f.problem_count == 0 && f.unreadable_index_files.is_empty() => held.push(id.clone()),
                    _ => {
                        plan = ReclaimPlan { inconclusive: Some(format!("snapshot {} doesn't verify even with every index file", short(id))), ..Default::default() };
                        break;
                    }
                },
                _ => {
                    plan = ReclaimPlan { inconclusive: Some(format!("snapshot {} couldn't be verified", short(id))), ..Default::default() };
                    break;
                }
            }
        }
        if !held.is_empty() && plan.inconclusive.is_none() {
            plan = ReclaimPlan::default();
        }
    }
    let bytes: u64 = plan.packs.iter().filter_map(|p| pack_keys.get(p)).filter_map(|k| sizes.get(k)).sum();
    let mut result = serde_json::json!({ "bound_hours": bound / 3600, "index_files": plan.index.len(), "packs": plan.packs.len(),
        "bytes": bytes, "applied": false, "index_files_deleted": 0, "packs_deleted": 0, "held_for_snapshots": held });
    if !held.is_empty() {
        out.say(format!("reclaim held: {} stored snapshot(s) still need what it would remove (it goes ahead once their \
            files are gone): {}", held.len(), held.iter().map(|h| short(h)).collect::<Vec<_>>().join(", ")));
    }
    if let Some(why) = &plan.inconclusive {
        result["inconclusive"] = serde_json::json!(why);
        out.put("reclaim", &result);
        out.put("error", "reclaim-inconclusive");
        out.say(format!("{why}: nothing was reclaimed; run again"));
        return Ok(3);
    }
    out.say(format!("reclaim (index files no HEAD names, older than {} h): {} index file(s), {} pack(s), {}",
        bound / 3600, plan.index.len(), plan.packs.len(), human(bytes)));
    let Some(lease) = lease else {
        out.put("reclaim", &result);
        return Ok(0);
    };
    let still_ours = || lease.renew().is_ok();
    let mut lost = false;
    let mut inconclusive: Option<String> = None;
    let (mut index_deleted, mut packs_deleted) = (0u64, 0u64);
    // (a delete, as rustic's through the gate: SBCLOUD_TEST_REFUSE_DELETE=index (or data), hooks build only, makes the
    //  bucket refuse it, as a lock does. Ok(false): refused)
    let delete = |key: &str| -> Result<bool> {
        #[cfg(feature = "test-index-hooks")]
        if std::env::var("SBCLOUD_TEST_REFUSE_DELETE").is_ok_and(|k| key.contains(&format!("/{k}/"))) {
            return Ok(false);
        }
        match rt().block_on(s.op.delete(key)) {
            Ok(()) => Ok(true),
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => Ok(true),
            Err(e) if refused(&e) => Ok(false),
            Err(e) => Err(stop_for("delete-failed", &e, format!("deleting {key}: {e}; run again"))),
        }
    };
    test_pause("SBCLOUD_TEST_PAUSE_BEFORE_RECLAIM_INDEX");
    // (HEAD read again right before the first index delete: one that now names a planned file (adopted since the
    //  plan), or can't be read, deletes nothing, exit 3)
    match read_head(&s.op, "repo/", || Ok(true)) {
        Ok(HeadRef { head: Some(h), .. }) if !crate::legacy_head(&h) => {
            if let Some(f) = h.index.iter().find(|f| plan.index.contains(*f)) {
                inconclusive = Some(format!("HEAD now names index file {}", short(f)));
            }
        }
        _ => inconclusive = Some("HEAD couldn't be read again".to_string()),
    }
    // (an index file whose delete the bucket refuses stays, and so do the packs it names, in this run)
    let mut refused_packs: BTreeSet<String> = BTreeSet::new();
    for id in plan.index.iter().filter(|_| inconclusive.is_none()) {
        // (the lease checked right before EVERY index delete)
        if !still_ours() {
            lost = true;
            break;
        }
        let Some(key) = index_keys.get(id) else { continue };
        if delete(key)? {
            index_deleted += 1;
            if index_deleted == 1 {
                // (tests: one index file deleted, the others not yet)
                test_pause("SBCLOUD_TEST_PAUSE_AFTER_FIRST_RECLAIM_INDEX_DELETE");
            }
        } else {
            refused_packs.extend(files.get(id).and_then(|(_, ps)| ps.clone()).unwrap_or_default());
        }
    }
    test_pause("SBCLOUD_TEST_PAUSE_BEFORE_RECLAIM_PACKS");
    // (right before the pack deletes: index/ listed again and HEAD read again. A file written since the plan keeps
    //  the packs it names; one that can't be read, a listing that fails, or a HEAD that now names a reclaimed file
    //  keeps every pack, exit 3)
    let mut keep: BTreeSet<String> = refused_packs;
    if !lost && inconclusive.is_none() {
        match (list_meta(&s.op, "repo/index/"), read_head(&s.op, "repo/", || Ok(true))) {
            (Ok(now_listed), Ok(HeadRef { head: Some(h), .. })) if !crate::legacy_head(&h) => {
                let ids: Vec<String> = now_listed.iter().filter_map(|(k, _, _)| k.rsplit('/').next().map(str::to_string)).collect();
                let (k, why) = relist_decision(&h.index, &plan.index, &files, &ids, &|id| read_packs(id));
                keep.extend(k);
                if why.is_some() {
                    inconclusive = why;
                }
            }
            _ => inconclusive = Some("index/ or HEAD couldn't be read again".to_string()),
        }
    }
    // (the lease checked after the re-list too, whether or not a pack is left to delete)
    if !lost && inconclusive.is_none() && !still_ours() {
        lost = true;
    }
    if !lost && inconclusive.is_none() {
        for p in plan.packs.iter().filter(|p| !keep.contains(*p)) {
            // (the lease checked right before EVERY pack delete)
            if !still_ours() {
                lost = true;
                break;
            }
            let Some(key) = pack_keys.get(p) else { continue };
            if delete(key)? {
                packs_deleted += 1;
                if packs_deleted == 1 {
                    // (tests: one pack deleted, the others not yet)
                    test_pause("SBCLOUD_TEST_PAUSE_AFTER_FIRST_RECLAIM_PACK_DELETE");
                }
            }
        }
    }
    result["applied"] = serde_json::json!(true);
    result["index_files_deleted"] = serde_json::json!(index_deleted);
    result["packs_deleted"] = serde_json::json!(packs_deleted);
    if let Some(why) = &inconclusive {
        result["inconclusive"] = serde_json::json!(why);
    }
    out.put("reclaim", &result);
    out.say(format!("reclaimed {index_deleted} index file(s), {packs_deleted} pack(s)"));
    // (as prune's: a lost lease or an inconclusive re-check is exit 3 with its `error`, everything left kept)
    if lost {
        out.put("error", "lease-lost");
        out.say("the volume's lease was taken over during the reclaim: nothing more was deleted; run again");
        return Ok(3);
    }
    if let Some(why) = inconclusive {
        out.put("error", "reclaim-inconclusive");
        out.say(format!("{why}: the packs were kept; run again"));
        return Ok(3);
    }
    Ok(0)
}

// ---------- the server's clock ----------

/// R2's time: the `Date` header of a response, advanced by this host's monotonic clock since.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Clock {
    at: jiff::Timestamp,
    mono: std::time::Instant,
}

impl Clock {
    pub fn now(&self) -> jiff::Timestamp {
        let secs = self.mono.elapsed().as_secs() as i64;
        jiff::Timestamp::from_second(self.at.as_second() + secs).unwrap_or(self.at)
    }
}

/// Where the storage server's clock is read: its endpoint and bucket.
#[derive(Clone, Debug)]
pub(crate) struct ClockSrc {
    endpoint: String,
    bucket: String,
    plain: bool,
}

impl ClockSrc {
    pub fn of(c: &Conf) -> Self {
        ClockSrc { endpoint: c.endpoint(), bucket: c.bucket.clone(), plain: c.plain_http() }
    }
}

/// The storage server's time now, read afresh (never this host's clock, which may be wrong, or stopped while the
/// machine slept). Err: why it couldn't be read.
pub(crate) fn server_date(src: &ClockSrc) -> std::result::Result<jiff::Timestamp, String> {
    // (made once, for the first write at the latest: that reads the system's certificates, and a push with --last-save touches no disk of this
    //  machine while it moves HEAD)
    static CLIENTS: [std::sync::OnceLock<reqwest::Client>; 2] = [const { std::sync::OnceLock::new() }; 2];
    let made = &CLIENTS[usize::from(src.plain)];
    let client = match made.get() {
        Some(c) => c,
        None => {
            let c = s3::http_client(src.plain).map_err(|e| format!("HTTP client: {e}"))?;
            made.get_or_init(|| c)
        }
    };
    let url = format!("{}/{}", src.endpoint.trim_end_matches('/'), src.bucket);
    // (an unsigned HEAD of the bucket: whatever its status, the response carries the server's Date)
    let date = rt().block_on(async { client.head(&url).send().await.ok()?.headers().get("date")?.to_str().ok().map(str::to_string) })
        .ok_or("no Date header")?;
    let at = jiff::fmt::rfc2822::DateTimeParser::new().parse_timestamp(&date).map_err(|_| "the Date header doesn't parse")?;
    Ok(at + clock_shift())
}

fn server_clock(c: &Conf) -> Result<Clock> {
    let mono = std::time::Instant::now();
    let at = server_date(&ClockSrc::of(c))
        .map_err(|why| stop("server-clock", &format!("the storage server's clock couldn't be read ({why}); nothing was deleted")))?;
    Ok(Clock { at, mono })
}

/// Tests only (hooks build): SBCLOUD_TEST_SERVER_CLOCK_SHIFT=DURATION moves the server's clock forward, so rows can
/// age objects past the grace or the lock age (and the wait between marking a pack and deleting it, which rustic
/// measures from the mark's own time, is shortened by as much).
/// SBCLOUD_TEST_SERVER_CLOCK_SHIFT_FILE=PATH: the shift is read from that file at each reading instead, so a row can
/// move a running command's clock on (time passing while it was stopped).
#[cfg(feature = "test-index-hooks")]
fn clock_shift() -> jiff::SignedDuration {
    let v = match std::env::var("SBCLOUD_TEST_SERVER_CLOCK_SHIFT_FILE") {
        Ok(f) => std::fs::read_to_string(f).ok().map(|s| s.trim().to_string()),
        Err(_) => std::env::var("SBCLOUD_TEST_SERVER_CLOCK_SHIFT").ok(),
    };
    let s = v.and_then(|v| retention::parse_duration(&v).ok()).unwrap_or(0);
    jiff::SignedDuration::from_secs(s)
}
#[cfg(not(feature = "test-index-hooks"))]
fn clock_shift() -> jiff::SignedDuration {
    jiff::SignedDuration::ZERO
}

// ---------- the prune lease ----------

const LEASE: &str = "prune.lock";
const LEASE_TTL: i64 = 6 * 3600;

#[derive(Serialize, Deserialize)]
struct LeaseBody {
    nonce: String,
    host: String,
    /// Seconds after its LastModified (the server's clock) that the lease expires.
    ttl: i64,
    /// Its holder is done: it is free at once.
    #[serde(default)]
    released: bool,
}

/// One forget, prune or squash per volume at a time.
pub(crate) struct Lease {
    op: opendal::Operator,
    etag: Mutex<String>,
}

fn lease_body(released: bool) -> Vec<u8> {
    use sha2::Digest;
    let seed = format!("{:?}{}{}", std::time::SystemTime::now(), std::process::id(), host());
    let nonce = hex::encode(&sha2::Sha256::digest(seed.as_bytes())[..12]);
    serde_json::to_vec(&LeaseBody { nonce, host: host(), ttl: LEASE_TTL, released }).unwrap()
}

impl Lease {
    fn take(op: &opendal::Operator, clock: &Clock) -> Result<Lease> {
        let body = lease_body(false);
        for _ in 0..3 {
            let r = rt().block_on(async { op.write_with(LEASE, body.clone()).if_not_exists(true).await });
            match r {
                Ok(m) => {
                    let etag = match m.etag() { Some(e) => e.to_string(), None => lease_etag(op)?.0 };
                    return Ok(Lease { op: op.clone(), etag: Mutex::new(etag) });
                }
                Err(e) if e.kind() == opendal::ErrorKind::ConditionNotMatch => {}
                Err(e) if e.kind() == opendal::ErrorKind::PermissionDenied => return Err(stop("lease-refused",
                    "this credential can't take the volume's lease: forget, prune, squash and repair-head --apply must \
                     be run by the volume's owner or the hub. Nothing was done")),
                Err(e) => return Err(said!(e, "the prune lease couldn't be written: {}", e.kind())),
            }
            // (there already: taken over by CAS on the ETag read, only once it is released or expired)
            let (etag, modified) = match lease_etag(op) {
                Ok(x) => x,
                Err(_) => continue, // (deleted by hand meanwhile)
            };
            let old = rt().block_on(async { op.read_with(LEASE).if_match(&etag).await }).ok()
                .and_then(|b| serde_json::from_slice::<LeaseBody>(&b.to_vec()).ok());
            let released = old.as_ref().is_some_and(|l| l.released);
            let ttl = old.map(|l| l.ttl.clamp(60, 24 * 3600)).unwrap_or(LEASE_TTL);
            let expires = modified.map(|m| m.as_second() + ttl);
            if released || expires.is_some_and(|x| clock.now().as_second() > x) {
                match rt().block_on(async { op.write_with(LEASE, body.clone()).if_match(&etag).await }) {
                    Ok(m) => {
                        let etag = match m.etag() { Some(e) => e.to_string(), None => lease_etag(op)?.0 };
                        return Ok(Lease { op: op.clone(), etag: Mutex::new(etag) });
                    }
                    Err(e) if e.kind() == opendal::ErrorKind::ConditionNotMatch => continue,
                    Err(e) => return Err(said!(e, "the prune lease couldn't be taken over: {}", e.kind())),
                }
            }
            let until = expires.and_then(|x| jiff::Timestamp::from_second(x).ok()).map(|t| t.to_string()).unwrap_or_else(|| "?".into());
            return Err(stop("lease-held", format!("another forget, prune, squash or repair-head --apply of this volume holds its \
                                                   lease (until {until}, unless released first); nothing was done. Try again later")));
        }
        Err(stop("lease-held", "the prune lease kept changing while taken; nothing was done. Try again later"))
    }
    /// Still ours, renewed (its expiry moved on): before each delete phase.
    fn renew(&self) -> Result<()> {
        let mut etag = self.etag.lock().unwrap();
        match rt().block_on(async { self.op.write_with(LEASE, lease_body(false)).if_match(&etag).await }) {
            Ok(m) => {
                *etag = match m.etag() { Some(e) => e.to_string(), None => lease_etag(&self.op)?.0 };
                Ok(())
            }
            Err(_) => Err(stop("lease-lost", "the volume's lease was taken over (it expired?); stopped before deleting or writing anything more")),
        }
    }
    /// Let go: marked released, by CAS, so that one taken over meanwhile (it had expired) stays its new holder's. A delete
    /// can't be made conditional on every store, and one sent after a check could take the next holder's away.
    fn release(&self) {
        let etag = self.etag.lock().unwrap().clone();
        test_pause("SBCLOUD_TEST_PAUSE_IN_LEASE_RELEASE");
        let _ = rt().block_on(async { self.op.write_with(LEASE, lease_body(true)).if_match(&etag).await });
    }
}

/// The volume's lease for `repair-head --apply` (the same one forget, prune and squash take, so none of them runs
/// meanwhile), released when dropped.
pub(crate) struct RepairLease(Lease);

impl RepairLease {
    pub fn take(c: &Conf, op: &opendal::Operator) -> Result<RepairLease> {
        lease_refused_hook()?;
        let clock = server_clock(c)?;
        Ok(RepairLease(Lease::take(op, &clock)?))
    }
    /// Still ours, renewed: right before HEAD is written.
    pub fn renew(&self) -> Result<()> {
        self.0.renew()
    }
}

/// Tests only (hooks build): SBCLOUD_TEST_LEASE_REFUSED=1 answers as a store does for a credential that may not write
/// the lease (403), for rows that can't run with such a credential.
#[cfg(feature = "test-index-hooks")]
fn lease_refused_hook() -> Result<()> {
    if std::env::var_os("SBCLOUD_TEST_LEASE_REFUSED").is_some() {
        return Err(stop("lease-refused", "this credential can't take the volume's lease: forget, prune, squash and \
            repair-head --apply must be run by the volume's owner or the hub. Nothing was done"));
    }
    Ok(())
}
#[cfg(not(feature = "test-index-hooks"))]
fn lease_refused_hook() -> Result<()> {
    Ok(())
}

impl Drop for RepairLease {
    fn drop(&mut self) {
        self.0.release();
    }
}

fn lease_etag(op: &opendal::Operator) -> Result<(String, Option<jiff::Timestamp>)> {
    let m = rt().block_on(op.stat(LEASE)).map_err(|e| said!(e, "the prune lease: {}", e.kind()))?;
    let etag = m.etag().map(str::to_string).ok_or_else(|| anyhow!("the prune lease has no ETag"))?;
    Ok((etag, m.last_modified().map(|t| t.into_inner())))
}

// ---------- reading the volume ----------

/// Every object under `dir` (recursive): its key under the volume's prefix, LastModified and size.
pub(crate) fn list_meta(op: &opendal::Operator, dir: &str) -> Result<Vec<(String, Option<jiff::Timestamp>, u64)>> {
    rt().block_on(async {
        let entries = match op.list_with(dir).recursive(true).await {
            Ok(v) => v,
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => return Ok(vec![]),
            Err(e) => return Err(said!(e, "listing {dir}: {}", e.kind())),
        };
        Ok(entries.into_iter().filter(|e| !e.path().ends_with('/'))
            .map(|e| (e.path().to_string(), e.metadata().last_modified().map(|t| t.into_inner()), e.metadata().content_length()))
            .collect())
    })
}

/// The forgotten list and its ETag: none yet is an empty list; one that can't be read is an error.
pub(crate) fn read_forgotten(op: &opendal::Operator) -> Result<(Forgotten, Option<String>)> {
    rt().block_on(async {
        for _ in 0..5 {
            let m = match op.stat(retention::FORGOTTEN_FILE).await {
                Ok(m) => m,
                Err(e) if e.kind() == opendal::ErrorKind::NotFound => return Ok((Forgotten::default(), None)),
                Err(e) => return Err(said!(e, "the forgotten list: {}", e.kind())),
            };
            let etag = m.etag().map(str::to_string).ok_or_else(|| anyhow!("the forgotten list has no ETag"))?;
            match op.read_with(retention::FORGOTTEN_FILE).if_match(&etag).await {
                Ok(b) => {
                    let f = Forgotten::parse(&b.to_vec()).map_err(|e| stop_for("forgotten-list", &e, format!("{e:#}; nothing was done")))?;
                    return Ok((f, Some(etag)));
                }
                Err(e) if e.kind() == opendal::ErrorKind::ConditionNotMatch => continue,
                Err(e) => return Err(said!(e, "the forgotten list: {}", e.kind())),
            }
        }
        Err(anyhow!("the forgotten list kept changing while read"))
    })
}

/// The snapshots `bases/` registrations keep: written within the cut-off, by the server's clock. A record that isn't
/// one (no snapshot id in it) names nothing; one that can't be read stops the run (it might name a base).
fn read_bases(op: &opendal::Operator, now: jiff::Timestamp) -> Result<(BTreeSet<String>, usize)> {
    let mut keep = BTreeSet::new();
    let mut expired = 0;
    for (key, modified, _) in list_meta(op, "bases/")? {
        if !key.ends_with(".json") {
            continue;
        }
        let b = rt().block_on(op.read(&key)).map_err(|e| said!(e, "a bases/ record: {}", e.kind()))?;
        let Some(base) = serde_json::from_slice::<serde_json::Value>(&b.to_vec()).ok()
            .and_then(|v| v.get("base").and_then(|x| x.as_str()).map(str::to_string))
            .filter(|s| retention::is_snapshot_id(s)) else { continue };
        if retention::base_in_window(modified, now) {
            keep.insert(base);
        } else {
            expired += 1;
        }
    }
    Ok((keep, expired))
}

/// Change the forgotten list by CAS from the version read (`etag`), retried on lost races by re-reading it.
fn forgotten_update(op: &opendal::Operator, mut etag: Option<String>, mut cur: Forgotten, f: impl Fn(&mut Forgotten)) -> Result<Forgotten> {
    for _ in 0..5 {
        let mut next = cur.clone();
        f(&mut next);
        if cas_obj(op, retention::FORGOTTEN_FILE, &next, etag.as_deref())? {
            return Ok(next);
        }
        (cur, etag) = read_forgotten(op)?;
    }
    Err(stop("forgotten-list", "the forgotten list kept changing while written; run again"))
}

// ---------- the commands ----------

pub(crate) struct Opts {
    pub apply: bool,
    pub prune: bool,
    pub ages: Ages,
    pub max_unused: String,
    /// Plan and act even when HEAD's history lost most of what it was (see [`orphaned_history`]).
    pub allow_orphaned_history: bool,
    /// After the prune, reclaim index files no HEAD names past the age bound, and the packs only they name (#1211).
    pub reclaim: bool,
}

// ---------- the hub's key: tombstones a VM can't forge ----------

/// The hub's own secret (`SBCLOUD_HUB_KEY_FILE`, at least 32 bytes), which no VM is given: it MACs the tombstones the
/// hub writes, so one a VM adds to the list (which it can rewrite) is told apart and drives no early drop. Without
/// it, every tombstone of an earlier run counts as unsigned.
fn hub_key() -> Result<Option<Vec<u8>>> {
    let Some(p) = std::env::var_os("SBCLOUD_HUB_KEY_FILE") else { return Ok(None) };
    let k = std::fs::read_to_string(&p).map_err(|e| Stop { class: "usage", msg: "SBCLOUD_HUB_KEY_FILE can't be read".into(), by: told_at(Path::new(&p), String::new(), &e).by() })?;
    let k = k.trim();
    if k.len() < 32 {
        return Err(stop("usage", "the hub key (SBCLOUD_HUB_KEY_FILE) must be at least 32 bytes"));
    }
    redact::register(k);
    Ok(Some(k.as_bytes().to_vec()))
}

/// HMAC-SHA256(key, the volume, the id and the date), hex: HKDF's extract step is exactly that HMAC.
fn tombstone_mac(key: &[u8], volume: &str, id: &str, after: &str) -> String {
    let msg = format!("sb-cloud tombstone v1\0{volume}\0{id}\0{after}");
    let (prk, _) = hkdf::Hkdf::<sha2::Sha256>::extract(Some(key), msg.as_bytes());
    hex::encode(prk)
}

/// How long an interrupted retention forget's own tombstones stay rescuable (from that run's start), and how far in the
/// future a start may be before it counts as invalid: 5 minutes, for the gap between the server clock readings of the
/// run that wrote it and the run that checks it (both use the server's clock); a start further ahead is refused.
const PENDING_BOUND: i64 = 24 * 3600;
const PENDING_SKEW: i64 = 300;

fn pending_mac(key: &[u8], volume: &str, id: &str, after: &str, start: &str) -> String {
    let msg = format!("sb-cloud pending v1\0{volume}\0{id}\0{after}\0{start}");
    let (prk, _) = hkdf::Hkdf::<sha2::Sha256>::extract(Some(key), msg.as_bytes());
    hex::encode(prk)
}

/// An earlier tombstone's snapshot is a rescue candidate only if the plan keeps it, it was on the forgotten list, its
/// mark is valid (`pending`), and it is kept as a base or a Trash entry (not for grace or anything else).
fn rescue_candidate(d: &Decision, pending: bool) -> bool {
    d.keep && d.was_forgotten && pending && d.reasons.iter().any(|r| *r == "base" || *r == "trash")
}

/// A tombstone is pending (rescuable) only with the hub's valid MAC over (volume, id, after, start), a start that parses,
/// isn't in the future (beyond the skew) and is within PENDING_BOUND of `now`, checked at decision time.
fn pending_valid(key: Option<&[u8]>, volume: &str, t: &Tombstone, now: i64) -> bool {
    let (Some(k), Some(p)) = (key, t.pending.as_ref()) else { return false };
    let want = pending_mac(k, volume, &t.id, &t.after, &p.start);
    let mac_ok = want.len() == p.mac.len() && want.bytes().zip(p.mac.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0;
    let Ok(start) = p.start.parse::<jiff::Timestamp>() else { return false };
    let age = now - start.as_second();
    mac_ok && age >= -PENDING_SKEW && age <= PENDING_BOUND
}

fn signed(key: Option<&[u8]>, volume: &str, t: &Tombstone) -> bool {
    let (Some(k), Some(mac)) = (key, t.mac.as_deref()) else { return false };
    let want = tombstone_mac(k, volume, &t.id, &t.after);
    want.len() == mac.len() && want.bytes().zip(mac.bytes()).fold(0u8, |a, (x, y)| a | (x ^ y)) == 0
}

/// HEAD's history lost most of what it was: the snapshots it doesn't reach (neither forgotten nor failed pushes) are
/// at least two and more than HEAD's history holds; or more than half of the history the last forget recorded is
/// no longer reached (HEAD on a parentless snapshot, say). A person decides then, not a scheduled run. (A push that
/// lost the race for HEAD leaves one orphan, rarely more.)
fn orphaned_history(history: &[String], snaps: &BTreeMap<String, Snap>, forgotten: &BTreeSet<String>,
                    recorded: &[retention::ChainEntry]) -> bool {
    let in_history: BTreeSet<&String> = history.iter().collect();
    let older = snaps.iter().filter(|(id, x)| !in_history.contains(id) && !forgotten.contains(*id) && !x.failed).count();
    let recorded_now: Vec<&retention::ChainEntry> = recorded.iter().filter(|c| snaps.contains_key(&c.id) && !forgotten.contains(&c.id)).collect();
    let lost = recorded_now.iter().filter(|c| !in_history.contains(&c.id)).count();
    (older >= 2 && older > history.len()) || lost * 2 > recorded_now.len()
}

/// The places in `history` of the versions from which it goes on wrongly, or ends: it was cut off there.
/// - The parent isn't stored, or was removed, and the history that a forget `recorded` has no gap there: a forget writes that down with
///   what it removes. Also when the walk goes on after it, at a version that was recorded.
/// - The walk passes over a recorded version that isn't stored, though nobody removed it.
/// - It has no parent, and isn't the volume's first one: HEAD's generation says how many there were, and `depth`, that of HEAD, is as many
///   then. (The depth says nothing of the others: it is what a forget recorded when the history was whole.)
fn cuts(history: &[String], depth: u64, generation: u64, snaps: &BTreeMap<String, Snap>, forgotten: &BTreeSet<String>,
        recorded: &[retention::ChainEntry], parent_of: &dyn Fn(&str) -> Option<String>) -> Vec<usize> {
    let place: BTreeMap<&String, usize> = recorded.iter().enumerate().rev().map(|(n, c)| (&c.id, n)).collect();
    let cut_at = |i: usize| {
        let (next, at) = (history.get(i + 1), place.get(&history[i]).copied());
        let Some(p) = parent_of(&history[i]) else { return depth < generation };
        let gap = at.is_some_and(|n| recorded[n].gap);
        let lost = |id: &String| !snaps.contains_key(id) && !forgotten.contains(id);
        ((!snaps.contains_key(&p) || forgotten.contains(&p)) && !gap)
            || (next != Some(&p) && at.is_some_and(|n| recorded[n + 1..].iter().take_while(|c| Some(&c.id) != next).any(|c| lost(&c.id))))
    };
    (0..history.len()).filter(|i| cut_at(*i)).collect()
}

/// Of the `cuts` of HEAD's history, the first one beside which something was left, and that: the versions that aren't in this history and are
/// older than the one above the cut (not the forgotten ones, nor failed pushes). One of them is enough.
///
/// What was stored on top of a version of this history isn't from before it: a push that lost the race for HEAD, or was stopped. Unless that
/// version is itself one from before the cut, that the walk came to by what is recorded.
///
/// Two first pushes at once leave the one that lost beside the volume's first version, and when the generation has gone on without a
/// version since (a repair), the two can't be told apart: then it is stopped for, too. Older by one of the two clocks is older, that of
/// the machine that pushed or the server's.
fn cut_off<'a>(history: &[String], cuts: &[usize], snaps: &'a BTreeMap<String, Snap>, forgotten: &BTreeSet<String>,
               parent_of: &dyn Fn(&str) -> Option<String>) -> Option<(usize, Vec<&'a String>)> {
    let cuts: Vec<(usize, &Snap)> = cuts.iter().filter_map(|i| Some((*i, snaps.get(&history[*i])?))).collect();
    if cuts.is_empty() {
        return None;
    }
    // (the place in this history that each version was made on top of, MAX for none: each is walked once, however many there are)
    let mut on: BTreeMap<String, usize> = history.iter().enumerate().map(|(i, id)| (id.clone(), i)).collect();
    let mut made_on = |id: &String| {
        let (mut way, mut cur, mut place) = (vec![], Some(id.clone()), usize::MAX);
        while let Some(id) = cur.take() {
            if let Some(n) = on.get(&id) {
                place = *n;
                break;
            }
            cur = parent_of(&id);
            // (on none until the walk says so: one that comes back to itself ends here)
            on.insert(id.clone(), usize::MAX);
            way.push(id);
        }
        if place != usize::MAX {
            on.extend(way.into_iter().map(|id| (id, place)));
        }
        place
    };
    let in_history: BTreeSet<&String> = history.iter().collect();
    let older = |x: &Snap, than: &Snap| x.time < than.time || x.modified.zip(than.modified).is_none_or(|(a, b)| a < b);
    let (mut first, mut found) = (usize::MAX, vec![]);
    for (id, x) in snaps.iter().filter(|(id, x)| !in_history.contains(id) && !forgotten.contains(*id) && !x.failed) {
        let place = made_on(id);
        if let Some((i, _)) = cuts.iter().find(|(i, end)| place > *i && older(x, end)) {
            first = first.min(*i);
            found.push(id);
        }
    }
    (!found.is_empty()).then_some((first, found))
}

fn when(t: jiff::Timestamp) -> String {
    t.strftime("%Y-%m-%d %H:%M UTC").to_string()
}

pub(crate) fn run(s: &Session, keep: Keep, o: &Opts, out: &mut Out) -> Result<i32> {
    // (options are checked before anything is read, taken or changed)
    max_unused_limit(&o.max_unused)?;
    writable()?;
    let clock = server_clock(s.c)?;
    let lease = if o.apply { Some(Lease::take(&s.op, &clock)?) } else { None };
    // (the lease is released on every path out, a panic included, then the panic goes on)
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let code = run_leased(s, keep, o, &clock, lease.as_ref(), out)?;
        // (the reclaim runs under the same lease, and only after a prune that finished cleanly)
        if !o.reclaim || code != 0 {
            return Ok(code);
        }
        let code = reclaim(s, o, &clock, lease.as_ref(), out);
        // (what is stored now, also when it stopped after some deletes)
        if o.apply {
            out.put("repository_bytes", repo_bytes(&s.op).ok());
        }
        code
    }));
    if let Some(l) = lease {
        l.release();
    }
    match r {
        Ok(r) => r,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

fn run_leased(s: &Session, keep: Keep, o: &Opts, clock: &Clock, lease: Option<&Lease>, out: &mut Out) -> Result<i32> {
    let cmd = match keep { Keep::Policy(_) => "forget", Keep::History => "prune", Keep::Squash => "squash" };
    let prune = o.prune || keep == Keep::History;
    let ages = o.ages;
    let now = clock.now();
    out.put("layout", if ages.lock_age > 0 { "locked" } else { "plain" });
    out.put("server_time", now.to_string());
    out.put("applied", false);
    // (HEAD missing while the volume has snapshots, or unreadable: a HEAD problem, exit 5, and nothing is planned)
    let HeadRef { head, etag } = read_head(&s.op, "repo/", || Ok(true))?;
    let head = head.ok_or_else(|| stop("nothing-pushed", "nothing pushed yet: nothing to forget or prune"))?;
    let head_etag = etag.ok_or_else(|| anyhow!("HEAD has no ETag"))?;
    // (a prune never starts from a listing: a HEAD with no index list (an older client's) is refused until
    //  repair-head --apply writes it, so the listing pushes fall back to never races a deleter)
    if crate::legacy_head(&head) {
        return Err(stop("head-without-index-list", "HEAD names no index list (written by an older client): run \
            `sb-cloud repair-head --apply` first, which writes it; nothing was done"));
    }
    out.put("head", &head);
    let (fl, fl_etag) = read_forgotten(&s.op)?;
    let slot: Arc<GateSlot> = Arc::new(OnceLock::new());
    let repo = s.c.open_gated(slot.clone())?;

    // (every snapshot: its file's LastModified, and what it says)
    let listed: BTreeMap<String, Option<jiff::Timestamp>> = list_meta(&s.op, "repo/snapshots/")?.into_iter()
        .filter_map(|(k, m, _)| k.rsplit('/').next().filter(|i| retention::is_snapshot_id(i)).map(|i| (i.to_string(), m)))
        .collect();
    // (the initial retention scan: a snapshot file it can't read, decrypt or parse stops the run before a plan is made
    //  or retained data changed: exit 3 with `snapshots-unreadable`. The prune's own planning read later reads the
    //  snapshots again; a failure there comes after the retention changes and is exit 1)
    let all: BTreeMap<String, SnapshotFile> = match repo.get_all_snapshots() {
        Ok(v) => v.into_iter().map(|x| (x.id.to_hex().to_string(), x)).collect(),
        Err(e) => {
            // (say_err: through the same scrubber as every other line; a storage or decrypt error can carry a registered secret)
            crate::say_err(&format!("sb-cloud: a snapshot file couldn't be read ({e}); nothing was planned or deleted"));
            out.put("error", "snapshots-unreadable");
            return Ok(3);
        }
    };
    if !all.contains_key(&head.snapshot) {
        return Err(HeadProblem(format!("HEAD (generation {}) names snapshot {}, which isn't in the volume", head.generation, short(&head.snapshot))).into());
    }
    if let Some(f) = head_index_missing(&s.op, &head)? {
        return Err(HeadProblem(format!("HEAD names index file {}, which isn't stored: run `sb-cloud repair-head` first; \
            nothing was deleted", short(&f))).into());
    }
    let forgotten_ids = fl.ids();
    let parent_of = |id: &str| all.get(id).and_then(|x| x.parent).map(|p| p.to_hex().to_string());

    // (HEAD's visible history, newest first)
    let mut history = vec![head.snapshot.clone()];
    let mut seen: BTreeSet<String> = history.iter().cloned().collect();
    loop {
        let cur = history.last().unwrap().clone();
        let (next, _) = retention::next_in_history(&cur, parent_of(&cur).as_deref(), &forgotten_ids, &fl.chain, &mut |p| Ok(all.contains_key(p)))?;
        match next {
            Some(n) if seen.insert(n.clone()) => history.push(n),
            _ => break,
        }
    }
    let (bases, bases_expired) = read_bases(&s.op, now)?;
    let (trash, _): (Vec<TrashEntry>, _) = read_obj(&s.op, "TRASH")?;
    let trash_ids: BTreeSet<String> = trash.iter().map(|t| t.snapshot.clone()).collect();
    let snaps: BTreeMap<String, Snap> = all.iter().map(|(id, x)| (id.clone(), Snap {
        time: x.time.timestamp(),
        failed: x.summary.as_ref().is_some_and(|m| m.error_count > 0),
        modified: listed.get(id).copied().flatten(),
    })).collect();
    let key = hub_key()?;
    let unsigned: BTreeSet<String> = fl.forgotten.iter().filter(|t| !signed(key.as_deref(), &s.c.name, t)).map(|t| t.id.clone()).collect();
    let cuts = cuts(&history, depths(&history, &fl.depths())[0], head.generation, &snaps, &forgotten_ids, &fl.chain, &parent_of);
    let cut_here: BTreeSet<String> = cuts.iter().map(|i| history[*i].clone()).collect();
    if let Some((i, older)) = cut_off(&history, &cuts, &snaps, &forgotten_ids, &parent_of) {
        let (end, goes_on) = (&history[i], i + 1 < history.len());
        out.put("history_orphaned", true);
        out.put("history_ends", end);
        out.put("older_beside", older.len());
        let why = match parent_of(end) {
            None => "which has no parent, though the volume had more versions before it".into(),
            Some(_) if fl.chain.iter().any(|c| c.id == *end && c.gap) =>
                "and the version that a forget recorded as the next one isn't stored, and nothing says that it was removed".into(),
            Some(p) if forgotten_ids.contains(&p) => format!("whose parent {p} was removed, though no forget recorded that this history had it"),
            Some(p) => format!("whose parent {p} isn't stored, and nothing says that it was removed"),
        };
        let what = format!("HEAD's history {} at version {end}, {why}, and {} is stored beside it that is older",
            if goes_on { "has a hole" } else { "ends" }, if older.len() == 1 { "one".into() } else { format!("each of {}", older.len()) });
        if !o.allow_orphaned_history {
            return Err(stop("history-orphaned", format!("{what}: history may have been cut off there, and this would delete what was before. Nothing \
                was done. A person should look: `sb-cloud log --all` lists every stored version; --allow-orphaned-history plans anyway")));
        }
        out.say(format!("warning: {what} (--allow-orphaned-history: planning anyway)"));
    }
    if orphaned_history(&history, &snaps, &forgotten_ids, &fl.chain) {
        out.put("history_orphaned", true);
        if !o.allow_orphaned_history {
            return Err(stop("history-orphaned", "HEAD no longer reaches most of the volume's earlier history (moved to a parentless \
                or unrelated snapshot?): nothing was done. A person should look; --allow-orphaned-history plans anyway"));
        }
        out.say("warning: HEAD no longer reaches most of the volume's earlier history (--allow-orphaned-history: planning anyway)");
    }
    let decisions = retention::plan(&PlanIn {
        head: &head.snapshot, history: &history, snaps: &snaps, forgotten: &forgotten_ids, bases: &bases,
        trash: &trash_ids, keep, now, unsigned: &unsigned, vm_age: ages.vm_driven(),
    });
    let by_id: BTreeMap<&str, &Decision> = decisions.iter().map(|d| (d.id.as_str(), d)).collect();

    // (the forgotten list after this run: what it had (HEAD never), plus what this run forgets)
    // (a run that erases on purpose (squash, a purge, --immediate) is never undone: its tombstones aren't pending, and
    //  it retires earlier pending ones in the same write as its own)
    let erasure = keep == Keep::Squash || fl.purge || ages.immediate;
    let start = now.to_string();
    let mut next_list = fl.clone();
    next_list.forgotten.retain(|t| t.id != head.snapshot);
    for d in decisions.iter().filter(|d| !d.keep && !d.was_forgotten) {
        let after = ages.tombstone_after(listed.get(&d.id).copied().flatten(), now).to_string();
        let mac = key.as_deref().map(|k| tombstone_mac(k, &s.c.name, &d.id, &after));
        let pending = match (key.as_deref(), keep) {
            (Some(k), Keep::Policy(_)) if !erasure => Some(retention::Pending { mac: pending_mac(k, &s.c.name, &d.id, &after, &start), start: start.clone() }),
            _ => None,
        };
        next_list.forgotten.push(Tombstone { id: d.id.clone(), after, mac, pending });
    }
    next_list.chain = recorded_history(&history, &by_id, &all, &fl.chain, &next_list.ids(), &cut_here, &BTreeSet::new());
    // (a squash's prune repacks with max-unused 0, and so does every prune after it until one has no pack too young)
    if keep == Keep::Squash {
        next_list.purge = true;
    }
    // (the files that go now, and those the lock still holds)
    let mut files_go = vec![];
    let mut files_wait = vec![];
    for t in &next_list.forgotten {
        if by_id.get(t.id.as_str()).is_some_and(|d| d.keep) || !listed.contains_key(&t.id) {
            continue;
        }
        // (a signed tombstone's date counts too; an unsigned one's can't be trusted, and its drop waited already)
        let after_ok = ages.immediate || unsigned.contains(&t.id) || t.after.parse::<jiff::Timestamp>().is_ok_and(|a| a <= now);
        if ages.snapshot_file_deletable(listed[&t.id], now) && after_ok {
            files_go.push(t.id.clone());
        } else {
            files_wait.push(t.clone());
        }
    }
    let lost: Vec<&TrashEntry> = if keep == Keep::Squash {
        trash.iter().filter(|t| !by_id.get(t.snapshot.as_str()).is_some_and(|d| d.keep)).collect()
    } else {
        vec![]
    };

    // (the plan, newest first along history, then the rest by time)
    let pos: BTreeMap<&str, usize> = history.iter().enumerate().map(|(i, id)| (id.as_str(), i)).collect();
    let mut order: Vec<&Decision> = decisions.iter().collect();
    order.sort_by_key(|d| (pos.get(d.id.as_str()).copied().unwrap_or(usize::MAX), std::cmp::Reverse(snaps[&d.id].time)));
    let mut rows = vec![];
    for d in &order {
        let action = if d.keep { "kept" } else if d.was_forgotten { "forgotten" } else { "forget" };
        out.say(format!("{:<36} {}  {}", format!("{action}: {}", d.reasons.join(", ")), short(&d.id), when(snaps[&d.id].time)));
        rows.push(serde_json::json!({"snapshot": d.id, "time": snaps[&d.id].time.to_string(), "action": action, "reasons": d.reasons}));
    }
    let n_keep = decisions.iter().filter(|d| d.keep).count();
    let n_forget = decisions.iter().filter(|d| !d.keep && !d.was_forgotten).count();
    out.say(format!("{cmd}: {} snapshot(s): {n_keep} kept, {n_forget} to forget, {} forgotten earlier; \
                     {} snapshot file(s) deleted now, {} kept until the lock age passes",
                    decisions.len(), decisions.len() - n_keep - n_forget, files_go.len(), files_wait.len()));
    if bases_expired > 0 {
        out.say(format!("({bases_expired} bases/ registration(s) older than {} days keep nothing)", retention::BASES_MAX_AGE / 86400));
    }
    for t in &lost {
        out.say(format!("Trash entry lost: /{} (removed from {})", plain_path(&t.path), short(&t.snapshot)));
    }
    out.put("plan", rows);
    out.put("counts", serde_json::json!({"snapshots": decisions.len(), "kept": n_keep, "forget": n_forget,
        "forgotten_earlier": decisions.len() - n_keep - n_forget, "bases_expired": bases_expired}));
    out.put("snapshot_files", serde_json::json!({"delete": files_go,
        "wait": files_wait.iter().map(|t| serde_json::json!({"snapshot": t.id, "after": t.after})).collect::<Vec<_>>()}));
    if keep == Keep::Squash {
        out.put("trash_lost", lost.iter().map(|t| serde_json::json!({"snapshot": t.snapshot, "time": t.time})).collect::<Vec<_>>());
    }
    let purge = keep == Keep::Squash || fl.purge;
    // (prune's live set: a dropped snapshot whose file stays (the lock holds it, or the bucket refused) stays live,
    //  its blobs kept, until its file goes: within the lock window it can still be restored. Only the hub's
    //  --immediate, after a lift, drops it at once)
    let live_dropped = |gone: &BTreeSet<String>| -> Vec<rustic_core::repofile::SnapshotId> {
        decisions.iter().filter(|d| !d.keep && (ages.immediate || gone.contains(&d.id) || !listed.contains_key(&d.id)))
            .filter_map(|d| d.id.parse::<Id>().ok().map(Into::into)).collect()
    };

    if !o.apply {
        let mut left_unused = false;
        if prune {
            let popts = prune_options(o, &ages, purge, live_dropped(&files_go.iter().cloned().collect()))?;
            let plan = repo.prune_plan(&popts).map_err(|e| said!(e, "planning the prune: {e}"))?;
            let (packs, _) = pack_ages(&s.op)?;
            let young = packs.values().filter(|(m, _)| !ages.may_delete(*m, now)).count();
            put_prune_plan(&plan.stats, young, out);
            left_unused = unused_left(&plan.stats);
        }
        // (it would be gone at once only with nothing to wait for: the plain layout, --immediate --no-push-in-flight
        //  and a prune that leaves no unused bytes in a kept pack; the bucket may still refuse a delete. The plan
        //  also counts unused bytes of earlier-marked packs the run would delete, so a dry run may say "hidden"
        //  where the run says "removed": never the other way round)
        let would = prune && ages.threshold() == 0 && files_wait.is_empty() && !left_unused;
        say_removal(cmd, &ages, now, n_forget + lost.len() > 0, would, out);
        out.put("repository_bytes", repo_bytes(&s.op)?);
        out.say("dry run: nothing was changed (--apply does it)");
        return Ok(0);
    }

    // ---- apply: HEAD as planned, then the tombstones, then the deletes ----
    let lease = lease.expect("--apply takes the lease");
    test_pause("SBCLOUD_TEST_PAUSE_AFTER_PLAN");
    if let Some(why) = head_changed(&s.op, &head_etag) {
        return Ok(head_moved(out, why, "nothing was written"));
    }
    lease.renew()?;
    let written = forgotten_update(&s.op, fl_etag, fl.clone(), |f| {
        let have = f.ids();
        f.forgotten.retain(|t| t.id != head.snapshot);
        // (earlier tombstones are kept as they are, pending or not; an erasure retires every pending one)
        if erasure {
            f.forgotten.iter_mut().for_each(|t| t.pending = None);
        }
        f.forgotten.extend(next_list.forgotten.iter().filter(|t| !have.contains(&t.id)).cloned());
        f.chain = next_list.chain.clone();
        f.purge |= next_list.purge;
    })?;
    if !lost.is_empty() {
        let gone: BTreeSet<String> = lost.iter().map(|t| t.snapshot.clone()).collect();
        trash_update(&s.op, |t| t.retain(|e| !gone.contains(&e.snapshot)))?;
    }
    out.put("applied", true);
    test_pause("SBCLOUD_TEST_PAUSE_AFTER_TOMBSTONES");
    lease.renew()?;
    if let Some(why) = head_changed(&s.op, &head_etag) {
        return Ok(head_moved(out, why, "the forgotten list was written; nothing was deleted"));
    }
    // (read again now, after the forgotten list was written: a folder that registered one of these snapshots as its
    //  base meanwhile, or a Trash entry naming one, keeps it, and it comes off the forgotten list again. The other way
    //  round, a base registered after this read sees the forgotten list and records no base, so either the snapshot
    //  is kept or no folder relies on it)
    test_pause("SBCLOUD_TEST_PAUSE_BEFORE_SNAPSHOT_DELETES");
    let (bases_now, _) = read_bases(&s.op, clock.now())?;
    let (trash_now, _): (Vec<TrashEntry>, _) = read_obj(&s.op, "TRASH")?;
    let named_now: BTreeSet<String> = bases_now.into_iter().chain(trash_now.into_iter().map(|t| t.snapshot)).collect();
    // (every snapshot this run forgets that is named now is rescued, whatever its lock age: its tombstone goes and the
    //  history chain is recorded again with it kept, so HEAD~N walks to it. So is one an earlier run tombstoned that
    //  this plan keeps as a base or a Trash entry and that is still named: that run stopped (HEAD moved) after writing
    //  its tombstones, before its own rescue)
    let forgotten_now: BTreeSet<String> = if erasure { BTreeSet::new() } else {
        decisions.iter().filter(|d| !d.keep && !d.was_forgotten).map(|d| d.id.clone()).collect()
    };
    // (an earlier tombstone is a candidate only if an interrupted retention forget left it pending (the hub's MAC
    //  over its mark, within the bound, at this decision; see `rescue_candidate`), and this plan keeps it as a base or
    //  a Trash entry. The mark's MAC and the tombstone's own MAC are checked separately; hub-written entries carry
    //  both, so for them the reason filter adds nothing today (retention keeps a signed tombstone's snapshot only as a
    //  base or in the Trash), but it is required on its own, not inferred from the mark)
    let decided_at = clock.now().as_second();
    let pending_now: BTreeSet<String> = written.forgotten.iter()
        .filter(|t| pending_valid(key.as_deref(), &s.c.name, t, decided_at)).map(|t| t.id.clone()).collect();
    let kept_tombstoned: BTreeSet<String> = if erasure { BTreeSet::new() } else {
        decisions.iter()
            .filter(|d| rescue_candidate(d, pending_now.contains(&d.id)))
            .map(|d| d.id.clone()).collect()
    };
    // (an earlier-tombstoned one comes back only if its data is still all there: verified (index level) against HEAD's
    //  index list, the volume's index, as a pull would read it. One that doesn't verify, or can't be verified, keeps
    //  its tombstone (reported in `not_rescued`): a prune since may have dropped what only it used)
    let mut not_rescued: Vec<String> = vec![];
    // (why each wasn't rescued: data-missing (definitive), unreadable (a read failed: may be transient), not-on-history)
    let mut rescue_why: Vec<serde_json::Value> = vec![];
    // (against the index list of HEAD as it is now: HEAD read again, unmoved, right before the verify; its index files
    //  are read at the verify itself)
    if kept_tombstoned.iter().any(|id| named_now.contains(id)) {
        if let Some(why) = head_changed(&s.op, &head_etag) {
            return Ok(head_moved(out, why, "the forgotten list was written; nothing was deleted"));
        }
    }
    let mut rescued: BTreeSet<String> = forgotten_now.iter().filter(|id| named_now.contains(*id)).cloned().collect();
    for id in kept_tombstoned.iter().filter(|id| named_now.contains(*id)) {
        let ok = all.get(id).map_or(Some("not-stored"), |snap| {
            // (tests, hooks build only: SBCLOUD_TEST_FAIL_RESCUE_VERIFY makes the verify fail as a read error would)
            #[cfg(feature = "test-index-hooks")]
            if std::env::var("SBCLOUD_TEST_FAIL_RESCUE_VERIFY").is_ok() {
                return Some("unreadable");
            }
            set_index_allow(Some(head.index.iter().cloned().collect()));
            let v = repo.verify_snapshot(snap.tree, false);
            set_index_allow(None);
            match v {
                Ok(v) if v.problem_count == 0 && v.unreadable_index_files.is_empty() => None,
                Ok(v) if v.unreadable_index_files.is_empty() => Some("data-missing"),
                _ => Some("unreadable"),
            }
        });
        match ok {
            None => { rescued.insert(id.clone()); }
            Some(why) => { not_rescued.push(id.clone()); rescue_why.push(serde_json::json!({"snapshot": id, "reason": why})); }
        }
    }
    // (one an earlier run tombstoned isn't on HEAD's visible history (the walk skips it, and the chain that run
    //  recorded doesn't name it). The chain is recorded along a line that holds the visible history, in order, and
    //  between each two of its snapshots the stored parents the gap skipped (up to the next one, or a parent that
    //  isn't stored): a rescued snapshot lands at its parent position, and nothing visible is dropped. Kept are
    //  only the visible history's kept snapshots and the rescued ones; the others on the line are gaps)
    let line: Vec<String> = if rescued.iter().any(|id| kept_tombstoned.contains(id)) {
        let mut l: Vec<String> = vec![];
        let mut seen: BTreeSet<String> = BTreeSet::new();
        for (i, h) in history.iter().enumerate() {
            if seen.insert(h.clone()) { l.push(h.clone()); }
            let stop = history.get(i + 1);
            let mut cur = h.clone();
            while let Some(p) = parent_of(&cur).filter(|p| all.contains_key(p) && Some(p) != stop && !seen.contains(p)) {
                seen.insert(p.clone());
                l.push(p.clone());
                cur = p;
            }
        }
        // (fail closed: every visible snapshot is on the line, in order, or nothing is written)
        let mut it = l.iter();
        if !history.iter().all(|h| it.any(|x| x == h)) {
            return Err(stop("rescue-inconclusive", "the history line for the rescue couldn't be built: nothing was deleted; run again"));
        }
        l
    } else {
        history.clone()
    };
    // (an earlier-tombstoned one comes back only if it lands on that line: one the line can't reach (a stored parent
    //  chain from the visible history broken above it, e.g. its newer child deleted earlier) can't be put back on
    //  HEAD's history, so it stays forgotten (its file kept while named, its mark retired) and the run stops with
    //  exit 3 before any delete, as an unverified one does)
    let on_line: BTreeSet<&String> = line.iter().collect();
    let misplaced: Vec<String> = rescued.iter().filter(|id| kept_tombstoned.contains(*id) && !on_line.contains(id)).cloned().collect();
    for id in &misplaced {
        rescued.remove(id);
        not_rescued.push(id.clone());
        rescue_why.push(serde_json::json!({"snapshot": id, "reason": "not-on-history"}));
    }
    let line: Vec<String> = if rescued.iter().any(|id| kept_tombstoned.contains(id)) { line } else { history.clone() };
    out.put("not_rescued", &not_rescued);
    if !rescue_why.is_empty() {
        out.put("not_rescued_why", &rescue_why);
    }
    // (a snapshot named now keeps its file in this run, rescued or not: an erasure doesn't un-forget it, but doesn't
    //  delete what a folder relies on either)
    let files_go: Vec<String> = files_go.into_iter().filter(|id| !rescued.contains(id) && !named_now.contains(id)).collect();
    test_pause("SBCLOUD_TEST_PAUSE_AFTER_BASES_REREAD");
    // (the verifies can be slow: the lease and HEAD are confirmed again right before the completion write)
    lease.renew()?;
    if let Some(why) = head_changed(&s.op, &head_etag) {
        return Ok(head_moved(out, why, "the forgotten list was written; nothing was deleted"));
    }
    // (the completion write, always: the rescued come off the list, and every pending marker is retired, rescued or
    //  not, so an interrupted run's marks are assessed once and a completed run leaves none. Only a run with the hub's
    //  key assesses marks, so only it retires them: one without leaves them for the next hub run (an erasure retires
    //  them in its first write either way))
    let retire = key.is_some();
    let written = if rescued.is_empty() {
        let (cur, etag) = read_forgotten(&s.op)?;
        if retire && cur.forgotten.iter().any(|t| t.pending.is_some()) {
            forgotten_update(&s.op, etag, cur, |f| f.forgotten.iter_mut().for_each(|t| t.pending = None))?
        } else {
            written
        }
    } else {
        out.say(format!("kept: {} snapshot(s) registered as a base or in the Trash since the plan (no longer forgotten)", rescued.len()));
        // (one that comes back into the visible history shifts HEAD~N of every older snapshot by one)
        let back = rescued.iter().filter(|id| kept_tombstoned.contains(*id)).count();
        if back > 0 {
            out.put("history_shift", back);
            out.say(format!("{back} snapshot(s) back in HEAD's history: HEAD~N of older snapshots moved by up to {back}"));
        }
        let in_history: BTreeSet<&str> = history.iter().map(String::as_str).collect();
        let by_id_line: BTreeMap<&str, &Decision> = by_id.iter().filter(|(k, _)| in_history.contains(*k)).map(|(k, v)| (*k, *v)).collect();
        // (the rescued ones aren't removed any more. No gap is asked about there, though: one that was rescued comes right after its child on `line`)
        let gone: BTreeSet<String> = written.ids().into_iter().filter(|id| !rescued.contains(id)).collect();
        let chain = recorded_history(&line, &by_id_line, &all, &fl.chain, &gone, &cut_here, &rescued);
        let (cur, etag) = read_forgotten(&s.op)?;
        forgotten_update(&s.op, etag, cur, |f| {
            f.forgotten.retain(|t| !rescued.contains(&t.id));
            if retire {
                f.forgotten.iter_mut().for_each(|t| t.pending = None);
            }
            f.chain = chain.clone();
        })?
    };
    out.put("rescued", &rescued);
    // (a snapshot a base or the Trash names that couldn't come back (its data isn't all there, or couldn't be read)
    //  keeps its tombstone and its file, and the run stops here with exit 3 before any delete: a person (or the hub's
    //  alert) should look)
    if !not_rescued.is_empty() {
        out.put("error", "rescue-unverified");
        out.say(format!("{} snapshot(s) a base or the Trash names couldn't be rescued (their data didn't verify, or they \
            can't be put back on HEAD's history) and stay forgotten (their files kept): {}; nothing was deleted; a person \
            should look", not_rescued.len(), not_rescued.iter().map(|x| short(x)).collect::<Vec<_>>().join(", ")));
        return Ok(3);
    }
    let mut deleted = vec![];
    let mut refused_files = vec![];
    for id in &files_go {
        // (tests, hooks build only: SBCLOUD_TEST_REFUSE_DELETE=snapshots makes the bucket refuse it, as a lock does)
        #[cfg(feature = "test-index-hooks")]
        if std::env::var("SBCLOUD_TEST_REFUSE_DELETE").is_ok_and(|k| k == "snapshots") {
            refused_files.push(id.clone());
            continue;
        }
        match rt().block_on(s.op.delete(&format!("repo/snapshots/{id}"))) {
            Ok(()) => deleted.push(id.clone()),
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => deleted.push(id.clone()),
            Err(e) if refused(&e) => refused_files.push(id.clone()),
            Err(e) => return Err(stop_for("delete-failed", &e, format!("deleting a snapshot file failed ({}); the repository is readable, run again", e.kind()))),
        }
        if deleted.len() == 1 {
            // (tests: one snapshot file deleted, the others not yet)
            test_pause("SBCLOUD_TEST_PAUSE_AFTER_FIRST_SNAPSHOT_DELETE");
        }
    }
    // (tombstones of files that are gone: dropped)
    let gone: BTreeSet<String> = deleted.iter().cloned()
        .chain(written.forgotten.iter().filter(|t| !listed.contains_key(&t.id)).map(|t| t.id.clone())).collect();
    let written = if gone.is_empty() { written } else {
        let (cur, etag) = read_forgotten(&s.op)?;
        forgotten_update(&s.op, etag, cur, |f| f.forgotten.retain(|t| !gone.contains(&t.id)))?
    };
    out.put("snapshot_files_deleted", &deleted);
    out.put("snapshot_files_refused", &refused_files);
    out.say(format!("snapshot files: {} deleted, {} refused by the bucket (kept, for the next run), {} kept until the lock age passes",
                    deleted.len(), refused_files.len(), files_wait.len()));

    let mut pending = !files_wait.is_empty() || !refused_files.is_empty() || !written.forgotten.is_empty();
    let mut code = 0;
    if prune {
        lease.renew()?;
        let dropped = live_dropped(&deleted.iter().cloned().collect());
        // (a forgotten version whose file is still stored, and which this prune keeps the data of)
        let held = written.forgotten.iter().any(|t| listed.contains_key(&t.id) && !dropped.iter().any(|d| d.to_hex().to_string() == t.id));
        let popts = prune_options(o, &ages, purge, dropped)?;
        let (packs, sizes) = pack_ages(&s.op)?;
        let young = packs.values().filter(|(m, _)| !ages.may_delete(*m, clock.now())).count();
        let index = list_meta(&s.op, "repo/index/")?;
        let mut index_packs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut index_blobs: BTreeMap<String, BTreeMap<String, Vec<rustic_core::BlobId>>> = BTreeMap::new();
        for f in repo.stream_files::<rustic_core::repofile::IndexFile>().map_err(|e| said!(e, "reading the index: {e}"))? {
            let (id, ix) = f.map_err(|e| said!(e, "reading the index: {e}"))?;
            index_packs.insert(id.to_hex().to_string(), ix.packs.iter().map(|p| p.id.to_hex().to_string()).collect());
            index_blobs.insert(id.to_hex().to_string(), pack_blobs(&ix.packs));
        }
        let mut modified: BTreeMap<String, Option<jiff::Timestamp>> = packs.into_iter().map(|(k, (m, _))| (k, m)).collect();
        modified.extend(index.iter().map(|(k, m, _)| (k.clone(), *m)));
        let gate = Gate { op: s.op.clone(), head_etag: head_etag.clone(), clock: *clock, ages, modified, sizes,
                          index_packs, index_blobs, st: Mutex::new(GateState::default()) };
        let _ = slot.set(gate);
        let plan = repo.prune_plan(&popts).map_err(|e| said!(e, "planning the prune: {e}"))?;
        put_prune_plan(&plan.stats, young, out);
        let r = repo.prune(&popts, plan);
        let g = slot.get().unwrap();
        if r.is_ok() {
            // (an index file written since the plan: the packs it names, read through this prune's repository)
            let read_index = |id: &str| -> Result<IndexRead> {
                let iid: rustic_core::Id = id.parse().map_err(|e| anyhow!("index id {id}: {e:?}"))?;
                let ix: rustic_core::repofile::IndexFile = repo.get_file(&rustic_core::repofile::IndexId::from(iid))
                    .map_err(|e| said!(e, "reading index file {id}: {e}"))?;
                // (live and marked apart: both are named (kept by this run), only live ones are found by readers)
                Ok(IndexRead { live: pack_blobs(&ix.packs), marked: pack_blobs(&ix.packs_to_delete) })
            };
            let still_ours = || lease.renew().is_ok();
            if let Some(h) = g.finish(&head, &read_index, &still_ours)? {
                out.put("head", &h);
            }
        }
        // (whether unused bytes stay in kept packs, by a fresh plan after the run: the plan before it counts the
        //  unused bytes of earlier-marked packs this run deleted; only asked when nothing else is pending)
        let left_unused = r.is_ok() && popts.instant_delete
            && repo.prune_plan(&popts).map(|p| unused_left(&p.stats)).unwrap_or(true);
        let st = g.st.lock().unwrap();
        out.put("prune_result", serde_json::json!({
            "packs_deleted": st.packs_deleted, "pack_bytes_deleted": st.pack_bytes_deleted, "index_files_deleted": st.index_deleted,
            "packs_kept": st.packs_kept, "pack_bytes_kept": st.pack_bytes_kept, "index_files_kept": st.index_kept,
            "head_index_updated": st.head_index,
        }));
        let reasons = |m: &BTreeMap<&'static str, u64>| if m.is_empty() { String::new() } else {
            format!(" (kept: {})", m.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join(", "))
        };
        out.say(format!("prune: {} pack(s) ({}) deleted, {} kept ({}){}; {} index file(s) deleted, {} kept{}",
            st.packs_deleted, human(st.pack_bytes_deleted), st.packs_kept.values().sum::<u64>(), human(st.pack_bytes_kept),
            reasons(&st.packs_kept), st.index_deleted, st.index_kept.values().sum::<u64>(), reasons(&st.index_kept)));
        r.map_err(|e| stop_for("prune-failed", &e, format!("the prune stopped ({e}); the repository is readable, run again")))?;
        // (unused packs are marked, and deleted only by a later run, unless --immediate)
        pending |= !st.packs_kept.is_empty() || !popts.instant_delete || left_unused;
        if let Some((id, why)) = st.own_unread.clone() {
            drop(st);
            out.put("error", "new-index-unread");
            out.put("new_index_unread", id);
            crate::say_err(&format!("sb-cloud: an index file this prune wrote isn't stored as it was written ({why}): HEAD wasn't moved, \
                and no index file or pack was deleted; run it again"));
            code = 3;
        } else if st.inconclusive && !st.lease_lost && st.head_moved.is_none() {
            drop(st);
            out.put("error", "relist-inconclusive");
            out.say("index/ or HEAD couldn't be read (or HEAD is malformed) right before the pack deletes: every pack was kept; run again");
            code = 3;
        } else if st.lease_lost {
            drop(st);
            out.put("error", "lease-lost");
            out.say("the volume's lease was taken over after this prune's compare-and-swap: nothing more was deleted");
            code = 3;
        } else if let Some(why) = st.head_moved {
            let no_list = st.no_list;
            drop(st);
            let what = "the snapshot files and the index were handled; packs were kept for the next run";
            code = if no_list {
                stale(out, why, &format!("HEAD's new list of index files would have been empty, which can't be right ({what}); run it again"))
            } else {
                head_moved(out, why, what)
            };
        } else if written.purge && young == 0 && st.packs_kept.is_empty() && !held && st.index_kept.keys().all(|k| *k == "not-in-head") {
            // (the purge a squash left is done: this prune repacked with max-unused 0, no pack was too young for it,
            //  no dropped version's file still kept data, and no index file it replaced is left to name a pack live; else the next prune repacks with max-unused 0 again)
            drop(st);
            let (cur, etag) = read_forgotten(&s.op)?;
            forgotten_update(&s.op, etag, cur, |f| f.purge = false)?;
        }
    } else {
        pending = true;
    }
    // (one that this run would have forgotten, and that a folder or the Trash named meanwhile, wasn't removed)
    let back = forgotten_now.iter().filter(|id| rescued.contains(*id)).count();
    say_removal(cmd, &ages, clock.now(), n_forget - back + lost.len() > 0, !pending, out);
    out.put("repository_bytes", repo_bytes(&s.op)?);
    Ok(code)
}

/// Packs by key: LastModified and size; and the sizes alone.
#[allow(clippy::type_complexity)]
fn pack_ages(op: &opendal::Operator) -> Result<(BTreeMap<String, (Option<jiff::Timestamp>, u64)>, BTreeMap<String, u64>)> {
    let l = list_meta(op, "repo/data/")?;
    let sizes = l.iter().map(|(k, _, n)| (k.clone(), *n)).collect();
    Ok((l.into_iter().map(|(k, m, n)| (k, (m, n))).collect(), sizes))
}

/// `--max-unused`, checked before anything is changed: a percentage must be below 100 (rustic divides by 100 - p;
/// "unlimited" is the way to allow any amount).
pub(crate) fn max_unused_limit(v: &str) -> Result<rustic_core::LimitOption> {
    use std::str::FromStr;
    let l = rustic_core::LimitOption::from_str(v).map_err(|e| stop("usage", format!("--max-unused: {e}")))?;
    if let rustic_core::LimitOption::Percentage(p) = l {
        if p >= 100 {
            return Err(stop("usage", format!("--max-unused {p}%: a percentage must be below 100% (use --max-unused unlimited to allow any amount)")));
        }
    }
    Ok(l)
}

fn prune_options(o: &Opts, ages: &Ages, purge: bool, ignore: Vec<rustic_core::repofile::SnapshotId>) -> Result<rustic_core::PruneOptions> {
    let max_unused = if purge { rustic_core::LimitOption::Size(Default::default()) } else {
        max_unused_limit(&o.max_unused)?
    };
    let mut p = rustic_core::PruneOptions::default()
        .ignore_snaps(ignore)
        .max_unused(max_unused)
        // (no age by the index's own time, a writer's clock: the gate keeps what is younger than the threshold by
        //  LastModified, the server's clock, and a pack marked young is only deleted once old)
        .keep_pack(jiff::Span::new())
        // (marked packs are deleted by a later run past the grace: a push that started before this one and reuses a
        //  blob only dropped snapshots had keeps it, as the next prune sees and recovers)
        .keep_delete(jiff::Span::new().seconds((ages.grace - clock_shift().as_secs()).max(0)))
        .instant_delete(ages.immediate);
    if purge {
        p = p.max_repack(rustic_core::LimitOption::Unlimited);
    }
    Ok(p)
}

/// Whether the plan leaves unused bytes in packs it keeps (a pack shared with live data that isn't repacked, e.g.
/// with a high --max-unused): what was dropped is then still in storage, so it isn't "removed".
fn unused_left(st: &rustic_core::PruneStats) -> bool {
    let sz = st.size_sum();
    sz.unused > sz.remove + sz.repackrm
}

fn put_prune_plan(st: &rustic_core::PruneStats, young: usize, out: &mut Out) {
    let sz = st.size_sum();
    out.say(format!("prune plan: {} used, {} unused; repack {} pack(s) ({}, {} of it unused); {} pack(s) unused, {} unreferenced ({}); \
                     {} marked earlier to delete now; {} of {} index file(s) rewritten",
        human(sz.used), human(sz.unused), st.packs.repack, human(sz.repack), human(sz.repackrm), st.packs.unused,
        st.packs_unref, human(st.size_unref), st.packs_to_delete.remove, st.index_files_rebuild, st.index_files));
    if young > 0 {
        out.say(format!("kept: grace: {young} pack(s) younger than the threshold (by the server's clock) are never deleted by this run"));
    }
    out.put("prune", serde_json::json!({
        "used_bytes": sz.used, "unused_bytes": sz.unused,
        "repack_packs": st.packs.repack, "repack_bytes": sz.repack, "repack_unused_bytes": sz.repackrm,
        "unused_packs": st.packs.unused, "partly_used_packs": st.packs.partly_used, "kept_packs": st.packs.keep,
        "unreferenced_packs": st.packs_unref, "unreferenced_bytes": st.size_unref,
        "marked_delete_packs": st.packs_to_delete.remove, "marked_delete_bytes": st.size_to_delete.remove,
        "marked_kept_packs": st.packs_to_delete.keep, "recovered_packs": st.packs_to_delete.recover,
        "index_files": st.index_files, "index_files_rewritten": st.index_files_rebuild,
        "packs_within_grace": young,
    }));
}

/// What the person is told about removal: "removed now" only when nothing of it is left (a dry run: `done` is
/// whether it would be).
fn say_removal(cmd: &str, ages: &Ages, now: jiff::Timestamp, something: bool, done: bool, out: &mut Out) {
    if !something {
        return;
    }
    if done {
        out.say(format!("{cmd}: removed now"));
        out.put("removal", serde_json::json!({"state": "removed"}));
        return;
    }
    // (unused packs go once older than the threshold, by the first prune after: marked now, deleted past the grace)
    let until = jiff::Timestamp::from_second(now.as_second() + ages.threshold().max(if ages.immediate { 0 } else { ages.grace })).unwrap_or(now);
    out.say(format!("{cmd}: removed from history now; the bytes stay in storage, readable only with this volume's \
                     password, at least until {} (then a prune deletes them, once it repacks them or the unused-space tolerance \
                     allows)", when(until)));
    out.put("removal", serde_json::json!({"state": "hidden", "bytes_until": until.to_string()}));
}

/// Whether HEAD is still the object with this ETag (None). Else `Moved` when another was read, or none is there, and `Other` when
/// HEAD couldn't be read: that shows no change, and a prune stops for it all the same.
fn head_changed(op: &opendal::Operator, etag: &str) -> Option<StaleReason> {
    match read_head_inner(op) {
        Ok(HeadRef { etag: Some(e), .. }) if e == etag => None,
        Ok(_) => Some(StaleReason::Moved),
        Err(_) => Some(StaleReason::Other),
    }
}

fn head_moved(out: &mut Out, why: StaleReason, what: &str) -> i32 {
    stale(out, why, &match why {
        StaleReason::Moved => format!("HEAD moved while this ran ({what}); run it again to plan against the new HEAD"),
        _ => format!("HEAD couldn't be read again, so whether it moved isn't known ({what}); run it again"),
    })
}

fn stale(out: &mut Out, why: StaleReason, text: &str) -> i32 {
    crate::say_err(&format!("sb-cloud: {text}"));
    out.put("error", "stale");
    out.put("stale_reason", why);
    3
}

/// The depth of each version of `history`, from the oldest up: a recorded one as recorded, else one more than the next older.
fn depths(history: &[String], old: &BTreeMap<String, u64>) -> Vec<u64> {
    let mut depth = vec![0u64; history.len()];
    for i in (0..history.len()).rev() {
        depth[i] = match old.get(&history[i]) {
            Some(d) => *d,
            None if i + 1 < history.len() => depth[i + 1] + 1,
            None => 1,
        };
    }
    depth
}

/// The kept part of HEAD's history the next walk needs to cross gaps, newest first, with depths: every kept
/// snapshot next to a gap (a parent that is forgotten or gone). `gap` says that the parent was removed from this history: it is on the list of
/// `forgotten` ones that this run leaves, or was a gap in the `old` record. One whose parent is gone though nobody removed it stays without
/// the mark, one at which the history was `cut` off before this run too, and an old entry that is gone so stays, as it was: the next run sees
/// again that the history was cut off there ([`cuts`]). So do the recorded ones below it that this history doesn't come to now, though they are
/// stored: without them that gap would say, once the version is back, that nothing kept came after it.
///
/// An old entry's place is where this history came past it: behind the last version that had an entry above it or was made on it, and behind
/// those that follow that one by their parents. (Without one it isn't of this history: HEAD was moved.)
fn recorded_history(history: &[String], by_id: &BTreeMap<&str, &Decision>, all: &BTreeMap<String, SnapshotFile>,
                    old: &[retention::ChainEntry], forgotten: &BTreeSet<String>, cut: &BTreeSet<String>,
                    also_kept: &BTreeSet<String>) -> Vec<retention::ChainEntry> {
    let parent = |id: &str| all.get(id).and_then(|x| x.parent).map(|p| p.to_hex().to_string());
    let was_gap: BTreeSet<&String> = old.iter().filter(|c| c.gap).map(|c| &c.id).collect();
    let depth = depths(history, &old.iter().map(|c| (c.id.clone(), c.depth)).collect());
    let kept: Vec<usize> = (0..history.len())
        .filter(|i| also_kept.contains(&history[*i]) || by_id.get(history[*i].as_str()).is_some_and(|d| d.keep)).collect();
    let mut rec: Vec<(usize, retention::ChainEntry)> = vec![];
    for (j, &i) in kept.iter().enumerate() {
        let next = kept.get(j + 1).map(|&k| history[k].clone());
        let gap_below = parent(&history[i]).filter(|p| Some(p) != next.as_ref());
        let gap_above = j > 0 && parent(&history[kept[j - 1]]).as_deref() != Some(history[i].as_str());
        if gap_below.is_some() || gap_above {
            let gap = gap_below.is_some_and(|p| was_gap.contains(&history[i]) || (forgotten.contains(&p) && !cut.contains(&history[i])));
            rec.push((i, retention::ChainEntry { id: history[i].clone(), depth: depth[i], gap }));
        }
    }
    let place: BTreeMap<&String, usize> = history.iter().enumerate().map(|(i, id)| (id, i)).collect();
    let made_on: BTreeMap<String, usize> = history.iter().enumerate().filter_map(|(i, id)| Some((parent(id)?, i))).collect();
    let mut past: Option<usize> = None;
    for c in old {
        past = past.max(place.get(&c.id).copied()).max(made_on.get(&c.id).copied());
        // (and past those that follow by their parents, which may have no entry: were it between two of them, the upper one's parent would be another)
        while let Some(i) = past.filter(|i| history.get(i + 1).is_some_and(|next| parent(&history[*i]).as_ref() == Some(next))) {
            past = Some(i + 1);
        }
        if let Some(i) = past.filter(|_| !place.contains_key(&c.id) && !forgotten.contains(&c.id)) {
            rec.push((i, c.clone()));
        }
    }
    // (stable: the old ones come after the one that they were passed at, in their old order)
    rec.sort_by_key(|x| x.0);
    rec.into_iter().map(|x| x.1).collect()
}

/// Every object of the repository, in bytes (what storage bills).
fn repo_bytes(op: &opendal::Operator) -> Result<u64> {
    Ok(list_meta(op, "repo/")?.iter().map(|(_, _, n)| n).sum())
}

#[cfg(test)]
mod tests {
    fn set(v: &[&str]) -> BTreeSet<String> { v.iter().map(|x| x.to_string()).collect() }

    #[test]
    fn the_new_head_list_is_never_empty_and_never_a_listing() {
        let v = |x: &[&str]| x.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        // (the replaced HEAD's, plus this prune's own, less the retired; sorted, no duplicates)
        assert_eq!(new_head_list(&v(&["b", "a"]), &v(&["w", "a"]), &set(&["b"])), Some(v(&["a", "w"])));
        // (the last file retired and nothing written: no list, so nothing is published)
        assert_eq!(new_head_list(&v(&["a"]), &[], &set(&["a"])), None);
        // (the last file retired, this prune's own written: its own)
        assert_eq!(new_head_list(&v(&["a"]), &v(&["w"]), &set(&["a"])), Some(v(&["w"])));
    }

    #[test]
    fn a_retired_index_file_stays_while_a_pack_it_keeps_is_named_by_nothing_in_the_new_list() {
        // (HEAD names a and b; the plan retires a. a names p1 (stays) and p2 (deleted); b names p3)
        let head = vec!["a".to_string(), "b".to_string()];
        let mut packs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        packs.insert("a".into(), set(&["p1", "p2"]));
        packs.insert("b".into(), set(&["p3"]));
        let going = set(&["p2"]);
        let none: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        // (p1 named by nothing that stays: a is kept)
        assert_eq!(still_needed_index(&set(&["a"]), &head, &packs, &none, &going), set(&["a"]));
        // (the control: this prune's own new file names p1: a is retired)
        let mut own: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        own.insert("w".into(), set(&["p1"]));
        assert_eq!(still_needed_index(&set(&["a"]), &head, &packs, &own, &going), BTreeSet::new());
        // (b, which stays, names p1: a is retired)
        packs.insert("b".into(), set(&["p1", "p3"]));
        assert_eq!(still_needed_index(&set(&["a"]), &head, &packs, &none, &going), BTreeSet::new());
        // (b is retired too: then nothing that stays names p1 or p3, both kept)
        assert_eq!(still_needed_index(&set(&["a", "b"]), &head, &packs, &none, &going), set(&["a", "b"]));
        // (a file with no recorded packs stays)
        assert_eq!(still_needed_index(&set(&["c"]), &head, &packs, &own, &going), set(&["c"]));
        // (two retired files covering only each other: both uncovered in the same round, both kept)
        packs.insert("a".into(), set(&["p1", "p4"]));
        packs.insert("c".into(), set(&["p4"]));
        let head2 = vec!["a".to_string(), "c".to_string()];
        assert_eq!(still_needed_index(&set(&["a", "c"]), &head2, &packs, &none, &going), set(&["a", "c"]));
        // (a later round: a kept in the first (p1 uncovered) makes c, which a covers, retireable in the second)
        let head3 = vec!["a".to_string(), "c".to_string()];
        packs.insert("a".into(), set(&["p1", "p4"]));
        packs.insert("c".into(), set(&["p4"]));
        let mut own2: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        own2.insert("w".into(), set(&["p4"]));
        assert_eq!(still_needed_index(&set(&["a", "c"]), &head3, &packs, &own2, &going), set(&["a"]));
        // (the last file of HEAD's list retired: its live pack covered only by this prune's own file's MARKED
        //  (to-be-deleted) packs, which the caller counts as named: retired; not covered: kept)
        let headl = vec!["l".to_string()];
        let mut pl: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        pl.insert("l".into(), set(&["q1"]));
        let mut marked: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        marked.insert("w".into(), set(&["q1"]));
        assert_eq!(still_needed_index(&set(&["l"]), &headl, &pl, &marked, &BTreeSet::new()), BTreeSet::new());
        assert_eq!(still_needed_index(&set(&["l"]), &headl, &pl, &none, &BTreeSet::new()), set(&["l"]));
    }

    #[test]
    fn the_reclaim_recheck_keeps_what_new_files_name_and_stops_on_head_or_unreadable() {
        let set = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<BTreeSet<String>>();
        let planned = set(&["old"]);
        let known: BTreeMap<String, ()> = [("old".to_string(), ()), ("live".to_string(), ())].into_iter().collect();
        let read = |id: &str| -> Option<BTreeSet<String>> {
            match id { "new" => Some(["p2".to_string()].into_iter().collect()), _ => None }
        };
        let head = vec!["live".to_string()];
        // (a file written since the plan keeps what it names; known files are skipped)
        assert_eq!(relist_decision(&head, &planned, &known, &["live".into(), "new".into()], &read), (set(&["p2"]), None));
        // (HEAD now naming a planned file: nothing may be deleted)
        let h2 = vec!["live".to_string(), "old".to_string()];
        assert!(relist_decision(&h2, &planned, &known, &["live".into()], &read).1.is_some());
        // (a new file that can't be read: nothing may be deleted)
        assert!(relist_decision(&head, &planned, &known, &["live".into(), "bad".into()], &read).1.is_some());
    }

    #[test]
    fn a_reclaim_removes_only_old_files_no_head_names_and_packs_only_they_name() {
        let h = 3600;
        let (now, bound) = (1000 * h, 90 * h);
        let set = |xs: &[&str]| xs.iter().map(|x| x.to_string()).collect::<BTreeSet<String>>();
        let head = set(&["live"]);
        let mut files: BTreeMap<String, (Option<i64>, Option<BTreeSet<String>>)> = BTreeMap::new();
        files.insert("live".into(), (Some(now - 500 * h), Some(set(&["p1", "shared"]))));
        files.insert("old".into(), (Some(now - 100 * h), Some(set(&["p2", "shared", "gone"]))));
        files.insert("young".into(), (Some(now - 10 * h), Some(set(&["p3"]))));
        files.insert("oldfile_youngpack".into(), (Some(now - 100 * h), Some(set(&["p4"]))));
        let mut packs: BTreeMap<String, Option<i64>> = BTreeMap::new();
        for (p, age) in [("p1", 500), ("shared", 200), ("p2", 100), ("p3", 10), ("p4", 20)] {
            packs.insert(p.into(), Some(now - age * h));
        }
        let plan = reclaim_plan(&head, &files, &packs, now, bound, 0);
        // (the old file no HEAD names goes, and its own pack; the pack HEAD's file also names stays; a gone pack is
        //  nothing to delete; a younger file, or an old one with a young pack, stays with its pack)
        assert_eq!(plan, ReclaimPlan { index: set(&["old"]), packs: set(&["p2"]), inconclusive: None });
        // (HEAD's own file is never reclaimed, however old)
        assert!(!plan.index.contains("live"));
        // (a pack a younger file (a push in flight) names stays too)
        let mut f2 = files.clone();
        f2.insert("young2".into(), (Some(now - 5 * h), Some(set(&["p2"]))));
        assert_eq!(reclaim_plan(&head, &f2, &packs, now, bound, 0).packs, BTreeSet::new());
        // (a listed file that can't be read: nothing at all)
        let mut f3 = files.clone();
        f3.insert("unreadable".into(), (Some(now - 5 * h), None));
        let p3 = reclaim_plan(&head, &f3, &packs, now, bound, 0);
        assert!(p3.index.is_empty() && p3.packs.is_empty() && p3.inconclusive.is_some());
        // (a file or pack whose age isn't known is never old)
        let mut f4 = files.clone();
        f4.get_mut("old").unwrap().0 = None;
        assert_eq!(reclaim_plan(&head, &f4, &packs, now, bound, 0).index, BTreeSet::new());
        let mut pk = packs.clone();
        pk.insert("p2".into(), None);
        assert_eq!(reclaim_plan(&head, &files, &pk, now, bound, 0).index, BTreeSet::new());
        // (a pack no listed file names: gone once old, kept while young)
        let mut pu = packs.clone();
        pu.insert("loose_old".into(), Some(now - 100 * h));
        pu.insert("loose_young".into(), Some(now - 10 * h));
        let pl = reclaim_plan(&head, &files, &pu, now, bound, 0);
        assert!(pl.packs.contains("loose_old") && !pl.packs.contains("loose_young"));
        // (a lock age past the bound: the file (100 h) and its pack wait for it too; past it, they go)
        assert_eq!(reclaim_plan(&head, &files, &packs, now, bound, 200 * h), ReclaimPlan::default());
        assert_eq!(reclaim_plan(&head, &files, &packs, now, bound, 99 * h).index, set(&["old"]));
    }

    #[test]
    fn a_pack_whose_blob_has_its_other_copy_only_outside_head_is_neither_deleted_nor_coverage() {
        // (two pushes raced: HEAD names only the winner's file "win" (pack pw: blob x); the loser's file "lose" (pack
        //  q: blobs x, y) stayed outside HEAD's list. The plan saw both, rewrote "win" (this prune's own file "w" marks
        //  pw to delete) and kept q's copy of x)
        let bl = |ps: &[(&str, &[&str])]| -> BTreeMap<String, Vec<String>> {
            ps.iter().map(|(p, bs)| (p.to_string(), bs.iter().map(|b| b.to_string()).collect())).collect()
        };
        let head = vec!["win".to_string()];
        let mut listed: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
        listed.insert("win".into(), bl(&[("pw", &["x"])]));
        listed.insert("lose".into(), bl(&[("q", &["x", "y"])]));
        let none = BTreeMap::new();
        let marked_pw = bl(&[("pw", &["x"])]);
        // (pw holds x, whose other live copy only "lose" shows: held)
        assert_eq!(copies_outside_head(&head, &set(&["win"]), &listed, &none, &marked_pw), set(&["pw"]));
        // (so it isn't coverage: "win", naming pw live, stays in HEAD's list, and HEAD's snapshot finds x)
        let mut own: BTreeMap<String, IndexRead<String>> = BTreeMap::new();
        own.insert("w".into(), IndexRead { live: BTreeMap::new(), marked: marked_pw.clone() });
        let outside = copies_outside_head(&head, &set(&["win"]), &listed, &none, &marked_pw);
        let mut ip: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        ip.insert("win".into(), set(&["pw"]));
        ip.insert("lose".into(), set(&["q"]));
        assert_eq!(still_needed_index(&set(&["win"]), &head, &ip, &coverage_packs(&own, &outside), &BTreeSet::new()),
                   set(&["win"]));
        // (controls: no file outside HEAD: nothing held, the marked pack covers, "win" retires)
        let mut alone = listed.clone();
        alone.remove("lose");
        let none_out = copies_outside_head(&head, &set(&["win"]), &alone, &none, &marked_pw);
        assert_eq!(none_out, BTreeSet::new());
        assert_eq!(still_needed_index(&set(&["win"]), &head, &ip, &coverage_packs(&own, &none_out), &BTreeSet::new()),
                   BTreeSet::new());
        // (x copied into a pack this prune's file names live: visible, nothing held)
        assert_eq!(copies_outside_head(&head, &set(&["win"]), &listed, &bl(&[("n", &["x"])]), &marked_pw), BTreeSet::new());
        // ("win" not retiring: x visible through it, nothing held)
        assert_eq!(copies_outside_head(&head, &BTreeSet::new(), &listed, &none, &marked_pw), BTreeSet::new());
        // (the outside copy's pack is itself going: it is no copy, nothing held)
        let both = bl(&[("pw", &["x"]), ("q", &["x", "y"])]);
        assert_eq!(copies_outside_head(&head, &set(&["win"]), &listed, &none, &both), BTreeSet::new());
        // (a pack about to be deleted (not only marked) is held the same way)
        assert_eq!(copies_outside_head(&head, &set(&["win"]), &listed, &none, &bl(&[("pw", &["x"]), ("z", &["k"])])), set(&["pw"]));
    }

    #[test]
    fn a_verification_never_sees_an_unlisted_index_file() {
        // (with an allow-list (HEAD's list, or the list about to be published), an index file outside it is invisible,
        //  however present: it can't stand in for one the list misses)
        let id = |n: u8| Id::new([n; 32]);
        let all = vec![(id(1), 10), (id(2), 20), (id(3), 30)];
        let allow: BTreeSet<String> = [id(1), id(3)].iter().map(|i| i.to_hex().to_string()).collect();
        let shown: Vec<Id> = filter_index_ids(all.clone(), Some(&allow)).into_iter().map(|(i, _)| i).collect();
        assert_eq!(shown, vec![id(1), id(3)]);
        assert_eq!(filter_index_ids(all.clone(), None).len(), 3);
        assert!(filter_index_ids(all, Some(&BTreeSet::new())).is_empty());
    }


    #[test]
    fn max_unused_percentages_must_be_below_100() {
        for ok in ["0%", "5%", "99%", "unlimited", "10MiB"] {
            assert!(max_unused_limit(ok).is_ok(), "{ok}");
        }
        for bad in ["100%", "150%", "x"] {
            assert!(max_unused_limit(bad).is_err(), "{bad}");
        }
    }
    use super::*;

    fn id(n: u32) -> String {
        format!("{n:064x}")
    }

    #[test]
    fn the_recorded_history_marks_each_gap_with_depths_from_the_root() {
        // (history h=5 -> 4 -> 3 -> 2 -> 1 (the root); 5, 4 and 2 kept, 3 and 1 forgotten)
        let all: BTreeMap<String, SnapshotFile> = (1..=5u32).map(|i| {
            let mut s = SnapshotFile::default();
            s.parent = (i > 1).then(|| id(i - 1).parse::<Id>().unwrap().into());
            (id(i), s)
        }).collect();
        let history: Vec<String> = (1..=5u32).rev().map(id).collect();
        let decisions: Vec<Decision> = (1..=5u32).map(|i| Decision { id: id(i), keep: [5, 4, 2].contains(&i), reasons: vec![], was_forgotten: false }).collect();
        let by_id: BTreeMap<&str, &Decision> = decisions.iter().map(|d| (d.id.as_str(), d)).collect();
        let forgotten: BTreeSet<String> = [id(3), id(1)].into();
        let rec = recorded_history(&history, &by_id, &all, &[], &forgotten, &BTreeSet::new(), &BTreeSet::new());
        let got: Vec<(String, u64, bool)> = rec.iter().map(|c| (c.id.clone(), c.depth, c.gap)).collect();
        // (5 is its child's parent: not needed; 4's parent is gone (a gap), 2 is past it, and its parent is gone too)
        assert_eq!(got, vec![(id(4), 4, true), (id(2), 2, true)]);
        // (the walk over it: 5, 4, then 2 past the gap, then the end)
        let mut exists = |_: &str| -> Result<bool> { Ok(true) };
        assert_eq!(retention::next_in_history(&id(5), Some(&id(4)), &forgotten, &rec, &mut exists).unwrap(), (Some(id(4)), false));
        assert_eq!(retention::next_in_history(&id(4), Some(&id(3)), &forgotten, &rec, &mut exists).unwrap(), (Some(id(2)), true));
        assert_eq!(retention::next_in_history(&id(2), Some(&id(1)), &forgotten, &rec, &mut exists).unwrap(), (None, true));
        // (a later forget keeps what was recorded: depths from the record, not from the gap)
        // (and the gaps, also when the list has none of the removed ones any more)
        let history2 = vec![id(5), id(4), id(2)];
        let none = BTreeSet::new();
        let rec2 = recorded_history(&history2, &by_id, &all, &rec, &none, &none, &none);
        assert_eq!(rec2.iter().map(|c| (c.depth, c.gap)).collect::<Vec<_>>(), vec![(4, true), (2, true)]);
        let all_ids = |keep: &[u32]| keep.iter().map(|i| id(*i)).collect::<BTreeSet<_>>();
        // (nobody removed 3 and 1: they are lost, and that isn't written down as a gap)
        let short = |rec: Vec<retention::ChainEntry>| rec.iter().map(|c| (c.depth, c.gap)).collect::<Vec<_>>();
        assert_eq!(short(recorded_history(&history2, &by_id, &all, &[], &none, &none, &none)), [(2, false), (1, false)]);
        // (nor is a recorded one that is lost, 2: it stays in its place, until it is removed)
        let without: BTreeMap<String, SnapshotFile> = all.iter().filter(|(i, _)| **i != id(2)).map(|(i, x)| (i.clone(), x.clone())).collect();
        let rec3 = recorded_history(&[id(5), id(4)], &by_id, &without, &rec, &none, &none, &none);
        assert_eq!(rec3.iter().map(|c| (c.id.clone(), c.gap)).collect::<Vec<_>>(), [(id(4), true), (id(2), true)]);
        assert_eq!(short(recorded_history(&[id(5), id(4)], &by_id, &without, &rec, &BTreeSet::from([id(2)]), &none, &none)), [(4, true)]);
        // (3 and 1 were removed before, and no gap was recorded: the history was cut off at 4 and at 2 before this run, and that isn't settled by it)
        assert_eq!(short(recorded_history(&history2, &by_id, &all, &[], &forgotten, &all_ids(&[4, 2]), &none)), [(2, false), (1, false)]);
        // (4 is lost, which has a gap under it: 5 has none, though its parent isn't there, and 4 keeps its own for when it is back)
        let without: BTreeMap<String, SnapshotFile> = all.iter().filter(|(i, _)| **i != id(4)).map(|(i, x)| (i.clone(), x.clone())).collect();
        let first = vec![retention::ChainEntry { id: id(5), depth: 5, gap: false }, rec[0].clone(), rec[1].clone()];
        assert_eq!(short(recorded_history(&[id(5), id(2)], &by_id, &without, &first, &none, &none, &none)), [(5, false), (4, true), (2, true)]);
        // (3 comes back, as a base does that was registered meanwhile: 4 has no gap any more, and 3 has none that 2 doesn't fill)
        assert_eq!(short(recorded_history(&history, &by_id, &all, &[], &all_ids(&[1]), &none, &all_ids(&[3]))), [(2, true)]);
    }

    #[test]
    fn a_recorded_version_that_is_lost_stays_where_the_history_came_past_it() {
        // (one line, 10 to 1; those in `history` and beside it are stored, the ones to `keep` stay)
        let rec = |history: &[u32], beside: &[u32], keep: &[u32], old: &[(u32, bool)], removed: &[u32], cut: &[u32]| {
            let ids = |v: &[u32]| v.iter().map(|i| id(*i)).collect::<BTreeSet<_>>();
            let all: BTreeMap<String, SnapshotFile> = history.iter().chain(beside).map(|i| {
                let mut s = SnapshotFile::default();
                s.parent = (*i > 1).then(|| id(i - 1).parse::<Id>().unwrap().into());
                (id(*i), s)
            }).collect();
            let old: Vec<_> = old.iter().map(|(i, gap)| retention::ChainEntry { id: id(*i), depth: u64::from(*i), gap: *gap }).collect();
            let rec = recorded_history(&history.iter().map(|i| id(*i)).collect::<Vec<_>>(), &BTreeMap::new(), &all, &old, &ids(removed), &ids(cut), &ids(keep));
            rec.iter().map(|c| ((1..=10).find(|n| id(*n) == c.id).unwrap(), c.gap)).collect::<Vec<_>>()
        };
        // (2 is lost, which was passed after 4. 5 has been pushed since, and is newer: 2 comes after it, though 8 and 4, its old neighbours, are removed now)
        assert_eq!(rec(&[10, 8, 7, 6, 5, 4], &[], &[10, 5], &[(10, true), (8, false), (4, true), (2, false)], &[9, 8, 7, 6, 4, 3], &[]), [(10, true), (5, true), (2, false)]);
        // (8 is lost, on which 9 was made after the last record, and 6, that the walk didn't come to: all after 9, which gets no mark)
        assert_eq!(rec(&[10, 9], &[3], &[10, 9], &[(8, true), (6, true), (3, true)], &[7, 5, 4, 2, 1], &[9]), [(9, false), (8, true), (6, true), (3, true)]);
        // (3 is stored, and stays too: 6 has a gap under it, and 3 is what comes after that. Not when this run removes it)
        assert_eq!(rec(&[10, 9], &[3], &[10, 9], &[(8, true), (6, true), (3, true)], &[7, 5, 4, 3, 2, 1], &[9]), [(9, false), (8, true), (6, true)]);
        // (nor one that is stored and not of this history: HEAD was moved back, or to a line from 3 on)
        assert_eq!(rec(&[4, 3], &[8, 6], &[4, 3], &[(8, true), (6, false), (3, true)], &[7, 2], &[]), [(3, true)]);
        // (the second write, after a folder registered 9 while the forget ran, so that 8 is removed and 9 isn't: 7 is lost, on which 8 was made, and 5 below it stays with it)
        assert_eq!(rec(&[10, 9, 8], &[5], &[10, 9], &[(7, true), (5, true)], &[8, 6, 4, 3, 2, 1], &[]), [(9, true), (7, true), (5, true)]);
        // (4 and 3 are lost. 5 has no entry, and follows 6 by its parent: 3 comes after it, though 6 is removed now. 1 is stored, and stays behind 3)
        assert_eq!(rec(&[8, 6, 5], &[1], &[8, 5], &[(8, true), (6, false), (3, true), (1, false)], &[7, 6, 2], &[5]), [(8, true), (5, false), (3, true), (1, false)]);
        // (between two that are kept; and one above all that this history has, as when HEAD was moved back: it isn't of this history)
        assert_eq!(rec(&[10, 9, 8, 3], &[], &[10, 9, 8, 3], &[(8, true), (6, false), (3, true)], &[7, 2], &[8]), [(8, true), (6, false), (3, true)]);
        assert_eq!(rec(&[4, 3], &[], &[4, 3], &[(8, true), (3, true)], &[7, 2], &[]), [(3, true)]);
    }

    #[test]
    fn only_the_hub_key_signs_a_tombstone() {
        let key = b"0123456789abcdef0123456789abcdef";
        let after = "2026-12-24T00:00:00Z".to_string();
        let mut t = Tombstone { id: id(1), after: after.clone(), mac: Some(tombstone_mac(key, "vol", &id(1), &after)), pending: None };
        assert!(signed(Some(key), "vol", &t));
        assert!(!signed(None, "vol", &t), "without the key nothing counts as signed");
        assert!(!signed(Some(b"another key, also 32 bytes long!"), "vol", &t));
        assert!(!signed(Some(key), "other-vol", &t), "a MAC is for one volume");
        t.after = "2026-12-17T00:00:00Z".into();
        assert!(!signed(Some(key), "vol", &t), "a changed date breaks the MAC");
        t.after = after;
        t.id = id(2);
        assert!(!signed(Some(key), "vol", &t), "moved to another id: not signed");
        t.mac = None;
        assert!(!signed(Some(key), "vol", &t));
    }

    #[test]
    fn only_a_marked_earlier_tombstone_kept_as_a_base_or_in_the_trash_is_a_rescue_candidate() {
        let d = |keep: bool, was: bool, reasons: Vec<&'static str>| Decision { id: id(1), keep, reasons, was_forgotten: was };
        assert!(rescue_candidate(&d(true, true, vec!["base"]), true));
        assert!(rescue_candidate(&d(true, true, vec!["trash"]), true));
        assert!(rescue_candidate(&d(true, true, vec!["grace", "base"]), true));
        assert!(!rescue_candidate(&d(true, true, vec!["base"]), false), "no valid mark");
        assert!(!rescue_candidate(&d(true, true, vec!["grace"]), true), "kept for grace only");
        assert!(!rescue_candidate(&d(true, true, vec!["unsigned tombstone"]), true), "kept as a VM's tombstone only");
        assert!(!rescue_candidate(&d(true, true, vec!["HEAD"]), true), "HEAD");
        assert!(!rescue_candidate(&d(true, false, vec!["base"]), true), "not on the forgotten list");
        assert!(!rescue_candidate(&d(false, true, vec![]), true), "not kept");
        assert!(!rescue_candidate(&d(false, true, vec!["base"]), true), "not kept, even with a base reason listed");
    }

    #[test]
    fn a_tombstone_is_pending_only_with_the_hubs_mac_over_its_start_within_the_bound() {
        let key = b"0123456789abcdef0123456789abcdef";
        let after = "2026-12-24T00:00:00Z".to_string();
        let start = "2026-12-20T00:00:00Z".to_string();
        let s0 = start.parse::<jiff::Timestamp>().unwrap().as_second();
        let p = |st: &str| retention::Pending { start: st.into(), mac: pending_mac(key, "vol", &id(1), &after, st) };
        let mut t = Tombstone { id: id(1), after: after.clone(), mac: Some(tombstone_mac(key, "vol", &id(1), &after)), pending: Some(p(&start)) };
        assert!(pending_valid(Some(key), "vol", &t, s0 + 3600));
        assert!(pending_valid(Some(key), "vol", &t, s0 + PENDING_BOUND), "at the bound");
        assert!(!pending_valid(Some(key), "vol", &t, s0 + PENDING_BOUND + 1), "past the bound (a replay later)");
        assert!(pending_valid(Some(key), "vol", &t, s0 - PENDING_SKEW), "within the skew");
        assert!(!pending_valid(Some(key), "vol", &t, s0 - PENDING_SKEW - 1), "future-dated");
        assert!(!pending_valid(None, "vol", &t, s0), "without the key nothing is pending");
        assert!(!pending_valid(Some(b"another key, also 32 bytes long!"), "vol", &t, s0));
        assert!(!pending_valid(Some(key), "other-vol", &t, s0), "for one volume");
        // (the tombstone's own MAC doesn't make it pending: domain-separated)
        t.pending = Some(retention::Pending { start: start.clone(), mac: tombstone_mac(key, "vol", &id(1), &after) });
        assert!(!pending_valid(Some(key), "vol", &t, s0));
        // (a refreshed start breaks the MAC: a retry or a VM can't extend it)
        t.pending = Some(retention::Pending { start: "2026-12-21T00:00:00Z".into(), mac: pending_mac(key, "vol", &id(1), &after, &start) });
        assert!(!pending_valid(Some(key), "vol", &t, s0 + 86400));
        // (an unparsable start, a moved id, a changed date, an absent marker)
        t.pending = Some(p("yesterday"));
        assert!(!pending_valid(Some(key), "vol", &t, s0));
        t.pending = Some(p(&start));
        t.after = "2026-12-17T00:00:00Z".into();
        assert!(!pending_valid(Some(key), "vol", &t, s0));
        t.after = after;
        t.id = id(2);
        assert!(!pending_valid(Some(key), "vol", &t, s0));
        t.id = id(1);
        t.pending = None;
        assert!(!pending_valid(Some(key), "vol", &t, s0));
    }

    #[test]
    fn a_history_that_was_cut_off_is_told_from_a_whole_one() {
        let t = |d: u32| format!("2026-12-{d:02}T00:00:00Z").parse::<jiff::Timestamp>().unwrap();
        let snap = |d: u32| Snap { time: t(d), failed: false, modified: Some(t(d)) };
        let none = BTreeSet::new();
        // (HEAD 9 on 8, which has no parent; 1 is older)
        let history = [9, 8].map(id);
        let parents: BTreeMap<String, String> = [(9, 8), (5, 8), (4, 5), (3, 1)].iter().map(|(a, b)| (id(*a), id(*b))).collect();
        let parent_of = |i: &str| parents.get(i).cloned();
        let of = |days: &[(u32, u32)]| days.iter().map(|(i, d)| (id(*i), snap(*d))).collect::<BTreeMap<_, _>>();
        let cut = |snaps: &BTreeMap<String, Snap>, depth, generation, forgotten: &BTreeSet<String>|
            cut_off(&history, &cuts(&history, depth, generation, snaps, forgotten, &[], &parent_of), snaps, forgotten, &parent_of).map_or(0, |(i, older)| { assert_eq!(i, 1); older.len() });
        let one = of(&[(9, 9), (8, 8), (1, 1)]);
        assert_eq!(cut(&one, 2, 12, &none), 1);
        // (HEAD's generation says that there were no more; or they were forgotten, or failed)
        assert_eq!((cut(&one, 2, 2, &none), cut(&one, 12, 12, &none), cut(&one, 2, 12, &BTreeSet::from([id(1)]))), (0, 0, 0));
        let mut failed = one.clone();
        failed.get_mut(&id(1)).unwrap().failed = true;
        assert_eq!(cut(&failed, 2, 12, &none), 0);
        // (stored on top of this history, though a clock says that they are older; newer ones beside it; one older than that on an old one)
        assert_eq!(cut(&of(&[(9, 9), (8, 8), (5, 1), (4, 2)]), 2, 12, &none), 0);
        assert_eq!(cut(&of(&[(9, 9), (8, 8), (1, 10)]), 2, 12, &none), 0);
        assert_eq!(cut(&of(&[(9, 9), (8, 8), (1, 1), (3, 2)]), 2, 12, &none), 2);
        // (the first version is kept and the ones after it were removed: the depth that was recorded says that it is the first, not how many are left)
        let entry = |i: u32, depth: u64, gap: bool| retention::ChainEntry { id: id(i), depth, gap };
        let recorded = [entry(9, 12, true), entry(8, 1, false)];
        let known = recorded.iter().map(|c| (c.id.clone(), c.depth)).collect();
        assert_eq!((depths(&history, &known)[0], cut(&one, depths(&history, &known)[0], 12, &none), cut(&one, history.len() as u64, 12, &none)), (12, 0, 1));
        // (older by one clock alone, or one that isn't known)
        for (time, modified) in [(1, Some(t(10))), (10, Some(t(1))), (10, None)] {
            let mut snaps = of(&[(9, 9), (8, 8)]);
            snaps.insert(id(1), Snap { time: t(time), failed: false, modified });
            assert_eq!(cut(&snaps, 2, 12, &none), 1);
        }
    }

    #[test]
    fn a_version_that_was_lost_after_a_forget_cuts_the_history_off() {
        let t = |d: u32| format!("2026-12-{d:02}T00:00:00Z").parse::<jiff::Timestamp>().unwrap();
        // (one line, 9 to 1, a day apart; HEAD's generation is 9, and its depth too, as a forget records it. `stored` are the ones that are there)
        let parent_of = |i: &str| (2..=9).find(|n| id(*n) == i).map(|n| id(n - 1));
        let entry = |(i, gap): &(u32, bool)| retention::ChainEntry { id: id(*i), depth: u64::from(*i), gap: *gap };
        let cut = |stored: &[u32], recorded: &[(u32, bool)], forgotten: &[u32]| {
            let snaps: BTreeMap<String, Snap> = stored.iter().map(|i| (id(*i), Snap { time: t(*i), failed: false, modified: Some(t(*i)) })).collect();
            let (chain, gone): (Vec<_>, BTreeSet<String>) = (recorded.iter().map(entry).collect(), forgotten.iter().map(|i| id(*i)).collect());
            let mut history = vec![id(9)];
            while let Some(n) = { let cur = history.last().unwrap(); retention::next_in_history(cur, parent_of(cur).as_deref(), &gone, &chain, &mut |p| Ok(snaps.contains_key(p))).unwrap().0 } {
                history.push(n);
            }
            let n = |i: &String| (1..=9).find(|n| id(*n) == *i).unwrap();
            cut_off(&history, &cuts(&history, 9, 9, &snaps, &gone, &chain, &parent_of), &snaps, &gone, &parent_of).map(|(i, older)| (n(&history[i]), older.into_iter().map(n).collect::<Vec<_>>()))
        };
        // (nothing was forgotten: 5 is lost)
        assert_eq!(cut(&[9, 8, 7, 6, 4, 3, 2, 1], &[], &[]), Some((6, vec![1, 2, 3, 4])));
        // (7 was forgotten, and is gone from the list or not; nothing is lost)
        let daily = [(8, true), (6, false)];
        assert_eq!((cut(&[9, 8, 6, 5, 4, 3, 2, 1], &daily, &[]), cut(&[9, 8, 7, 6, 5, 4, 3, 2, 1], &daily, &[7])), (None, None));
        // (then 4 is: the walk ends at 5)
        assert_eq!(cut(&[9, 8, 6, 5, 3, 2, 1], &daily, &[]), Some((5, vec![1, 2, 3])));
        // (2 and 1 were forgotten too: the walk goes on at 3, and what is between isn't reached: 5 is lost, so 4 is beside it; or 6, which was recorded itself; or 4)
        let three = [(8, true), (6, false), (3, true)];
        assert_eq!(cut(&[9, 8, 6, 5, 4, 3], &three, &[]), None);
        assert_eq!(cut(&[9, 8, 6, 4, 3], &three, &[]), Some((6, vec![4])));
        assert_eq!(cut(&[9, 8, 5, 4, 3], &three, &[]), Some((8, vec![4, 5])));
        assert_eq!(cut(&[9, 8, 5, 4], &three, &[]), Some((8, vec![4, 5])));
        assert_eq!(cut(&[9, 8, 6, 5, 3], &three, &[]), Some((5, vec![3])));
        // (3 is lost, which was recorded: it is 4 at which the history ends, not 8, from which the walk went on at 6 as it should)
        assert_eq!(cut(&[9, 8, 6, 5, 4, 2, 1], &three, &[]), Some((4, vec![1, 2])));
        // (6 was recorded, and removed since)
        assert_eq!(cut(&[9, 8, 5, 4, 3], &three, &[6]), None);
        // (the parent of 8 was removed, and nothing that was recorded says that 8 was in the history then: HEAD was moved to it, say)
        assert_eq!(cut(&[9, 8, 7, 6, 5], &[], &[7]), Some((8, vec![5, 6])));
        // (nothing is beside it: 5 and 4 are lost, and the walk goes on at 3, which isn't in danger; or 3 is, with nothing before it)
        assert_eq!((cut(&[9, 8, 6, 3], &three, &[]), cut(&[9, 8, 6, 5, 4], &three, &[])), (None, None));
    }

    #[test]
    fn many_versions_beside_a_history_that_was_cut_off_are_told_in_time() {
        // (in one chain, beside the history or on top of it, each version walked once: a walk for each of them from its start takes hours)
        const N: u32 = 20_000;
        let name = |i: u32| format!("{i:064x}");
        let t = |s: u32| jiff::Timestamp::from_second(1_800_000_000 + i64::from(s)).unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let none = BTreeSet::new();
            let snaps: BTreeMap<String, Snap> = (0..=N).map(|i| (name(i), Snap { time: t(i), failed: false, modified: Some(t(i)) })).collect();
            // (HEAD is the newest one, and has no parent. The others in one chain, by their names forwards and backwards; in a circle; and on top of HEAD)
            let up = |i: &str| u32::from_str_radix(&i[56..], 16).unwrap();
            let chain = |i: &str| Some(up(i)).filter(|i| *i != 0 && *i != N).map(|i| name(i - 1));
            let back = |i: &str| Some(up(i)).filter(|i| *i < N - 1).map(|i| name(i + 1));
            let circle = |i: &str| Some(up(i)).filter(|i| *i != N).map(|i| name((i + 1) % N));
            let on_top = |i: &str| Some(up(i)).filter(|i| *i != N).map(|i| name(i + 1));
            let count = |parent_of: &dyn Fn(&str) -> Option<String>| cut_off(&[name(N)], &cuts(&[name(N)], 1, u64::from(N) + 1, &snaps, &none, &[], parent_of), &snaps, &none, parent_of).map_or(0, |x| x.1.len());
            _ = tx.send([count(&chain), count(&back), count(&circle), count(&on_top)]);
        });
        let n = N as usize;
        assert_eq!(rx.recv_timeout(std::time::Duration::from_secs(60)).expect("it takes too long"), [n, n, n, 0]);
    }

    #[test]
    fn history_lost_to_a_parentless_head_is_reported() {
        let t = |s: &str| s.parse::<jiff::Timestamp>().unwrap();
        let snap = |m: &str, failed: bool| Snap { time: t(m), failed, modified: Some(t(m)) };
        // (HEAD 9 is new and parentless; 1-4 were history before it)
        let mut snaps: BTreeMap<String, Snap> = (1..=4u32).map(|i| (id(i), snap(&format!("2026-12-1{i}T00:00:00Z"), false))).collect();
        snaps.insert(id(9), snap("2026-12-16T00:00:00Z", false));
        let none = BTreeSet::new();
        assert!(orphaned_history(&[id(9)], &snaps, &none, &[]));
        // (HEAD moved to the first commit, which has no parent: the same)
        assert!(orphaned_history(&[id(1)], &snaps, &none, &[]));
        // (they were forgotten (by the hub) or failed pushes: nothing lost)
        let all: BTreeSet<String> = (1..=4).map(id).collect();
        assert!(!orphaned_history(&[id(9)], &snaps, &all, &[]));
        let failed: BTreeMap<String, Snap> = snaps.iter().map(|(k, v)| (k.clone(), Snap { failed: k != &id(9), ..v.clone() })).collect();
        assert!(!orphaned_history(&[id(9)], &failed, &none, &[]));
        // (one orphan, a push that lost the race, against a long history: normal)
        let history: Vec<String> = [9, 4, 3, 2].map(id).to_vec();
        assert!(!orphaned_history(&history, &snaps, &none, &[]));
        // (the recorded history mostly unreached)
        let rec: Vec<retention::ChainEntry> = [3, 2, 1].iter().map(|&i| retention::ChainEntry { id: id(i), depth: i as u64, gap: true }).collect();
        let history: Vec<String> = [9, 4, 3].map(id).to_vec();
        assert!(orphaned_history(&history, &snaps, &none, &rec));
    }

    #[test]
    fn a_refused_delete_is_the_bucket_lock() {
        let e = opendal::Error::new(opendal::ErrorKind::PermissionDenied, "AccessDenied");
        assert!(refused(&e));
        let e = opendal::Error::new(opendal::ErrorKind::Unexpected, "S3Error status: 409 ObjectLocked");
        assert!(refused(&e));
        let e = opendal::Error::new(opendal::ErrorKind::Unexpected, "status: 500");
        assert!(!refused(&e));
    }
}
