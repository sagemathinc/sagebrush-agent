//! `repair-head` (#1011): re-point a broken HEAD at the newest snapshot that verifies, and exit 5 for a HEAD problem.
//!
//! - **A HEAD problem** (exit 5 from any command): HEAD missing while the volume has snapshots, HEAD that doesn't
//!   parse, or HEAD naming a snapshot the volume doesn't have, or one from a push that failed ("incomplete": files it
//!   couldn't read are missing from it, #1094). Incomplete snapshots don't count as the volume having any.
//! - **`repair-head`** is a dry run unless `--apply`. It reads HEAD as raw bytes (so a broken one is reported, not an
//!   error), opens the repository without a local cache and with every index file listed (HEAD's own index list
//!   can't be trusted), and lists every snapshot. If HEAD names a snapshot that verifies, there is nothing to repair.
//!   Otherwise the candidates (every snapshot but the incomplete ones) are tried newest first, each verified (`--verify=full`, the default: every object the
//!   snapshot uses read, decrypted and checked against its id; `--verify=index`: its trees read and checked, its
//!   blobs in the index, its packs present at the index's size). A snapshot that fails is skipped for the next one,
//!   and the output says why each was rejected. `--apply` moves HEAD to the chosen one by the same conditional PUT
//!   as a push. Nothing is ever deleted or rewritten.
//! - **Newest** is by position in history, not by clock: every HEAD move makes a child of the HEAD before it, so a
//!   snapshot's depth along its parents is the generation it was committed at. Among snapshots of one depth, one
//!   with children (it was HEAD: later commits were made on it) comes first, then one a folder registered as its
//!   base (it was HEAD: a folder records its base only after its push moved HEAD, or after pulling it), then the
//!   later time. A push that lost the race for HEAD leaves a snapshot that was never HEAD: it has no children and no
//!   folder registered it. When the chosen snapshot is such a leaf and another leaf of the same depth also
//!   verifies, the two can't be told apart, and `--apply` refuses unless `--snapshot` names one.
//! - **The new generation** is one more than the largest of HEAD's own (when it can be read), and the depth of
//!   every snapshot, so it never goes back below what a folder saw before an earlier repair.

use super::*;

/// A HEAD problem: exit 5, which the hub keys on to run `repair-head`.
#[derive(Debug)]
pub(crate) struct HeadProblem(pub String);

impl std::fmt::Display for HeadProblem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}. `sb-cloud repair-head` finds the newest snapshot that verifies (a dry run); \
                   `sb-cloud repair-head --apply` moves HEAD to it", self.0)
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
            Err(e) => Err(anyhow!("snapshot {}: {e}", short(id))),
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
            Err(e) => Err(anyhow!("listing snapshots: {e}")),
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
            let meta = match op.stat("HEAD").await {
                Ok(m) => m,
                Err(e) if e.kind() == opendal::ErrorKind::NotFound => return Ok(RawHead::Missing),
                Err(e) => return Err(anyhow!("HEAD: {e}")),
            };
            let etag = meta.etag().map(str::to_string).ok_or_else(|| anyhow!("HEAD has no etag"))?;
            match op.read_with("HEAD").if_match(&etag).await {
                Ok(buf) => {
                    let b = buf.to_vec();
                    return Ok(match parse_head(&b) {
                        Ok(head) => RawHead::Parsed { etag, head },
                        Err(e) => RawHead::Broken {
                            etag,
                            why: format!("{e:#}"),
                            generation: serde_json::from_slice::<serde_json::Value>(&b).ok()
                                .and_then(|v| v.get("generation").and_then(|g| g.as_u64())),
                        },
                    });
                }
                Err(e) if e.kind() == opendal::ErrorKind::ConditionNotMatch => continue,
                Err(e) => return Err(anyhow!("HEAD: {e}")),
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
    /// Some snapshot names it as parent: it was HEAD.
    has_children: bool,
    /// A folder registered it as its base: it was HEAD.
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
        let mut on_chain = std::collections::BTreeSet::new();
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

/// The order candidates are tried in: deepest first; then one that has children, then one a folder registered,
/// then the later time; then by id, so the order is total.
fn rank(c: &mut [Cand]) {
    c.sort_by(|a, b| b.depth.cmp(&a.depth)
        .then(b.has_children.cmp(&a.has_children))
        .then(b.registered.cmp(&a.registered))
        .then(b.time.cmp(&a.time))
        .then(a.id.cmp(&b.id)));
}

/// The snapshots folders registered as their bases (bases/*.json). A registration ranks a candidate, so one that can't
/// be read (the listing, a record that exists and fails to read, or one that isn't JSON) is an error: a read that
/// failed once, or a damaged record, must never steer the choice toward an older leaf. A record gone between the
/// listing and its read (unregistered meanwhile) is skipped, and so is valid JSON without a `base`.
fn registered_bases(op: &opendal::Operator) -> Result<std::collections::BTreeSet<String>> {
    rt().block_on(async {
        let mut out = std::collections::BTreeSet::new();
        let list = op.list("bases/").await.map_err(|e| anyhow!("listing bases/: {e}"))?;
        for e in list.iter().filter(|e| e.path().ends_with(".json")) {
            #[allow(unused_mut)]
            let mut read = op.read(e.path()).await;
            // (tests, hooks build only: SBCLOUD_TEST_FAIL_BASE_READ=<text> replaces the read's result for a record whose
            //  key holds it with a refusal (403), which then takes the same path below as a real one)
            #[cfg(feature = "test-index-hooks")]
            if std::env::var("SBCLOUD_TEST_FAIL_BASE_READ").is_ok_and(|t| !t.is_empty() && e.path().contains(&t)) {
                read = Err(opendal::Error::new(opendal::ErrorKind::PermissionDenied, "injected 403 (test)"));
            }
            let b = match read {
                Ok(b) => b,
                // (gone since the listing: unregistered meanwhile. This relies on the storage's strong read-after-write
                //  and list-after-delete consistency (R2 and S3 have it): a record listed and then not found was deleted,
                //  never one that exists but isn't visible yet)
                Err(x) if x.kind() == opendal::ErrorKind::NotFound => continue,
                Err(x) => bail!("reading {}: {x}", e.path()),
            };
            // (a record that isn't JSON (truncated, corrupt) is unreadable too: it may be the newer leaf's. Only valid
            //  JSON without a `base` is skipped)
            let v: serde_json::Value = serde_json::from_slice(&b.to_vec())
                .map_err(|x| anyhow!("{} isn't a readable registration: {x}", e.path()))?;
            if let Some(base) = v.get("base").and_then(|x| x.as_str()) {
                out.insert(base.to_string());
            }
        }
        Ok(out)
    })
}

fn verified(repo: &Repository<rustic_core::OpenStatus>, c: &Cand, verify: Verify) -> Result<rustic_core::SnapshotVerification> {
    repo.verify_snapshot(c.tree, verify == Verify::Full).map_err(|e| anyhow!("verifying {}: {e}", short(&c.id)))
}

/// The snapshot verified against exactly `index` (the list about to be published), at `level`: the one function the dry
/// run, each ambiguous candidate and --apply's verify before its compare-and-swap all call. --apply always passes
/// Full. A list that misses what it needs is never written ("index-damaged").
fn reverify(repo: &Repository<rustic_core::OpenStatus>, c: &Cand, index: &[String], level: Verify) -> Result<()> {
    prune::set_index_allow(Some(index.iter().cloned().collect()));
    let v = verified(repo, c, level);
    prune::set_index_allow(None);
    reverify_verdict(&v?, c)
}

/// What the final verify before the write decides (pure, unit-tested): `read-failed` for an unreadable index file of the
/// list (even with zero problems) or a read that failed, `index-damaged` for any other problem, else Ok.
fn reverify_verdict(v: &rustic_core::SnapshotVerification, c: &Cand) -> Result<()> {
    // (an index file of the list that couldn't be read: the list about to be published isn't known to be whole, even
    //  with zero problems (the others covered the snapshot this time). Fail closed: nothing is published on it)
    if let Some(f) = v.unreadable_index_files.first() {
        return Err(prune::stop_err("read-failed", format!("an index file of the list that would be published couldn't \
            be read while verifying snapshot {} ({f}); nothing was written. Run it again", short(&c.id))));
    }
    if v.problems.iter().any(|p| p.contains(") can't be read: ") || p.to_lowercase().contains("error reading pack")) {
        return Err(prune::stop_err("read-failed", format!("snapshot {} couldn't be read in full against the list that \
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
        "has_children": c.has_children, "registered": c.registered,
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

fn why(v: &rustic_core::SnapshotVerification) -> String {
    let first = v.problems.first().map(String::as_str).unwrap_or("?");
    if v.problem_count > 1 { format!("{first} (and {} more)", v.problem_count - 1) } else { first.to_string() }
}

/// What the volume's index files say, read once per repair: each index file's packs (id, the size it gives, its
/// blobs) and every stored pack's size. An index file that can't be read stops the repair ("index-damaged"): it
/// might be the only one holding something a snapshot needs.
struct IndexScan {
    files: Vec<(String, Vec<IndexedPack>)>,
    stored: BTreeMap<String, u64>,
}

fn scan_index(s: &Session) -> Result<IndexScan> {
    let dir = format!("{}data/", repo_dir(s.c));
    let stored: BTreeMap<String, u64> = rt().block_on(async {
        s.op.list_with(&dir).recursive(true).await.map_err(|e| anyhow!("listing packs: {}", e.kind()))
    })?
    .into_iter()
    .filter(|e| !e.path().ends_with('/'))
    .filter_map(|e| e.path().rsplit('/').next().map(|n| (n.to_string(), e.metadata().content_length())))
    .collect();
    prune::set_index_allow(None);
    let repo = s.c.open_uncached()?;
    let mut files = vec![];
    for id in repo.list_index_ids().map_err(|e| anyhow!("listing index files: {e}"))? {
        let iid: rustic_core::Id = id.parse().map_err(|e| anyhow!("index id {}: {e:?}", short(&id)))?;
        let ix = repo.get_file::<rustic_core::repofile::IndexFile>(&rustic_core::repofile::IndexId::from(iid))
            .map_err(|e| prune::stop_err("read-failed", format!("index file {} can't be read ({e}); nothing was written. \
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
    let trees_repo = s.c.open_uncached()?.to_indexed_ids_from_ids(intact).map_err(|e| anyhow!("loading the index: {e}"))?;
    let mut needed: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut todo: Vec<rustic_core::TreeId> = snaps.iter().map(|sn| sn.tree).collect();
    while let Some(t) = todo.pop() {
        if !needed.insert(t.to_hex().to_string()) {
            continue;
        }
        let tree = trees_repo.get_tree(&t)
            .map_err(|e| damaged(format!("a snapshot's tree {} can't be read ({e}); nothing was written", short(&t.to_hex()))))?;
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
    let vi = vi?;
    if vi.problem_count == 0 {
        return Ok(vi);
    }
    crate::trace(&format!("repair: {} fails through the intact files: {:?}", short(&c.id), vi.problems));
    match classify(&vi, scan) {
        Outcome::Missing => {}
        Outcome::Damaged(why) => return Err(prune::stop_err("index-damaged", format!("snapshot {} doesn't verify, but not \
            for missing data: {why}. Nothing was written and no older snapshot is chosen over it; a person should look", short(&c.id)))),
        Outcome::Indeterminate(why) => return Err(prune::stop_err("read-failed", format!("snapshot {} couldn't be judged: \
            {why}. A read that fails says nothing about the data: nothing was written and nothing rejected. Run it again", short(&c.id)))),
    }
    // (missing data: rejected; its problems reported as the listing's read found them, which names the packs. A
    //  listing read that verifies, or fails to run, contradicts the verdict: stop)
    let mut v = match verified(repo, c, verify) {
        Ok(vl) if vl.problem_count > 0 => vl,
        Ok(_) => return Err(prune::stop_err("index-damaged", format!("snapshot {} shows missing data through the intact \
            index files but verifies through the listing: nothing was written and nothing rejected; a person should look", short(&c.id)))),
        Err(e) => return Err(prune::stop_err("read-failed", format!("snapshot {} couldn't be read through the listing \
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
    /// A read failed (the network, a timeout, permission), a problem isn't one of the known deterministic ones, or there
    /// are more problems than are listed: nothing is proven. Stop.
    Indeterminate(String),
}

/// The verdict on a failed verify through the intact index files, per problem: never a rejection on a guess. Ids in
/// the problems are shortened (8 hex digits) and are only used to FIND entries, as a prefix of full ids: a collision
/// can only find a copy too many, which makes the verdict Damaged, never Missing.
fn classify(vi: &rustic_core::SnapshotVerification, scan: &IndexScan) -> Outcome {
    if vi.problem_count as usize > vi.problems.len() {
        return Outcome::Indeterminate(format!("{} problems, more than are listed", vi.problem_count));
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
    let ids: Vec<String> = repo.list::<rustic_core::repofile::SnapshotId>().map_err(|e| anyhow!("listing snapshots: {e}"))?
        .map(|i| i.to_hex().to_string()).collect();
    let mut unreadable = vec![];
    let snaps: Vec<SnapshotFile> = match repo.get_all_snapshots() {
        Ok(v) => v,
        Err(_) => ids.iter().filter_map(|id| match repo.get_snapshots(&[id.as_str()]) {
            Ok(mut v) => v.pop(),
            Err(e) => { unreadable.push(serde_json::json!({"snapshot": id, "error": e.to_string()})); None }
        }).collect(),
    };
    for u in &unreadable {
        out.say(format!("snapshot {} can't be read: {}", short(u["snapshot"].as_str().unwrap_or("")), u["error"].as_str().unwrap_or("")));
    }
    out.put("unreadable_snapshots", &unreadable);
    // (a snapshot file that can't be read may be the newest: no candidate is judged against what can't be seen, and
    //  its index files would drop out of the list. A forgotten one is history removed: no matter)
    if let Some(u) = unreadable.iter().filter_map(|u| u["snapshot"].as_str()).find(|id| !forgotten.contains(id)) {
        out.put("applied", false);
        return Err(prune::stop_err("read-failed", format!("snapshot file {} can't be read, so whether it is newer than \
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
    let bases = match registered_bases(&s.op) {
        Ok(b) => b,
        Err(e) => {
            out.put("applied", false);
            return Err(prune::stop_err("read-failed", format!("the folders' base registrations couldn't all be read ({e}), \
                and they rank candidates of the same depth: nothing was written and nothing rejected. Run it again")));
        }
    };
    let parents: BTreeMap<String, Option<String>> = snaps.iter().map(|x| (x.id.to_hex().to_string(), x.parent.map(|p| p.to_hex().to_string()))).collect();
    let with_children: std::collections::BTreeSet<String> = parents.values().flatten().cloned().collect();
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
    let mut no_volume = std::collections::BTreeSet::new();
    let mut unconfirmed = std::collections::BTreeSet::new();
    // (read through the intact index files only: a root they don't hold is unconfirmed, and that candidate's own
    //  verdict (judge) then says whether it is missing data or a damaged index)
    match s.c.open_uncached().and_then(|r| r.to_indexed_ids_from_ids(&intact).map_err(|e| anyhow!("{e}"))) {
        Ok(ix) => {
            for x in &snaps {
                let id = x.id.to_hex().to_string();
                match ix.get_tree(&x.tree) {
                    Ok(t) if t.nodes.iter().any(|n| n.is_dir() && *n.name() == *std::ffi::OsStr::new(&crate::VOL[1..])) => {}
                    Ok(_) => { no_volume.insert(id); }
                    Err(_) => { unconfirmed.insert(id); }
                }
            }
        }
        Err(e) => {
            out.say(format!("the index can't be read ({e}): no snapshot can be shown to hold /volume, so none is chosen"));
            unconfirmed.extend(snaps.iter().map(|x| x.id.to_hex().to_string()));
        }
    }
    for id in &no_volume {
        out.say(format!("skipped {}: it holds no /volume (a push's first try at an empty folder)", short(id)));
    }
    for id in &unconfirmed {
        out.say(format!("unconfirmed {}: its root can't be read to show it holds /volume; never chosen", short(id)));
    }
    out.put("skipped_no_volume", &no_volume);
    out.put("unconfirmed_volume", &unconfirmed);
    let mut cands: Vec<Cand> = snaps.iter().filter(|x| { let id = x.id.to_hex().to_string(); !forgotten.contains(&id) && !no_volume.contains(&id) }).map(|x| {
        let id = x.id.to_hex().to_string();
        Cand {
            tree: x.tree, parent: x.parent.map(|p| p.to_hex().to_string()), time: x.time.timestamp().as_second(),
            host: x.hostname.clone(), depth: depth.get(&id).copied().unwrap_or(1),
            has_children: with_children.contains(&id), registered: bases.contains(&id), id,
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
                    // (HEAD's own verify failing on a read that failed, or text not known to be deterministic, says
                    //  nothing about it: the repair stops before any other snapshot is considered)
                    if let Ok(v) = &v {
                        if v.problem_count > 0 {
                            if let Outcome::Indeterminate(why) = classify(v, &scan) {
                                out.put("applied", false);
                                return Err(prune::stop_err("read-failed", format!("HEAD's snapshot {} couldn't be judged: \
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
                    let (index, dropped) = covering_index(s, &scan, &intact, &snaps)?;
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
                        let new = Head { snapshot: h.snapshot.clone(), generation: h.generation.checked_add(1).ok_or_else(|| anyhow!("HEAD's generation can't go higher"))?, host: host(), time: now(), index, index_missing: false };
                        if !apply {
                            out.say(format!("HEAD: generation {}, snapshot {}, verifies, but names no index list: --apply writes it \
                                             (the same snapshot, generation {})", h.generation, short(&h.snapshot), new.generation));
                            out.put("would_set", &new);
                            out.put("applied", false);
                            return Ok(0);
                        }
                        if let Some(l) = &lease {
                            l.renew()?;
                        }
                        race_head(&s.op);
                        // (on exactly the list-less HEAD read above: a writer that moved it meanwhile makes this exit 3,
                        //  with no retry from the listing)
                        if !cas_head(&s.op, &new, etag.as_deref())? {
                            out.put("applied", false);
                            out.put("error", if expect.is_some() { "head_changed" } else { "stale" });
                            crate::say_err(&format!("sb-cloud: HEAD changed while repair-head ran; nothing was written. Run it again."));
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
                tried.insert(c.id.clone(), v);
            }
        }
    }

    // (the choice: the first candidate that verifies, newest first; the candidates before it that fail are rejected.
    //  With --snapshot the same walk decides what is rejected (so the list is the one the dry run reported), and the
    //  named snapshot is chosen)
    let mut rejected = vec![];
    let mut chosen: Option<Cand> = None;
    let mut ambiguous = vec![];
    for c in &cands {
        let v = match tried.remove(&c.id) {
            Some(v) if v.problem_count == 0 => v,
            _ => judge(&repo, c, verify, &intact, &scan)?,
        };
        if unconfirmed.contains(&c.id) {
            // (its root couldn't be read to show it holds /volume. If it verifies through the intact files anyway, that
            //  is no proof of missing data: the repair stops, nothing written. If it doesn't, judge proved missing data)
            if v.problem_count == 0 {
                out.put("applied", false);
                return Err(prune::stop_err("read-failed", format!("snapshot {} verifies, but its root couldn't be read to \
                    show it holds /volume: no older snapshot is chosen over it, nothing was written and nothing rejected. \
                    Run it again", short(&c.id))));
            }
            let mut j = cand_json(c, Some(&v));
            j["unconfirmed_volume"] = serde_json::json!(true);
            j["reason"] = serde_json::json!("missing-data");
            let reason = if v.problem_count == 0 { "its root can't be read to show it holds /volume".to_string() } else { why(&v) };
            out.say(format!("rejected {} (depth {}, from {}): {reason}", short(&c.id), c.depth, c.host));
            rejected.push(j);
            continue;
        }
        if v.problem_count == 0 {
            tried.insert(c.id.clone(), v);
            chosen = Some(c.clone());
            break;
        }
        out.say(format!("rejected {} (depth {}, from {}): {}", short(&c.id), c.depth, c.host, why(&v)));
        let mut j = cand_json(c, Some(&v));
        j["reason"] = serde_json::json!("missing-data");
        rejected.push(j);
    }
    if let Some(p) = pick {
        // (the prefix is matched against every snapshot, a failed push's included: one it also names makes it ambiguous,
        //  and one that names only such a snapshot is refused, #1094 Codex)
        let named = cands.iter().filter(|c| c.id.starts_with(p)).count()
            + incomplete.iter().filter(|x| x.id.to_hex().to_string().starts_with(p)).count();
        let matching: Vec<&Cand> = cands.iter().filter(|c| c.id.starts_with(p)).collect();
        let c = match (named, matching.as_slice()) {
            (1, [c]) => (*c).clone(),
            (0, _) if forgotten.forgotten.iter().any(|t| t.id.starts_with(p)) => bail!("snapshot {p} was removed from history (forgotten); HEAD can't be set to it"),
            (0, _) => bail!("no snapshot {p} in the volume"),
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
    } else if let Some(c) = chosen.as_ref().filter(|c| !c.has_children && !c.registered) {
        // (a leaf nobody registered may be a push that lost the race for HEAD: another such leaf of the same depth
        //  that also verifies makes the choice a guess)
        // (an unconfirmed leaf is left out on purpose: it can never be chosen, so it can't make the choice a guess)
        for o in cands.iter().filter(|o| o.id != c.id && o.depth == c.depth && !o.has_children && !o.registered) {
            let v = judge(&repo, o, verify, &intact, &scan)?;
            if v.problem_count == 0 {
                // (one whose root couldn't be read at the /volume check but verifies now: a read that failed once.
                //  Whether it makes the choice a guess can't be known: stop)
                if unconfirmed.contains(&o.id) {
                    out.put("applied", false);
                    return Err(prune::stop_err("read-failed", format!("snapshot {} at the same depth verifies, but its \
                        root couldn't be read once: whether the choice is ambiguous can't be known; nothing was written. \
                        Run it again", short(&o.id))));
                }
                ambiguous.push(cand_json(o, Some(&v)));
            }
        }
    }
    out.put("rejected", &rejected);

    let Some(c) = chosen else {
        out.put("applied", false);
        bail!("no snapshot verifies ({} verify, {} tried): HEAD is left as it is", verify.name(), rejected.len());
    };
    let generation = old_generation.unwrap_or(0).max(max_depth).checked_add(1)
        .ok_or_else(|| anyhow!("HEAD's generation can't go higher"))?;
    // (the list covers every snapshot the volume holds but those this repair rejected (reported above): HEAD goes back
    //  past them, and what only they need may be gone; everything else stays covered)
    let rejected_ids: std::collections::BTreeSet<String> = rejected.iter().filter_map(|j| j["snapshot"].as_str().map(str::to_string)).collect();
    let cover: Vec<SnapshotFile> = snaps.iter().filter(|x| !rejected_ids.contains(&x.id.to_hex().to_string())).cloned().collect();
    let (index, dropped) = covering_index(s, &scan, &intact, &cover)?;
    if !dropped.is_empty() {
        out.say(format!("left out of the list: {} index file(s) no snapshot needs, or naming packs that are gone or another size", dropped.len()));
    }
    out.put("index_dropped", &dropped);
    let new = Head { snapshot: c.id.clone(), generation, host: host(), time: now(), index, index_missing: false };
    let v = &tried[&c.id];
    out.say(format!("chosen: {} (depth {}, from {}, t={}): verifies ({} verify: {} trees, {} packs, {})",
        short(&c.id), c.depth, c.host, c.time, verify.name(), v.trees, v.packs, human(v.pack_bytes)));
    out.put("chosen", cand_json(&c, Some(v)));
    // (the verdict a plan is reviewed on, dry run or not: the chosen candidate verified in full against exactly the
    //  validated covering set (and each ambiguous one too), the set --apply would publish; reported with its hash, so
    //  an --apply can be checked against the dry run it follows)
    reverify(&repo, &c, &new.index, if apply { Verify::Full } else { verify })?;
    for a in &ambiguous {
        if let Some(id) = a["snapshot"].as_str() {
            if let Some(ac) = cands.iter().find(|x| x.id == id) {
                reverify(&repo, ac, &new.index, if apply { Verify::Full } else { verify })?;
            }
        }
    }
    let hash = put_covering(out, &new.index);
    if !ambiguous.is_empty() {
        // (every candidate named in full, the chosen one first, so the operator can pass one to --snapshot as it is)
        let mut all = vec![c.id.clone()];
        all.extend(ambiguous.iter().filter_map(|a| a["snapshot"].as_str().map(str::to_string)));
        let named = all.join(", ");
        out.say(format!("ambiguous: {named} all verify at depth {}, and none is known to have been HEAD (one may be a \
                         push that lost the race for HEAD)", c.depth));
        out.put("ambiguous", &ambiguous);
        out.put("applied", false);
        bail!("the newest snapshot is ambiguous: {named} all verify at depth {}, and none is known to have been HEAD; \
               choose one with `sb-cloud repair-head --apply --snapshot <id>`", c.depth);
    }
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
    // (tests: everything decided, HEAD not yet written; a forget or another repair may try to run here)
    crate::test_pause("SBCLOUD_TEST_PAUSE_REPAIR_BEFORE_CAS");
    if let Some(l) = &lease {
        l.renew()?;
    }
    race_head(&s.op);
    // (the write is conditional on exactly the version read above, the one --expect-head matched: no retry)
    if !cas_head(&s.op, &new, etag.as_deref())? {
        out.put("applied", false);
        out.put("error", if expect.is_some() { "head_changed" } else { "stale" });
        crate::say_err(&format!("sb-cloud: HEAD changed while repair-head ran; nothing was written. Run it again."));
        return Ok(3);
    }
    s.c.save_index_cache(&new.index);
    out.say(format!("HEAD set to {} (generation {})", short(&c.id), generation));
    out.put("applied", true);
    out.put("head", &new);
    Ok(0)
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
    fn ipk(id: &str, size: u64, blobs: &[&str]) -> IndexedPack {
        IndexedPack { id: id.into(), size, blobs: blobs.iter().map(|b| b.to_string()).collect() }
    }

    #[test]
    fn the_final_verify_fails_closed_on_an_unreadable_index_file_even_with_no_problems() {
        let c = Cand { id: "c".repeat(64), tree: Default::default(), parent: None, time: 0, host: String::new(), depth: 1,
                       has_children: false, registered: false };
        let class = |r: Result<()>| r.err().and_then(|e| e.downcast_ref::<prune::Stop>().map(|s| s.class));
        let ok = rustic_core::SnapshotVerification::default();
        assert!(reverify_verdict(&ok, &c).is_ok());
        let mut unreadable = ok.clone();
        unreadable.unreadable_index_files = vec!["index file x: read failed".into()];
        assert_eq!(class(reverify_verdict(&unreadable, &c)), Some("read-failed"));
        let mut failed_read = ok.clone();
        failed_read.problems = vec!["pack 1234abcd (/volume/x) can't be read: timeout".into()];
        failed_read.problem_count = 1;
        assert_eq!(class(reverify_verdict(&failed_read, &c)), Some("read-failed"));
        let mut missing = ok.clone();
        missing.problems = vec!["blob 1234abcd is not in the index".into()];
        missing.problem_count = 1;
        assert_eq!(class(reverify_verdict(&missing, &c)), Some("index-damaged"));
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
        // (more problems than listed: nothing proven)
        let mut many = vi.clone();
        many.problem_count = 60;
        let scan = IndexScan { files: vec![orphan], stored: BTreeMap::new() };
        assert!(matches!(classify(&many, &scan), Outcome::Indeterminate(_)));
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

    use super::*;

    fn p(pairs: &[(&str, Option<&str>)]) -> BTreeMap<String, Option<String>> {
        pairs.iter().map(|(a, b)| (a.to_string(), b.map(str::to_string))).collect()
    }

    #[test]
    fn depth_is_the_position_in_history() {
        let none = BTreeMap::new();
        let d = depths(&p(&[("a", None), ("b", Some("a")), ("c", Some("b")), ("l", Some("b")), ("x", Some("gone"))]), &none);
        assert_eq!((d["a"], d["b"], d["c"], d["l"]), (1, 2, 3, 3));
        assert_eq!(d["x"], 1, "a parent the volume doesn't have counts as depth 0");
        let d = depths(&p(&[("a", Some("b")), ("b", Some("a"))]), &none);
        assert!(d["a"] <= 2 && d["b"] <= 2, "a loop is cut");
    }

    #[test]
    fn depth_goes_on_from_what_forget_recorded_across_removed_history() {
        // (k's parent was forgotten and deleted; forget recorded k at depth 40: its children rank above an orphan of
        //  depth 3, as before the deletion)
        let known: BTreeMap<String, u64> = [("k".to_string(), 40)].into();
        let d = depths(&p(&[("k", Some("deleted")), ("h", Some("k")), ("o1", None), ("o2", Some("o1")), ("o3", Some("o2"))]), &known);
        assert_eq!((d["k"], d["h"], d["o3"]), (40, 41, 3));
    }

    fn cand(id: &str, depth: u64, has_children: bool, registered: bool, time: i64) -> Cand {
        Cand { id: id.into(), tree: Default::default(), parent: None, time, host: String::new(), depth, has_children, registered }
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

    #[test]
    fn a_head_problem_says_what_to_run() {
        let e: anyhow::Error = HeadProblem("HEAD is missing".into()).into();
        let e = e.context("push");
        assert!(e.downcast_ref::<HeadProblem>().is_some());
        assert!(HeadProblem("x".into()).to_string().contains("repair-head --apply"));
    }
}
