//! sb cloud: one restic-format repository (rustic_core, our fork) per volume on R2, and HEAD =
//! {snapshot, generation} as an R2 object updated only by compare-and-swap (conditional PUT).  A push is a backup with
//! HEAD as its parent, then CAS; a stale base is exit 3.  Local state records which HEAD each folder last matched.
//!
//! Environment: SBCLOUD_NAME (volume, default "play"), SBCLOUD_PASSWORD or SBCLOUD_PASSWORD_FILE, SBCLOUD_CREDS (an
//! S3 credential file of key=value lines: access_key_id, secret_access_key, s3_endpoint; required), SBCLOUD_BUCKET
//! (required). SBCLOUD_VID (instead of SBCLOUD_NAME): a volume the browser wrote, at v/<vid>/, read-only (#900).
//! Exit codes: 0 ok, 1 error, 2 usage, 3 stale base (someone pushed first), 4 both changed.

/// The static build's allocator: musl's own has one lock for all threads, and a push with it took about 1.4 times as long.
#[cfg(target_env = "musl")]
#[global_allocator]
static ALLOCATOR: mimalloc::MiMalloc = mimalloc::MiMalloc;

mod index;
mod progress;
#[cfg(target_os = "linux")]
mod limit;
mod keyring;
mod marker;
// (the backup binary's config, error and redaction modules, shared as source. s3.rs is a file of our own, which began as a copy of its S3
//  backend: a typed OpenDAL builder that never reads the AWS environment or metadata service, parallel pack uploads, retries)
#[path = "../../backup/src/config.rs"]
#[allow(dead_code)]
mod config;
#[path = "../../backup/src/error.rs"]
#[allow(dead_code)]
mod error;
#[path = "../../backup/src/redact.rs"]
#[allow(dead_code)]
mod redact;
#[allow(dead_code)]
mod s3;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};

mod access;
mod repair;
use repair::HeadProblem;
mod retention;
mod prune;
mod refusal;
use refusal::{said, told_at, Destination, Paths, Refusal};
use rustic_core::{
    repofile::SnapshotFile, BackupOptions, ConfigOptions, Credentials, KeyOptions, LocalDestination, LsOptions,
    PathList, Repository, RepositoryOptions, RestoreOptions, SnapshotOptions,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const VOL: &str = "/volume";

#[derive(Parser)]
#[command(name = "sb-cloud", about = "sb cloud (step 1): a volume on R2, HEAD by compare-and-swap")]
struct Cli {
    /// Machine-readable output (one JSON object per command)
    #[arg(long, global = true)]
    json: bool,
    /// A pull into a synced folder trusts the files its local index vouches for and HEAD didn't change, instead of
    /// reading every existing file. On by default on unix; this flag is kept for scripts that pass it
    #[arg(long, global = true)]
    fast_pull: bool,
    /// Every pull reads every existing file (the default before fast pulls were on). SBCLOUD_FAST_PULL=0 does the
    /// same for every command
    #[arg(long, global = true)]
    no_fast_pull: bool,
    /// (Opt-in) A sync of a folder its stat walk proves unchanged skips the backup. Not on by default until it checks
    /// device boundaries and the index's contents (#736)
    #[arg(long, global = true)]
    fast_sync: bool,
    /// Don't refuse a pull that looks too big for the destination's free space (estimates can be off: compression,
    /// sparse files, quotas)
    #[arg(long, global = true)]
    no_space_check: bool,
    /// Progress as JSON lines on stderr: a line when each phase starts and ends, about one a second within a phase
    /// (bytes and files done and total, a smoothed bytes_per_second), and a final line with the exit code, the totals
    /// and the HEAD the command ended with. --json's stdout is unchanged
    #[arg(long, global = true)]
    progress: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the volume's repository (idempotent)
    Init,
    /// Back up DIR with HEAD as parent, then move HEAD by compare-and-swap
    Push {
        dir: PathBuf,
        #[arg(long)] plan: bool,
        /// Make HEAD what DIR is, whatever others have pushed (the versions before keep it). When DIR isn't known to be the folder that was
        /// last synced there, only as long as it has every file that HEAD has: see --delete-from-head
        #[arg(long, conflicts_with = "keep_both")] force: bool,
        /// With --force: up to N files that HEAD has and DIR doesn't may go from HEAD, also when DIR may be the place of a disk that isn't mounted. Without it
        /// the push says how many there are
        // (that it requires --force isn't asked beside an option which that one excludes)
        #[arg(long, value_name = "N", requires = "force", conflicts_with = "keep_both", require_equals = true)] delete_from_head: Option<u64>,
        /// If HEAD moved: merge (three-way, against the folder's base) instead of stopping; conflicts keep both
        #[arg(long)] keep_both: bool,
        /// Read and hash every file, trusting no size/mtime match
        #[arg(long)] hash: bool,
        /// Don't read files larger than SIZE (apparent size; bytes, or with K, M, G or T; default 1 TB on Linux, where
        /// files are read hole-aware, else none). The new snapshot keeps HEAD's version of each such file (one HEAD
        /// lacks is left out), records them in its description, and the push reports them (`--json` `skipped`); a
        /// pull of it reports them as `stale`. A skipped file is never dropped as a deletion. With --keep-both or a
        /// sub-path folder, any such file fails the push instead
        #[arg(long, value_name = "SIZE", value_parser = parse_size)]
        skip_larger_than: Option<u64>,
        /// A file over --skip-larger-than's limit fails the push (listed as `too-large`) instead of keeping HEAD's
        /// version; nothing is uploaded
        #[arg(long)]
        fail_on_skip: bool,
        /// An empty DIR fails the push when HEAD has files there (for a disk that may not be mounted)
        #[arg(long)]
        fail_on_empty: bool,
        /// DIR is given up after this push, with its disk: what can't be written there or to ~/.sb-cloud (a full or failing disk, a
        /// read-only one) doesn't keep the push from moving HEAD, and is only said (`--json` `not_recorded`). Every file must
        /// still be read. ID (letters, digits, `-` and `_`, at most 64) goes into HEAD with the version (`status --json`)
        #[arg(long, value_name = "ID", value_parser = parse_save_id, requires = "disk_wait", conflicts_with_all = ["plan", "keep_both"])]
        last_save: Option<String>,
        /// With --last-save: how many seconds to wait for the disk to have DIR's files
        #[arg(long, value_name = "SECONDS", requires = "last_save", value_parser = clap::value_parser!(u32).range(1..))]
        disk_wait: Option<u32>,
    },
    /// Restore HEAD's PATH (default: everything) into --to (default: .)
    Pull {
        path: Option<String>,
        #[arg(long)] to: Option<PathBuf>,
        /// Also remove what the target has that the pulled version doesn't (refused for a single file into a folder, into a
        /// folder that is synced with another path or volume, or into another path's place there, and when a synced folder
        /// with files lies in the target, unless that has its own place there). Not refused: the whole volume into a path's
        /// folder, which makes that a whole one and removes its other files. Into a synced folder, or
        /// a path inside one, it is refused (base-not-in-head) too when that folder's base can't be used
        #[arg(long)] delete: bool,
        #[arg(long)] plan: bool,
        /// A past version: HEAD~N, a snapshot id, base:DIR (default HEAD)
        #[arg(long)] rev: Option<String>,
    },
    /// Pull if only HEAD moved, push if only DIR changed, exit 4 if both
    Sync {
        dir: PathBuf,
        #[arg(long)] plan: bool,
        #[arg(long)] hash: bool,
        /// DIR was synced before and is gone: remove its files from the volume (refused otherwise)
        #[arg(long)] delete_gone: bool,
        /// An empty DIR fails the sync when HEAD has files there (for a disk that may not be mounted)
        #[arg(long, conflicts_with = "delete_gone")] fail_on_empty: bool,
    },
    /// HEAD, and what DIR would push
    Status { dir: Option<PathBuf>, #[arg(long)] hash: bool },
    /// HEAD's history along parents
    /// HEAD's history; with PATH, only the versions where PATH changed (a file's history)
    Log {
        path: Option<String>,
        /// At most this many versions (with --all, all of them unless this says otherwise)
        #[arg(short, default_value_t = 20, default_value_if("all", clap::builder::ArgPredicate::IsPresent, "18446744073709551615"))] n: usize,
        /// Every stored version, newest first, also those that HEAD's history doesn't reach
        #[arg(long, conflicts_with = "path")] all: bool,
    },
    /// List HEAD's tree at PATH
    Ls { path: Option<String>, #[arg(short, long)] recursive: bool, #[arg(long)] rev: Option<String> },
    /// Print a file (or a byte range a:b) from HEAD: the stored file's own bytes, raw (the one output not passed
    /// through the scrubber, since it is your data exactly)
    Cat { path: String, #[arg(long)] range: Option<String>, #[arg(long)] rev: Option<String> },
    /// Remove PATH from HEAD into the Trash (a new snapshot without it; nothing is deleted)
    Rm { path: String, #[arg(long)] plan: bool },
    /// List the Trash, or put PATH back from the snapshot it was removed from
    Restore { path: Option<String>, #[arg(long)] plan: bool },
    /// The base registry: each synced folder's base snapshot (what retention must keep)
    Bases,
    /// Files changed between two versions: REV is HEAD, HEAD~N, a snapshot id, or base:DIR (what DIR last matched).
    /// Default: base:. (or HEAD~1) to HEAD — "what did the others change since I last synced"
    Diff { from: Option<String>, to: Option<String> },
    /// For a broken HEAD (exit 5): find the version that HEAD named last and, with --apply, move HEAD to it by
    /// compare-and-swap. A dry run by default; nothing is ever deleted or rewritten
    ///
    /// Folders record in bases/ which version HEAD named, with its generation, at each pull and push; rm, restore and
    /// repair-head do in LAST_EDIT (a repair in bases/, if LAST_EDIT can't be written). The one with the highest generation
    /// is the last version. It is taken without a person when it verifies.
    ///
    /// Else a person has to choose: when that one fails verification, a record is damaged or names a version that isn't
    /// there, there are no records (only an older sb-cloud wrote to the volume), or a snapshot was made on top of the last
    /// version (one that is incomplete doesn't count). That can be one whose record is missing, or one HEAD never named: a push that was refused, killed or lost
    /// the race for HEAD leaves one. The versions are listed then (time, files, bytes), and nothing is done (exit 1) until
    /// --snapshot names one.
    ///
    /// The new HEAD's generation is one more than the broken HEAD's (when readable), every recorded one and the deepest
    /// snapshot's depth. Exit codes: 0 done (or a dry run), 1 no snapshot verifies or a person has to choose (or the volume's
    /// lease can't be taken), 3 HEAD changed meanwhile (with --expect-head: HEAD isn't the one given).
    ///
    /// --apply takes the volume's lease (as forget, prune and squash do), so only the volume's owner or the hub can
    /// run it. Both the dry run and --apply report `head_validator`: HEAD's exact stored version, or "absent". A hub
    /// passes the dry run's value to `--apply --expect-head`, so HEAD is moved only from the version it reviewed.
    RepairHead {
        /// Move HEAD (without it, only say what would be done)
        #[arg(long)] apply: bool,
        /// full: every object a snapshot uses read and checked; index: its trees, and its packs present at their size
        #[arg(long, value_enum, default_value = "full")] verify: repair::Verify,
        /// Choose this snapshot (an id or a unique prefix; it must verify) instead of the version that HEAD named last
        #[arg(long)] snapshot: Option<String>,
        /// Move HEAD only from this version of it: a dry run's head_validator, opaque and passed back exactly (its quotes
        /// included), or "absent"; else exit 3, nothing written
        #[arg(long, requires = "apply")] expect_head: Option<String>,
        /// Move HEAD only to the index list the reviewed dry run reported: its covering_id. If the set rebuilt before
        /// the write differs, exit 3 (plan_changed), nothing written
        #[arg(long, requires = "apply")] expect_covering_id: Option<String>,
    },
    /// (The hub's.) Forget snapshots by a retention policy: a dry run unless --apply, printing every snapshot with why
    /// it is kept or forgotten
    ///
    /// The policy counts only HEAD's history (orphans from failed or lost pushes never fill a slot), with hourly,
    /// daily, weekly and monthly buckets in UTC. Always kept: HEAD, the policy's choice, the snapshots `bases/` names
    /// (registered within 30 days), the Trash's, and orphans within the grace (a push may be about to move HEAD).
    /// Never kept: failed pushes, and orphans past the grace. Forgotten snapshots go on the volume's forgotten list,
    /// which every reader honours at once; their files are deleted at once on the plain layout or with --immediate,
    /// else once past the lock age. --prune then removes the data no kept snapshot needs.
    Forget {
        /// The volume (as SBCLOUD_NAME; named here so a deleting command always says which volume it deletes from)
        #[arg(required_unless_present = "show_policy", default_value = "")]
        name: String,
        /// A preset: home (the last 3 complete saves, HEAD among them: an interrupted save always leaves a
        /// restorable one; not a backup: no protection against deleted files, a compromised VM, a leaked credential
        /// or losing the bucket), ckpt (last 3, daily 2), base (last 3); a --keep-* option given too replaces that one
        /// rule
        #[arg(long, value_parser = ["home", "ckpt", "base"])] policy: Option<String>,
        /// Print a preset's rules (with --json, as {"v", "policy", "last", "hourly", "daily", "weekly", "monthly",
        /// "grace_hours", "cli_flags"}: the default grace, and the flags this binary accepts that a caller may check)
        /// and exit: nothing is opened, read or deleted (the hub checks the home policy before it runs forget)
        #[arg(long, value_parser = ["home", "ckpt", "base"], conflicts_with_all = ["policy", "keep_last", "keep_hourly",
              "keep_daily", "keep_weekly", "keep_monthly", "prune"])] show_policy: Option<String>,
        #[arg(long)] keep_last: Option<u32>,
        #[arg(long)] keep_hourly: Option<u32>,
        #[arg(long)] keep_daily: Option<u32>,
        #[arg(long)] keep_weekly: Option<u32>,
        #[arg(long)] keep_monthly: Option<u32>,
        /// Then prune: remove the data no kept snapshot needs
        #[arg(long)] prune: bool,
        /// With --prune: the unused space tolerated in packs that are kept rather than repacked (as rustic's: 5%,
        /// a size, or unlimited)
        #[arg(long, default_value = "5%")] max_unused: String,
        #[command(flatten)] d: DeleteArgs,
    },
    /// (The hub's.) Remove the data no kept snapshot needs: a dry run unless --apply
    ///
    /// The kept snapshots are HEAD's history less the forgotten list, plus `bases/`, the Trash and orphans within the
    /// grace; every other snapshot counts as dropped even while its file still exists. A pack or index file goes only
    /// once older than max(--grace, lock age + 48 h) by the server's clock (none with a missing LastModified), the
    /// newest index files never; a delete the bucket refuses (403/409) is kept for the next run. Unused packs are
    /// marked, then deleted by a later run past the grace (with --immediate, at once). Exit 3: HEAD moved meanwhile.
    Prune {
        name: String,
        /// The unused space tolerated in packs that are kept rather than repacked (as rustic's: 5%, a size, unlimited)
        #[arg(long, default_value = "5%")] max_unused: String,
        /// Then reclaim index files no HEAD names, and the packs only they name, once all are older than the publish
        /// bound plus the grace (a push that stopped before publishing). Under the same lease; a dry run without --apply
        #[arg(long)] reclaim: bool,
        #[command(flatten)] d: DeleteArgs,
    },
    /// (The hub's.) Keep only HEAD (and what bases/ names): every other version is forgotten, and the Trash's entries
    /// with it (listed). A dry run unless --apply
    ///
    /// The result says when the bytes are gone: "removed now", or "removed from history now; the bytes stay in
    /// storage, readable only with this volume's password, until DATE". With --prune, every pack holding a dropped
    /// blob is repacked (max-unused 0); without, the next prune does it.
    Squash {
        name: String,
        /// Then prune (max-unused 0)
        #[arg(long)] prune: bool,
        #[command(flatten)] d: DeleteArgs,
    },
}

/// The unreferenced-object grace by default (`--grace`): what `forget --show-policy` reports.
const DEFAULT_GRACE: &str = "48h";

/// The options every deleting command takes.
#[derive(clap::Args, Clone, Debug)]
struct DeleteArgs {
    /// Do it (without it, only print the plan)
    #[arg(long)] apply: bool,
    /// Objects no kept snapshot references (a push may be in flight) are kept at least this long (s, m, h, d, w)
    #[arg(long, value_parser = parse_duration_arg, default_value = DEFAULT_GRACE)] grace: i64,
    /// For the hub, after it lifted the volume's lock rule, and only when no writer can be mid-push (so only with
    /// --no-push-in-flight): no wait for the lock age, and marked packs go at once
    #[arg(long, requires = "no_push_in_flight")] immediate: bool,
    /// For the hub only, with --immediate: an EXCLUSIVE OFFLINE run, UNSAFE with any concurrent writer. Use only after
    /// draining existing writes and withholding every other writer (VM, browser, hub) for the whole cleanup, enforced
    /// and verified per volume (no live write credential), never on a statement: no grace for pushes in flight either.
    /// HEAD is read again before each pack delete (every pack left kept, exit 3, if it moved or can't be read): a
    /// tripwire that catches some violations, not all; it can't exclude a publish that lands after it
    #[arg(long, requires = "immediate")] no_push_in_flight: bool,
    /// The bucket's lock age for this volume (0: the plain layout). Until #1044's layout says it, the hub states it
    #[arg(long, value_parser = parse_duration_arg, default_value = "0")] lock_age: i64,
    /// For the hub: the bucket has no lock rule, so no wait for a lock age (the same as --lock-age 0, said
    /// explicitly). The grace still applies: it protects a push uploading while this runs
    #[arg(long, conflicts_with = "lock_age")] no_lock_age: bool,
    /// Plan (and with --apply, act) even when HEAD no longer reaches most of the volume's earlier history, which a
    /// run otherwise refuses (exit 1, error history-orphaned) for a person to look at first
    #[arg(long)] allow_orphaned_history: bool,
}

fn parse_duration_arg(s: &str) -> std::result::Result<i64, String> {
    retention::parse_duration(s)
}

impl DeleteArgs {
    /// The ages this run deletes by. A grace shorter than the default is refused unless no writer can be mid-push
    /// (--no-push-in-flight): a push refuses to publish only once it is older than the default grace (less a
    /// margin), so a shorter grace could delete the packs of a push that is still going to publish.
    fn ages(&self) -> Result<retention::Ages> {
        if self.grace < retention::GRACE_DEFAULT && !self.no_push_in_flight {
            bail!("--grace {} h is shorter than the default {} h: only with --no-push-in-flight (when no writer can be \
                mid-push), since a push in flight may still publish a snapshot that uses what this would delete",
                self.grace / 3600, retention::GRACE_DEFAULT / 3600);
        }
        let lock_age = if self.no_lock_age { 0 } else { self.lock_age };
        Ok(retention::Ages { grace: self.grace, lock_age, immediate: self.immediate, no_push_in_flight: self.no_push_in_flight })
    }
}

// ---------- configuration and credentials (never printed) ----------

struct Conf {
    name: String,
    /// A browser-written volume (SBCLOUD_VID): the repository directly under `v/<vid>/`, HEAD in the cloud drive's
    /// shape, read-only until the CLI commits through the volume's server object (D1).
    vid: Option<String>,
    bucket: String,
    creds: BTreeMap<String, String>,
    /// Where they are renewed from, if they are (see access.rs).
    renewed: Option<access::Source>,
    password: String,
}

/// The credential file's key=value lines (or key: value). Values are trimmed of surrounding whitespace and quotes.
fn parse_creds(text: &str) -> Result<BTreeMap<String, String>> {
    let mut creds = BTreeMap::new();
    for line in text.lines() {
        if let Some((k, v)) = line.split_once(['=', ':']) {
            put_cred(&mut creds, k.trim(), v.trim().trim_matches(['"', '\'']))?;
        }
    }
    complete(creds)
}

/// One value of the credentials. One with a control character or any other non-printable byte is refused, naming only
/// its key: values go into HTTP headers, where a stray CR or LF must never reach the client (#1008). An empty
/// `session_token` is as good as none.
fn put_cred(creds: &mut BTreeMap<String, String>, k: &str, v: &str) -> Result<()> {
    // (each value kept out of the output as soon as it is read, before anything can fail or panic with it;
    //  conf registers the three again, which is harmless)
    if ["secret_access_key", "session_token", "access_key_id"].contains(&k) {
        redact::register(v);
    }
    if v.chars().any(|c| c.is_control() || !(c.is_ascii_graphic() || c == ' ')) {
        // (a key name the file shouldn't have isn't repeated: a malformed line could hold a secret there)
        let name = if ["access_key_id", "secret_access_key", "session_token", "s3_endpoint"].contains(&k) { k } else { "a line" };
        bail!("the credential file's {name} holds a control character or a non-printable byte; nothing was sent");
    }
    if !(k == "session_token" && v.is_empty()) {
        creds.insert(k.to_string(), v.to_string());
    }
    Ok(())
}

fn complete(creds: BTreeMap<String, String>) -> Result<BTreeMap<String, String>> {
    for k in ["access_key_id", "secret_access_key", "s3_endpoint"] {
        if !creds.contains_key(k) {
            bail!("the credential file lacks {k}");
        }
    }
    access::expires(&creds)?;
    Ok(creds)
}

/// A credential file others can read: said on stderr (its path only, never what it holds).
fn warn_if_shared(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if std::fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o077 != 0) {
            say_err(&format!("sb-cloud: warning: the credential file {} can be read by its group or others (chmod 600 it)", path.display()));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn conf() -> Result<Conf> {
    let path = std::env::var("SBCLOUD_CREDS").map_err(|_| anyhow!("set SBCLOUD_CREDS (an S3 credential file of key=value lines)"))?;
    let (creds, renewed) = if path == "-" {
        let input = access::Input::listen(std::io::BufReader::new(std::io::stdin()));
        (input.first()?, Some(access::Source::Input(input)))
    } else {
        warn_if_shared(Path::new(&path));
        let creds = parse_creds(&std::fs::read_to_string(&path).at("can't read the credential file", Path::new(&path))?)?;
        // (the file would be read again while a request is signed, where no limit holds for a disk here: see limit.rs)
        #[cfg(target_os = "linux")]
        if limit::on() && creds.contains_key("expires") {
            bail!("--disk-wait takes no credential file with an expires line, as that is read again on the way: give the credentials on standard input (SBCLOUD_CREDS=-); nothing was sent");
        }
        let renewed = creds.contains_key("expires").then(|| access::Source::File(PathBuf::from(&path)));
        (creds, renewed)
    };
    // (none of them is ever shown: the access key id isn't secret, but nothing needs it in the output, #1008)
    for k in ["secret_access_key", "session_token", "access_key_id"] {
        if let Some(v) = creds.get(k) {
            redact::register(v);
        }
    }
    // (hooks build only: SBCLOUD_TEST_REDACT=<marker> registers a synthetic secret, so a test can check redaction
    //  without deriving anything from the real credentials, #1093; compiled out of a release build)
    #[cfg(feature = "test-index-hooks")]
    if let Ok(m) = std::env::var("SBCLOUD_TEST_REDACT") {
        if m.len() >= 8 {
            redact::register(&m);
        }
    }
    // (hooks build only: SBCLOUD_TEST_PANIC=<text> panics with that text here, after the marker is registered, so a
    //  test can check that a panic's message is scrubbed)
    #[cfg(feature = "test-index-hooks")]
    if let Ok(t) = std::env::var("SBCLOUD_TEST_PANIC_HELD") {
        redact::with_secrets_held(|| panic!("{t}"));
    }
    #[cfg(feature = "test-index-hooks")]
    if let Ok(t) = std::env::var("SBCLOUD_TEST_PANIC") {
        panic!("{t}");
    }
    let password = match std::env::var("SBCLOUD_PASSWORD") {
        Ok(p) if !p.is_empty() => p,
        _ => match std::env::var("SBCLOUD_PASSWORD_FILE") {
            Ok(f) => std::fs::read_to_string(&f).at("can't read the password file", Path::new(&f))?.trim().to_string(),
            Err(_) => bail!("set SBCLOUD_PASSWORD or SBCLOUD_PASSWORD_FILE"),
        },
    };
    // (kept out of the output from here on, like the credentials; a password under 8 bytes isn't, since every
    //  copy of so short a text in a line would be replaced too)
    if password.len() >= 8 {
        redact::register(&password);
    }
    // (any SBCLOUD_VID that is set must be a volume id: an empty or malformed one never falls back to a named,
    //  writable volume (#921 Codex item 1))
    let vid = match std::env::var_os("SBCLOUD_VID") {
        None => None,
        Some(v) => {
            let v = v.into_string().ok().filter(|v| v.len() == 26 && v.bytes().all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b)))
                .ok_or_else(|| anyhow!("SBCLOUD_VID must be a volume id: 26 characters, a-z and 2-7"))?;
            if std::env::var_os("SBCLOUD_NAME").is_some() {
                bail!("set SBCLOUD_NAME or SBCLOUD_VID, not both");
            }
            BROWSER_LAYOUT.store(true, std::sync::atomic::Ordering::Relaxed);
            Some(v)
        }
    };
    // (a browser volume's local names (folder state, caches, the local index) are `v.<vid>`: a named volume's name
    //  never holds a dot, so the two never share local files (#921 Codex item 2))
    let name = match &vid {
        Some(v) => format!("v.{v}"),
        None => {
            let name = std::env::var("SBCLOUD_NAME").unwrap_or_else(|_| "play".into());
            if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
                bail!("SBCLOUD_NAME must be letters, digits, - or _");
            }
            name
        }
    };
    let bucket = std::env::var("SBCLOUD_BUCKET").map_err(|_| anyhow!("set SBCLOUD_BUCKET"))?;
    Ok(Conf { name, vid, bucket, creds, renewed, password })
}

impl Conf {
    fn endpoint(&self) -> String {
        let e = &self.creds["s3_endpoint"];
        if e.contains("://") { e.clone() } else { format!("https://{e}") }
    }
    /// Plain HTTP to the endpoint: never, except in a build with the test hooks, to a loopback one (`http://127.0.0.1:`)
    /// that plays S3 for the credential rows (#1008).
    fn plain_http(&self) -> bool {
        cfg!(any(feature = "test-index-hooks", test)) && self.endpoint().starts_with("http://127.0.0.1:")
    }
    fn prefix(&self) -> String {
        match &self.vid {
            Some(v) => format!("/v/{v}"),
            None => format!("/vols/{}", self.name),
        }
    }
    /// The repository's prefix in the bucket: `repo/` under a named volume; a browser volume's repository is the
    /// volume's prefix itself.
    fn repo_prefix(&self) -> String {
        match &self.vid {
            Some(_) => self.prefix()[1..].to_string(),
            None => format!("{}/repo", &self.prefix()[1..]),
        }
    }
    /// The derived master key, cached (0600) after the first open with the password, so later opens skip the key
    /// listing, the key file read and scrypt (about 0.5 s).  A stale cache (another password) falls back to the password.
    fn key_cache(&self) -> PathBuf {
        let home = home_dir();
        Path::new(&home).join(".cache").join("sb-cloud").join(format!("{}-{}.masterkey", self.bucket, self.name))
    }
    fn open(&self) -> Result<Repository<rustic_core::OpenStatus>> {
        self.open_via(|| self.repo())
    }
    /// The repository for forget, prune and squash: read from the volume alone (no local cache), through a backend
    /// whose deletes and writes are the plan's gate's (set once the plan is made).
    fn open_gated(&self, gate: std::sync::Arc<prune::GateSlot>) -> Result<Repository<rustic_core::OpenStatus>> {
        self.open_via(|| self.repo_with_backend(RepositoryOptions::default().no_cache(true), Some(gate.clone())))
    }
    fn open_via(&self, mk: impl Fn() -> Result<Repository<()>>) -> Result<Repository<rustic_core::OpenStatus>> {
        trace("repo: backends");
        let r = mk()?;
        if std::env::var_os("SBCLOUD_NO_KEY_CACHE").is_none() {
            if let Some(key) = std::fs::read(self.key_cache()).ok()
                .and_then(|b| serde_json::from_slice::<rustic_core::repofile::MasterKey>(&b).ok()) {
                trace("repo: open with the cached master key (config)");
                match r.open(&Credentials::Masterkey(key)) {
                    Ok(o) => { trace("repo: opened"); return Ok(o); }
                    Err(_) => { let _ = std::fs::remove_file(self.key_cache()); }
                }
                return self.open_with_password(mk()?);
            }
        }
        self.open_with_password(r)
    }
    fn open_with_password(&self, r: Repository<()>) -> Result<Repository<rustic_core::OpenStatus>> {
        trace("repo: open with the password (config, keys, scrypt)");
        let o = r.open(&self.creds()).map_err(|e| said!(e, "{e}"))?;
        trace("repo: opened");
        if std::env::var_os("SBCLOUD_NO_KEY_CACHE").is_none() && !disk_hangs() {
            let p = self.key_cache();
            if let Some(d) = p.parent() {
                let _ = private_dir(d);
                use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
                let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
                let tmp = p.with_extension("tmp");
                let _ = std::fs::remove_file(&tmp);
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp) {
                    if f.write_all(&serde_json::to_vec(&o.key()).unwrap_or_default()).is_ok() {
                        let _ = std::fs::rename(&tmp, &p);
                    }
                }
            }
        }
        Ok(o)
    }
    fn indexed(&self) -> Result<Repository<rustic_core::IndexedFullStatus>> {
        self.indexed_from(None)
    }
    /// `ids` without the orphan index files whose packs are too old to reuse. An orphan is one HEAD's list doesn't
    /// name: a crashed or refused push's, or an add-only repair's. Its oldest pack, by LastModified on the storage
    /// server's clock (a fresh index file can name old packs, so the file's own date says nothing), must be younger
    /// than [`ORPHAN_REUSE_MAX_AGE`]. Older, it isn't loaded, so nothing is deduplicated against it and nothing a prune
    /// may soon take is reused: its data is uploaded again if needed. One whose packs can't all be found isn't loaded
    /// either. HEAD's own index files are always loaded: removing one moves HEAD.
    /// With them, what the orphans that stay hold: (index files, packs).
    fn without_old_orphans(&self, ids: Vec<String>) -> Result<(Vec<String>, (usize, usize))> {
        let op = self.op()?;
        let named: std::collections::BTreeSet<String> = read_head(&op, repair::repo_dir_of(self), || committed_snapshots(self))?.head
            .map(|h| h.index.into_iter().collect()).unwrap_or_default();
        let orphans: Vec<String> = ids.iter().filter(|i| !named.contains(*i)).cloned().collect();
        if orphans.is_empty() {
            return Ok((ids, (0, 0)));
        }
        let repo = self.open()?;
        let now = prune::server_date(&prune::ClockSrc::of(self))
            .map_err(|why| anyhow!("the storage server's clock couldn't be read ({why}); nothing was done"))?;
        let dir = format!("{}data/", repair::repo_dir_of(self));
        let mut old = std::collections::BTreeSet::new();
        let (mut files, mut kept) = (0, std::collections::BTreeSet::new());
        for id in orphans {
            let ix: Option<rustic_core::repofile::IndexFile> = id.parse::<rustic_core::Id>().ok()
                .and_then(|i| repo.get_file(&rustic_core::repofile::IndexId::from(i)).ok());
            let Some(ix) = ix else {
                old.insert(id);
                continue;
            };
            let packs: Vec<(String, u64)> = ix.packs.iter().map(|p| (p.id.to_hex().to_string(), u64::from(p.pack_size()))).collect();
            let (missing, oldest) = stat_packs_op(&op, &dir, &packs)?;
            if !missing.is_empty() || oldest.is_some_and(|t| now.as_second() - t.as_second() >= ORPHAN_REUSE_MAX_AGE) {
                old.insert(id);
            } else {
                files += 1;
                kept.extend(packs.into_iter().map(|(p, _)| p));
            }
        }
        if !old.is_empty() {
            trace(&format!("repo: {} orphan index file(s) not loaded (their packs are too old to reuse, or gone)", old.len()));
        }
        Ok((ids.into_iter().filter(|i| !old.contains(i)).collect(), (files, kept.len())))
    }
    /// The repository opened at `level`, from exactly `ids` when given (no listing), else by listing index/; a
    /// missing file (a prune replaced it) falls back to listing.
    fn open_level(&self, level: Level, ids: Option<&[String]>) -> Result<AnyRepo> {
        if level == Level::Full {
            let r = self.indexed_from(ids)?;
            trace("repo: index loaded at Full");
            return Ok(AnyRepo::Full(r));
        }
        let from_ids = |ids: &[String]| match level {
            Level::Trees => self.open()?.to_indexed_trees_from_ids(ids).map(AnyRepo::Trees).map_err(|e| said!(e, "{e}")),
            _ => self.open()?.to_indexed_ids_from_ids(ids).map(AnyRepo::Ids).map_err(|e| said!(e, "{e}")),
        };
        // (exactly `ids` (HEAD's list as the session read it), else HEAD's list read now: the volume's authoritative
        //  membership. Never a listing or a cache, so an index file a prune has retired (and deletes once HEAD no
        //  longer names it) is never loaded. A file gone meanwhile means HEAD moved: read it again)
        if let Some(ids) = ids {
            if let Ok(r) = from_ids(ids) {
                loaded_index_add(ids);
                trace(&format!("repo: index loaded at {level:?} (HEAD's list)"));
                return Ok(r);
            }
        }
        // (tests: the opener about to read HEAD on its own)
        test_pause("SBCLOUD_TEST_PAUSE_IN_OPENER");
        for _ in 0..3 {
            let ids = self.head_index_ids()?;
            if let Ok(r) = from_ids(&ids) {
                loaded_index_add(&ids);
                trace(&format!("repo: index loaded at {level:?} (HEAD's list)"));
                return Ok(r);
            }
        }
        bail!("HEAD's index files kept changing while they were loaded (a prune running?); nothing was done. Run it again")
    }
    /// The index from exactly `ids` when given (no listing), else by listing index/.  A missing file (a prune
    /// replaced it) falls back to listing.
    fn indexed_from(&self, ids: Option<&[String]>) -> Result<Repository<rustic_core::IndexedFullStatus>> {
        if let Some(ids) = ids {
            if let Ok(i) = self.open()?.to_indexed_from_ids(ids) {
                loaded_index_add(ids);
                trace("repo: index loaded (HEAD's list)");
                return Ok(i);
            }
        }
        test_pause("SBCLOUD_TEST_PAUSE_IN_OPENER");
        for _ in 0..3 {
            let ids = self.head_index_ids()?;
            if let Ok(i) = self.open()?.to_indexed_from_ids(&ids) {
                loaded_index_add(&ids);
                trace("repo: index loaded (HEAD's list)");
                return Ok(i);
            }
        }
        bail!("HEAD's index files kept changing while they were loaded (a prune running?); nothing was done. Run it again")
    }
    /// The index files a command loads: HEAD's index list, read now, plus the index files this command itself wrote
    /// (a merge reopens the repository after its own backup). No HEAD (a new volume): only its own. A HEAD with no
    /// list (one written before lists existed): the listing.
    fn head_index_ids(&self) -> Result<Vec<String>> {
        let head = match read_head(&self.op()?, repair::repo_dir_of(self), || committed_snapshots(self)) {
            Ok(h) => h.head,
            // (a HEAD problem is the command's to report (exit 5, when it reads HEAD, before any write): the load lists)
            Err(e) if e.downcast_ref::<repair::HeadProblem>().is_some() => {
                return self.open()?.list_index_ids().map_err(|e| said!(e, "list index: {e}"));
            }
            Err(e) => return Err(e),
        };
        let mut ids = match head {
            // (the field missing (an older client's HEAD): reads list; writers refused it already. An empty list is
            //  authoritative: no index file, never a listing)
            Some(h) if h.index_missing => return self.open()?.list_index_ids().map_err(|e| said!(e, "list index: {e}")),
            Some(h) => h.index,
            None => vec![],
        };
        // (never a rejected add-only repair file: see REJECTED_INDEX)
        for w in usable_written() {
            if !ids.contains(&w) {
                ids.push(w);
            }
        }
        Ok(ids)
    }
    /// The index ids of the last HEAD seen here, so the repository can open in parallel with reading HEAD.
    fn index_cache(&self) -> PathBuf {
        self.key_cache().with_extension("index.json")
    }
    fn save_index_cache(&self, ids: &[String]) {
        if disk_hangs() {
            return;
        }
        let p = self.index_cache();
        if let Some(d) = p.parent() {
            let _ = private_dir(d);
        }
        let tmp = p.with_extension("tmp");
        if std::fs::write(&tmp, serde_json::to_vec(ids).unwrap_or_default()).is_ok() {
            let _ = std::fs::rename(tmp, p);
        }
    }
    fn repo(&self) -> Result<Repository<()>> {
        self.repo_with(RepositoryOptions::default())
    }
    /// The repository read from the volume alone, with no local cache (`repair-head`: nothing taken on trust).
    fn open_uncached(&self) -> Result<Repository<rustic_core::OpenStatus>> {
        self.open_with_password(self.repo_with(RepositoryOptions::default().no_cache(true))?)
    }
    /// The same, and nothing here is written or read for it.
    fn no_cache(&self) -> Result<Repository<rustic_core::OpenStatus>> {
        self.repo_with(RepositoryOptions::default().no_cache(true))?.open(&self.creds()).map_err(|e| said!(e, "{e}"))
    }
    fn repo_with(&self, options: RepositoryOptions) -> Result<Repository<()>> {
        self.repo_with_backend(options, None)
    }
    /// The repository on R2. Every backend refuses deletes unless it holds a gate: only forget, prune and squash
    /// build one that may delete.
    fn repo_with_backend(&self, options: RepositoryOptions, gate: Option<std::sync::Arc<prune::GateSlot>>) -> Result<Repository<()>> {
        let d = config::Destination {
            endpoint: self.endpoint(),
            bucket: self.bucket.clone(),
            prefix: self.repo_prefix(),
            region: "auto".into(),
            access_key_id: self.creds["access_key_id"].clone(),
            secret_access_key: self.creds["secret_access_key"].clone(),
            session_token: self.creds.get("session_token").cloned(),
            plain_http: self.plain_http(),
        };
        redact::register(&d.secret_access_key);
        // (create-only: every object of the repository is written once and never replaced or removed by this client,
        //  and a retried PUT after a lost answer is taken as done, #1044; deletes only through the prune's gate)
        // (as many uploads at once as the line carries: a storage that gives access for a while cuts off what takes longer)
        let plan = s3::UploadPlan { create_only: true, by_line: true, uploads: s3::BY_LINE_UPLOADS, max_bytes: s3::BY_LINE_BYTES, ..s3::UploadPlan::default() };
        let be = s3::S3Backend::with(&d, plan, |b| self.access(b)).map_err(|e| anyhow!("S3 backend: {e}"))?;
        let backends = rustic_core::RepositoryBackends::new(std::sync::Arc::new(prune::Guarded::new(be, gate, prune::ClockSrc::of(self))), None);
        Repository::new_with_progress(&options, &backends, progress::JsonBars).map_err(|e| said!(e, "{e}"))
    }
    /// Where a client's credentials come from: what was read at the start, or what renews it (access.rs).
    fn access(&self, b: opendal::services::S3) -> opendal::services::S3 {
        match &self.renewed {
            Some(from) => b.credential_provider_chain(access::chain(from.clone(), self.creds["s3_endpoint"].clone())),
            None => b,
        }
    }
    fn op(&self) -> Result<opendal::Operator> {
        let b = opendal::services::S3::default()
            .bucket(&self.bucket)
            .root(&self.prefix())
            .endpoint(&self.endpoint())
            .region("auto")
            .access_key_id(&self.creds["access_key_id"])
            .secret_access_key(&self.creds["secret_access_key"])
            .disable_config_load()
            .disable_ec2_metadata();
        // (temporary credentials: their session token, #1008)
        let b = match self.creds.get("session_token") {
            Some(t) => b.session_token(t),
            None => b,
        };
        let client = http_client(self.plain_http())?;
        let ctx = opendal::OperationContext::new()
            .with_http_transport(opendal::HttpTransporter::new(HeadWrites(opendal_http_transport_reqwest::ReqwestTransport::new(client))));
        Ok(opendal::Operator::new(self.access(b))?.with_context(ctx))
    }
    fn creds(&self) -> Credentials {
        Credentials::password(&self.password)
    }
}

// ---------- HEAD: one small object, moved only by compare-and-swap ----------

#[derive(Serialize, Deserialize, Clone, Debug)]
struct Head {
    snapshot: String,
    generation: u64,
    host: String,
    time: u64,
    /// The repository's index files at this commit: a reader loads exactly these, without listing index/. Always
    /// written, even empty, so a HEAD with no list is only ever an older client's (a reader accepts it absent).
    #[serde(default)]
    index: Vec<String>,
    /// The index field was missing when HEAD was read (an older client's HEAD), told apart from an empty list, which
    /// is authoritative (no index file: never a listing). Never written; set by `parse_head`.
    #[serde(skip)]
    index_missing: bool,
    /// The id that `push --last-save` gave this very version: whoever asked can tell from HEAD that the version is that push's, also
    /// when its answer never came. Only that push writes it. A new index list for the same version keeps it (prune); every other
    /// HEAD is without it: another push, a merge, a repair
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_save: Option<String>,
}

/// A browser volume's HEAD (cloud-drive-interfaces.md section 3): `{v: 1, snapshot, generation, device, time_ms,
/// declared_bytes, index, locator, sealed_meta}`. A read needs the snapshot, the generation and the index list.
#[derive(Deserialize)]
struct BrowserHead {
    v: u64,
    snapshot: String,
    generation: u64,
    #[serde(default)]
    device: String,
    #[serde(default)]
    time_ms: u64,
    #[serde(default)]
    index: Vec<String>,
}

/// Set once from SBCLOUD_VID: HEAD is read in the browser's shape, and nothing on R2 is ever written (#900).
static BROWSER_LAYOUT: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn browser_layout() -> bool {
    BROWSER_LAYOUT.load(std::sync::atomic::Ordering::Relaxed)
}

/// Refuse a write to R2 on a browser volume: commits to `v/` go only through the volume's server object (D1).
fn writable() -> Result<()> {
    if browser_layout() {
        bail!("this is a browser volume (SBCLOUD_VID), read-only here: pull, ls, cat, log and diff work; push, sync, rm \
               and restore don't yet, since its commits go through the volume's server (D1)");
    }
    Ok(())
}

/// A HEAD of this generation or a later one is damaged: no volume gets there, and none is written.
const HEAD_GENERATIONS: u64 = 1 << 53;

pub(crate) fn parse_head(b: &[u8]) -> Result<Head> {
    if !browser_layout() {
        // (missing and empty are told apart here, on the raw JSON: parsing alone would make both an empty list)
        let v: serde_json::Value = serde_json::from_slice(b).context("HEAD is not valid JSON")?;
        let missing = v.get("index").is_none();
        let mut h: Head = serde_json::from_value(v).context("HEAD is not valid JSON")?;
        h.index_missing = missing;
        if !repair::is_id(&h.snapshot) || h.generation >= HEAD_GENERATIONS {
            bail!("HEAD's snapshot isn't a snapshot id, or its generation is no volume's");
        }
        return Ok(h);
    }
    let h: BrowserHead = serde_json::from_slice(b).context("HEAD is not a browser volume's HEAD")?;
    if h.v != 1 {
        bail!("HEAD has format version {}; this CLI reads version 1", h.v);
    }
    if h.snapshot.len() != 64 || !h.snapshot.bytes().all(|c| c.is_ascii_hexdigit()) {
        bail!("HEAD's snapshot isn't a snapshot id");
    }
    Ok(Head { snapshot: h.snapshot, generation: h.generation, host: h.device, time: h.time_ms / 1000, index: h.index, index_missing: false, last_save: None })
}

struct HeadRef {
    head: Option<Head>,
    etag: Option<String>,
}

/// SBCLOUD_TRACE=1: timestamps for each phase on stderr (where the time goes).
pub(crate) fn trace(what: &str) {
    use std::sync::OnceLock;
    static T0: OnceLock<std::time::Instant> = OnceLock::new();
    let t0 = T0.get_or_init(std::time::Instant::now);
    if std::env::var_os("SBCLOUD_TRACE").is_some() {
        say_err(&format!("[{:7.3}s] {}", t0.elapsed().as_secs_f64(), what));
    }
}

/// One runtime for the process (one HTTP connection pool for HEAD's requests), not one per call.
fn rt() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("tokio runtime"))
}

type Repo = Repository<rustic_core::IndexedFullStatus>;
type IdsRepo = Repository<rustic_core::IndexedIdsStatus>;
type TreesRepo = Repository<rustic_core::IndexedTreesStatus>;

/// How much of the blob index a command loads (the 10 TB requirement: about 1 GB in full at 10 million blobs).
/// Trees: tree blobs only, for commands that read and edit trees (ls, log, diff, rm, restore); Ids: also the ids of
/// data blobs, for backups (push, status); Full: everything, for reading file contents (pull, sync, cat, merges).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Level {
    Trees,
    Ids,
    Full,
}

enum AnyRepo {
    Trees(TreesRepo),
    Ids(IdsRepo),
    Full(Repo),
}

impl AnyRepo {
    fn level(&self) -> Level {
        match self {
            AnyRepo::Trees(_) => Level::Trees,
            AnyRepo::Ids(_) => Level::Ids,
            AnyRepo::Full(_) => Level::Full,
        }
    }
}

/// A repository the session opened at some level, by reference.
enum AnyRef<'r> {
    Trees(&'r TreesRepo),
    Ids(&'r IdsRepo),
    Full(&'r Repo),
}

/// Run `$body` with `$r` bound to the session's repository at the tree level or above (code generic over
/// `S: IndexedTree`), opening it if needed.
macro_rules! with_trees {
    ($s:expr, $r:ident => $body:expr) => {
        match $s.at_least(Level::Trees)? {
            AnyRef::Trees($r) => $body,
            AnyRef::Ids($r) => $body,
            AnyRef::Full($r) => $body,
        }
    };
}

/// Run `$body` with `$r` bound to the repository that the index files themselves are read with: the one without a cache once there is one.
macro_rules! with_files {
    ($s:expr, $r:ident => $body:expr) => {
        match $s.uncached.get() {
            Some($r) => $body,
            None => with_trees!($s, $r => $body),
        }
    };
}

/// Run `$body` with `$r` bound to the session's repository at the ids level or above (code generic over
/// `S: IndexedIds`, such as a backup), opening it if needed.
macro_rules! with_ids {
    ($s:expr, $r:ident => $body:expr) => {
        match $s.at_least(Level::Ids)? {
            AnyRef::Trees(_) => unreachable!("at_least(Ids) returns Ids or Full"),
            AnyRef::Ids($r) => $body,
            AnyRef::Full($r) => $body,
        }
    };
}

// (after the macros that it uses)
mod places;

/// One command's view of the volume: HEAD, read on its own thread from the start (it is independent of the
/// repository), and the repository, opened at most once per level per command.
struct Session<'a> {
    c: &'a Conf,
    op: opendal::Operator,
    head_job: std::sync::Mutex<Option<std::thread::JoinHandle<Result<HeadRef>>>>,
    repo_job: std::sync::Mutex<Option<std::thread::JoinHandle<Result<AnyRepo>>>>,
    head: std::sync::OnceLock<HeadRef>,
    repo: std::sync::OnceLock<Repo>,
    ids: std::sync::OnceLock<IdsRepo>,
    trees: std::sync::OnceLock<TreesRepo>,
    /// The forgotten list (#1082), read when a command first walks history or names a past version.
    forgotten: std::sync::OnceLock<retention::Forgotten>,
    /// The snapshots stored on the volume, listed when a command first walks history.
    stored: std::sync::OnceLock<std::collections::BTreeSet<String>>,
    /// The repository without a local cache, and no index loaded: once it is there, the checks before HEAD is moved read the volume's index files
    /// with it, and nothing of ~/.sb-cloud ([`Session::no_cache_from_here`]).
    uncached: std::sync::OnceLock<Repository<rustic_core::OpenStatus>>,
    /// What says that this command writes into a folder (see [`Session::writing`]): the marks' files, by name.
    marks: std::sync::Mutex<BTreeMap<PathBuf, std::fs::File>>,
}

impl<'a> Session<'a> {
    /// `level`: start opening the repository at that level now too, in parallel with HEAD (both are needed by most
    /// commands).
    fn new(c: &'a Conf, level: Option<Level>) -> Result<Self> {
        let op = c.op()?;
        let op2 = op.clone();
        let dir = if c.vid.is_some() { "" } else { "repo/" };
        let c3 = Conf { name: c.name.clone(), vid: c.vid.clone(), bucket: c.bucket.clone(), creds: c.creds.clone(), renewed: c.renewed.clone(), password: c.password.clone() };
        let job = std::thread::spawn(move || read_head(&op2, dir, || committed_snapshots(&c3)));
        let repo_job = level.map(|level| {
            let c2 = Conf { name: c.name.clone(), vid: c.vid.clone(), bucket: c.bucket.clone(), creds: c.creds.clone(), renewed: c.renewed.clone(), password: c.password.clone() };
            std::thread::spawn(move || c2.open_level(level, None))
        });
        Ok(Session { c, op, head_job: std::sync::Mutex::new(Some(job)), repo_job: std::sync::Mutex::new(repo_job),
                     head: Default::default(), repo: Default::default(), ids: Default::default(), trees: Default::default(),
                     forgotten: Default::default(), stored: Default::default(), uncached: Default::default(), marks: Default::default() })
    }
    /// For a push with --last-save, before it asks for HEAD: while HEAD is moved nothing here waits for this machine's disk. What this command loaded
    /// is what it was: no index is.
    fn no_cache_from_here(&self) -> Result<()> {
        #[cfg(feature = "test-index-hooks")]
        let loaded = (loaded_index(), loaded_for_checks());
        let r = self.c.no_cache()?;
        #[cfg(feature = "test-index-hooks")]
        assert!(loaded == (loaded_index(), loaded_for_checks()), "opening the repository changed what this command counts as loaded");
        let _ = self.uncached.set(r);
        Ok(())
    }
    /// Says that this command writes into `dir`, and with `delete` that it removes files there too, until it ends ([`mark`]); then
    /// refuses if another one pulls into a folder in one that files are removed in, either way round. Each says so first and looks
    /// second, so at least one of two is refused. Called before anything there is made, changed or compared: so a refused one has
    /// nothing to undo, and what one that has ended wrote is there to be seen. `dir` is locked.
    fn writing(&self, dir: &Path, delete: bool) -> Result<()> {
        let mut marks = self.marks.lock().unwrap_or_else(|e| e.into_inner());
        for kind in ["pull", "delete"].into_iter().take(if delete { 2 } else { 1 }) {
            let l = mark_file(self.c, dir, kind);
            // (not twice: a second lock of its own would wait for the first)
            if !marks.contains_key(&l) {
                if let Some(f) = mark(&l, dir)? {
                    marks.insert(l, f);
                }
            }
        }
        #[cfg(feature = "test-index-hooks")]
        test_pause("SBCLOUD_TEST_PAUSE_MARKED");
        if delete {
            none_writing_in(self.c, dir)?;
        }
        none_deleting_above(self.c, dir)
    }
    /// The repository at `want` or above: one already open (the highest), else the one opening in parallel if it is
    /// high enough, else opened now at `want`. Each is checked against HEAD's index ids (see `current`).
    fn at_least(&self, want: Level) -> Result<AnyRef<'_>> {
        if let Some(r) = self.repo.get() {
            return Ok(AnyRef::Full(r));
        }
        if want <= Level::Ids {
            if let Some(r) = self.ids.get() {
                return Ok(AnyRef::Ids(r));
            }
        }
        if want == Level::Trees {
            if let Some(r) = self.trees.get() {
                return Ok(AnyRef::Trees(r));
            }
        }
        let job = self.repo_job.lock().unwrap().take();
        if let Some(j) = job {
            let r = j.join().map_err(|_| anyhow!("repository opener panicked"))??;
            let got = r.level();
            self.keep(self.current(r)?);
            if got >= want {
                return self.at_least(want);
            }
        }
        let r = self.c.open_level(want, None)?;
        self.keep(self.current(r)?);
        self.at_least(want)
    }
    fn keep(&self, r: AnyRepo) {
        match r {
            AnyRepo::Trees(r) => { let _ = self.trees.set(r); }
            AnyRepo::Ids(r) => { let _ = self.ids.set(r); }
            AnyRepo::Full(r) => { let _ = self.repo.set(r); }
        }
    }
    /// `r`, opened from HEAD's list as read when it was opened; if the session's HEAD names index files it didn't
    /// load (HEAD moved between the two reads), opened again from exactly the session's HEAD's list.
    fn current(&self, r: AnyRepo) -> Result<AnyRepo> {
        let Ok(hr) = self.head() else { return Ok(r) };
        // (a HEAD with no list field (an older client's): reads list, writers refuse it; nothing to compare)
        if hr.head.as_ref().is_some_and(|h| h.index_missing) {
            return Ok(r);
        }
        // (the load must be exactly what this session's HEAD names plus this command's own usable files: all of
        //  HEAD's list, and nothing else. The opener reads HEAD on its own, so it may have seen another HEAD (or none,
        //  or a HEAD problem and listed); then it is opened again from exactly that set)
        let mut allowed: Vec<String> = hr.head.as_ref().map(|h| h.index.clone()).unwrap_or_default();
        for w in usable_written() {
            if !allowed.contains(&w) {
                allowed.push(w);
            }
        }
        let loaded = loaded_index().unwrap_or_default();
        let missing = hr.head.as_ref().is_some_and(|h| h.index.iter().any(|i| !loaded.contains(i)));
        let extra = loaded.iter().any(|i| !allowed.contains(i));
        if missing || extra {
            trace("repo: the load isn't exactly this session's HEAD's list (and this command's own): reopening from it");
            reset_loaded_index();
            return self.c.open_level(r.level(), Some(&allowed));
        }
        Ok(r)
    }
    fn head(&self) -> Result<&HeadRef> {
        if let Some(h) = self.head.get() {
            return Ok(h);
        }
        let job = self.head_job.lock().unwrap().take().ok_or_else(|| anyhow!("HEAD read failed earlier"))?;
        let h = job.join().map_err(|_| anyhow!("HEAD reader panicked"))??;
        if let Some(hd) = &h.head {
            progress::saw_head(hd.generation, &hd.snapshot);
        }
        Ok(self.head.get_or_init(|| h))
    }
    /// The forgotten list: the snapshots removed from history, which no reader shows or reads (#1082). None yet is
    /// an empty list; one that can't be read is an error, never "nothing forgotten".
    fn forgotten(&self) -> Result<&retention::Forgotten> {
        if let Some(f) = self.forgotten.get() {
            return Ok(f);
        }
        let (f, _) = prune::read_forgotten(&self.op)?;
        Ok(self.forgotten.get_or_init(|| f))
    }
    /// The snapshots stored on the volume. A removed one's file may linger in this machine's cache, so a walk through
    /// history asks this first (one listing, not a request for each version).
    fn stored(&self) -> Result<&std::collections::BTreeSet<String>> {
        if let Some(l) = self.stored.get() {
            return Ok(l);
        }
        let l = prune::list_meta(&self.op, &format!("{}snapshots/", repair::repo_dir_of(self.c)))?;
        Ok(self.stored.get_or_init(|| l.iter().filter_map(|(k, _, _)| k.rsplit('/').next()).map(str::to_string).collect()))
    }
    /// Refuse a forgotten snapshot.
    fn not_forgotten(&self, id: &str) -> Result<()> {
        if self.forgotten()?.contains(id) {
            bail!("snapshot {} was removed from history (forgotten); it can't be read", short(id));
        }
        Ok(())
    }
    /// The repository with the full index (file contents can be read).
    fn repo(&self) -> Result<&Repo> {
        match self.at_least(Level::Full)? {
            AnyRef::Full(r) => Ok(r),
            _ => unreachable!("at_least(Full) returns Full"),
        }
    }
}

/// HEAD, or a [`HeadProblem`] (exit 5): one that doesn't parse, or none while the volume has committed snapshots (a
/// fresh volume has none until its first push succeeds: an older client's first push that failed leaves only an
/// incomplete snapshot, and the next push is a first push again). `committed` opens the repository to tell, only when HEAD is missing and
/// snapshots/ isn't empty.
fn read_head(op: &opendal::Operator, repo_dir: &str, committed: impl FnOnce() -> Result<bool>) -> Result<HeadRef> {
    trace("HEAD: read start");
    let r = read_head_inner(op);
    trace("HEAD: read done");
    match r? {
        HeadRef { head: None, .. } if repair::has_snapshots(op, repo_dir)? && committed()? => {
            Err(HeadProblem("HEAD is missing, but the volume has snapshots. A first push that was stopped just before it wrote HEAD leaves it so: \
                             `sb-cloud repair-head` shows what is there, `sb-cloud repair-head --apply --snapshot ID` takes the version, and then \
                             `sb-cloud sync DIR` (the folder) goes on".into()).into())
        }
        r => Ok(r),
    }
}

/// Whether the volume holds a snapshot that isn't [`incomplete`]: one a push committed, or meant to. A snapshot that
/// can't be read counts as one (the safe answer: HEAD is then a problem, and repair-head reports what it finds). Not, for a push from a
/// folder whose mark says that the volume had no HEAD, those that this very folder's pushes have stored ([`OWN`]).
fn committed_snapshots(c: &Conf) -> Result<bool> {
    let repo = c.open()?;
    let own = OWN.lock().unwrap_or_else(|e| e.into_inner()).clone();
    Ok(match repo.get_all_snapshots() {
        Ok(v) => v.iter().any(|x| !incomplete(x) && !own.as_ref().is_some_and(|m| m.stored_it(x))),
        Err(_) => true,
    })
}

/// For a push of a marked folder whose volume had no HEAD: that mark. It goes on without a HEAD although versions are stored ([`read_head`]), if
/// each of them is one that a push of this very folder has stored. Its first push stores its version, and then the disk doesn't say that it
/// has the files: without this no later push would get to HEAD, not even the last one of the folder. Another version, or one that can't be
/// read, stays a person's to decide. (HEAD is still made only if there is none.)
static OWN: std::sync::Mutex<Option<Mark>> = std::sync::Mutex::new(None);

fn know_own(c: &Conf, dir: &Path) {
    let mark = std::fs::canonicalize(dir).ok().and_then(|dir| mark_of(c, &dir)).filter(|m| m.had == Some(Was::NoHead));
    *OWN.lock().unwrap_or_else(|e| e.into_inner()) = mark;
}

/// The longest that a request for one of the volume's small objects may take, HEAD's too: enough for a HEAD of 100 MB (more
/// than a million index files) at 10 kB/s.
const HEAD_LONGEST: std::time::Duration = std::time::Duration::from_secs(3 * 3600);

/// The HTTP client for the volume's small objects. The rules of the backup binary's own, [`s3::http_client`]: no redirects, https only
/// (but for a test's server on this machine), and reqwest's verified TLS with the system's roots. But a request may take up to
/// HEAD_LONGEST while its answer keeps coming; one that brings nothing for 10 minutes ends.
fn http_client(plain_http: bool) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(!plain_http)
        .timeout(HEAD_LONGEST)
        .read_timeout(std::time::Duration::from_secs(600))
        .build()
        .map_err(|e| anyhow!("HTTP client: {e}"))
}

/// The network client of the volume's small objects, which notes what became of the last request that writes HEAD: [`HEAD_WRITE`].
struct HeadWrites(opendal_http_transport_reqwest::ReqwestTransport);

/// The status of the answer to the last request that writes HEAD; [`NOT_SENT`], or [`NO_ANSWER`] when none has come (yet).
static HEAD_WRITE: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(NOT_SENT);
const NOT_SENT: u16 = 0;
const NO_ANSWER: u16 = 1;

impl opendal::HttpTransport for HeadWrites {
    async fn fetch(&self, req: http::Request<opendal::Buffer>) -> opendal::Result<http::Response<opendal::HttpBody>> {
        if req.method() != http::Method::PUT || !req.uri().path().ends_with("/HEAD") {
            return self.0.fetch(req).await;
        }
        let note = |became| HEAD_WRITE.store(became, std::sync::atomic::Ordering::SeqCst);
        note(NO_ANSWER);
        let answer = self.0.fetch(req).await;
        match &answer {
            Ok(a) => note(a.status().as_u16()),
            // (no connection: the server hasn't seen it)
            Err(e) if std::error::Error::source(e).and_then(|e| e.downcast_ref::<reqwest::Error>()).is_some_and(|e| e.is_connect() || e.is_builder()) => note(NOT_SENT),
            Err(_) => {}
        }
        answer
    }
}

/// Whether HEAD may have been written although its write failed: the request was sent, and no answer says that the storage refused it (a server
/// in between that gave up says nothing of the storage: 5xx, 408, and 499, which R2 gives).
fn may_be_written(became: u16) -> bool {
    became != NOT_SENT && !((400..500).contains(&became) && became != 408 && became != 499)
}

/// The write of HEAD was sent, and nothing says what came of it.
#[derive(Debug)]
struct HeadUnknown {
    text: String,
    /// What came of the write
    by: Option<Refusal>,
}

impl std::fmt::Display for HeadUnknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for HeadUnknown {}

/// How long a request that reads HEAD may take before it is made again, when its answer has `bytes` bytes. HEAD lists the
/// volume's index files, so it grows: a line of only 10 kB/s still gets it in one try.
fn head_answer(bytes: u64) -> std::time::Duration {
    std::time::Duration::from_secs(30 + bytes / 10_000).min(HEAD_LONGEST)
}

/// A request that reads HEAD, made again up to three times when its answer didn't come: the connection dropped, the answer
/// (of `bytes` bytes) wasn't there within [`head_answer`], or the server said to come back later (500, 502, 503, 504, 429).
/// Only for reads, which change nothing: a write of HEAD whose answer was lost may have moved it, so [`cas_head`] never
/// repeats one (#1143).
async fn reread<T, F: std::future::Future<Output = opendal::Result<T>>>(bytes: u64, ask: impl Fn() -> F) -> opendal::Result<T> {
    let limit = head_answer(bytes);
    let once = || async {
        tokio::time::timeout(limit, ask()).await.unwrap_or_else(|_| {
            let e = opendal::Error::new(opendal::ErrorKind::Unexpected, format!("no complete answer within {} s", limit.as_secs()));
            Err(e.with_operation("read").set_temporary())
        })
    };
    for wait in [200, 500, 1000] {
        match once().await {
            Err(e) if e.is_temporary() => trace("HEAD: no answer, reading it again"),
            r => return r,
        }
        tokio::time::sleep(std::time::Duration::from_millis(wait)).await;
    }
    once().await.map_err(|e| if e.is_temporary() { e.with_context("tries", "4") } else { e })
}

fn read_head_inner(op: &opendal::Operator) -> Result<HeadRef> {
    rt().block_on(async {
        // (stat, then a read conditional on that etag: the etag we CAS against names exactly the bytes we read)
        #[cfg(feature = "test-index-hooks")]
        if head_unreadable_hook() {
            return Err(anyhow!("HEAD: SBCLOUD_TEST_HEAD_UNREADABLE"));
        }
        for _ in 0..5 {
            let meta = match reread(0, || op.stat("HEAD")).await {
                Ok(m) => m,
                Err(e) if e.kind() == opendal::ErrorKind::NotFound => return Ok(HeadRef { head: None, etag: None }),
                Err(e) => return Err(said!(e, "HEAD: {e}")),
            };
            let etag = meta.etag().map(str::to_string).ok_or_else(|| anyhow!("HEAD has no etag"))?;
            match reread(meta.content_length(), || async { op.read_with("HEAD").if_match(&etag).await }).await {
                Ok(buf) => {
                    let head = parse_head(&buf.to_vec()).map_err(|e| HeadProblem(format!("HEAD can't be read: {e:#}")))?;
                    saw_head(&head);
                    return Ok(HeadRef { head: Some(head), etag: Some(etag) });
                }
                Err(e) if e.kind() == opendal::ErrorKind::ConditionNotMatch => continue,
                Err(e) => return Err(said!(e, "HEAD: {e}")),
            }
        }
        Err(anyhow!("HEAD kept changing while read"))
    })
}

/// How many more times a HEAD whose compare-and-swap was lost only to an index-only rewrite is tried (#1183).
const INDEX_ONLY_RETRIES: u32 = 3;

/// Every index file any repository this process opened loaded: what a push may have deduplicated against (#1184).
/// None: some load listed index/ without recording what it read, so the set isn't known.
static LOADED_INDEX: std::sync::Mutex<Option<std::collections::BTreeSet<String>>> = std::sync::Mutex::new(Some(std::collections::BTreeSet::new()));

/// The index files this command wrote that it must never load or publish: an add-only repair's files that
/// `without_old_orphans` left out of a resumed push's load (their packs too old to reuse, or gone). A pack such a file
/// names may be one a prune is deleting right now; only the backup's own files and those the load used are named.
static REJECTED_INDEX: std::sync::Mutex<std::collections::BTreeSet<String>> = std::sync::Mutex::new(std::collections::BTreeSet::new());

fn reject_index(ids: impl IntoIterator<Item = String>) {
    REJECTED_INDEX.lock().unwrap_or_else(|e| e.into_inner()).extend(ids);
}

/// The index files that earlier pushes whose HEAD didn't move wrote (their marker recorded them) and this resumed push
/// loaded: named by its HEAD as its own are. Only ones the load kept (stored, with young packs, all stored) get here, so
/// a recorded file that is gone never stops a publish. Kept apart from the files this process wrote: their packs are
/// reused ones, whose age bounds this push's publish.
static ADOPTED_INDEX: std::sync::Mutex<std::collections::BTreeSet<String>> = std::sync::Mutex::new(std::collections::BTreeSet::new());

fn adopt_index(ids: impl IntoIterator<Item = String>) {
    ADOPTED_INDEX.lock().unwrap_or_else(|e| e.into_inner()).extend(ids);
}

/// The index files this command may load and publish as its own: every one it wrote but the rejected (see
/// [`REJECTED_INDEX`]), and those a resumed push adopted (see [`ADOPTED_INDEX`]).
fn usable_written() -> std::collections::BTreeSet<String> {
    let rejected = REJECTED_INDEX.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let adopted = ADOPTED_INDEX.lock().unwrap_or_else(|e| e.into_inner()).clone();
    prune::written_index().into_iter().chain(adopted).filter(|w| !rejected.contains(w)).collect()
}

fn loaded_index_add(ids: &[String]) {
    if let Some(set) = LOADED_INDEX.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        set.extend(ids.iter().cloned());
    }
}

/// The loads so far were discarded (a repository opened from another set): the record starts again from the next.
fn reset_loaded_index() {
    let mut g = LOADED_INDEX.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_some() {
        *g = Some(std::collections::BTreeSet::new());
    }
}

fn loaded_index_unknown() {
    *LOADED_INDEX.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

fn loaded_index() -> Option<std::collections::BTreeSet<String>> {
    LOADED_INDEX.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// A resumed push's loads, for the publish checks only (a lost HEAD is still never retried after one): every index file
/// its load read.
static RESUME_LOADED: std::sync::Mutex<Option<std::collections::BTreeSet<String>>> = std::sync::Mutex::new(None);

fn resume_loaded_set(ids: std::collections::BTreeSet<String>) {
    *RESUME_LOADED.lock().unwrap_or_else(|e| e.into_inner()) = Some(ids);
}

/// The index files this command may have deduplicated against, for the publish checks: what its loads recorded, else
/// what a resumed push's load read. None: neither is known.
fn loaded_for_checks() -> Option<std::collections::BTreeSet<String>> {
    loaded_index().or_else(|| RESUME_LOADED.lock().unwrap_or_else(|e| e.into_inner()).clone())
}

/// Publishes `new`, a child of `base` (the HEAD the command started from, as read with its ETag), by compare-and-swap.
///
/// A lost compare-and-swap is retried only when it was lost to an index-only rewrite (a prune setting HEAD's index list
/// to the index files that remain, #1183), at most [`INDEX_ONLY_RETRIES`] times, each said with its reason. Before each
/// retry, HEAD is read again (a conditional read, never the session's copy) and must name the same snapshot and
/// generation, with the same host and time, as `base`; both that snapshot and `new`'s must exist; and `new`'s index
/// list is rebuilt from a fresh listing of the repository's index files, which must still hold every index file this
/// command wrote (recorded as written, so one a prune replaced is never mistaken for ours) and every one it loaded.
/// So an index file the prune removed is never named again, and one the prune's list left out (written after it
/// listed) is. Then the
/// compare-and-swap is made against the ETag just read. Anything else (HEAD at another snapshot, generation or
/// metadata, gone, or first written by someone else) is a real conflict: Published::Lost. A retry that can't be shown safe
/// (an index file of this command's gone, say), or one more than the bound, is Published::Refused. Nothing is overwritten.
///
/// Before every attempt (the first included, a first HEAD too), [`publish_refusal`]: a push older than the prune
/// grace allows, or one whose packs aren't all stored, never publishes (Published::Refused).
fn publish_head(s: &Session, mut new: Head, base: &HeadRef, out: &mut Out) -> Result<Published> {
    // (a HEAD names a snapshot, whose root tree at least is in an index file: an empty list is never published)
    if new.index.is_empty() {
        return Ok(refused(s, base, StaleReason::Other, "this command would publish an empty index list for its snapshot, which can't be right".into()));
    }
    let mut etag = base.etag.clone();
    // (the index files this command wrote, as written, not as listed afterwards: a prune may have replaced one of them
    //  before any listing here, and its replacement would look like ours, #1184 Codex)
    let mine: Vec<String> = prune::written_index().into_iter().collect();
    // (read once: the index files they come from don't change; each is checked as stored before every attempt)
    let reused = reused_packs(s, base)?;
    let named: std::collections::BTreeSet<String> = base.head.as_ref().map(|h| h.index.iter().cloned().collect()).unwrap_or_default();
    // (the list the new one is built on: the base HEAD's, then on a retry the reread HEAD's)
    let mut list_base = named.clone();
    // (HEAD's version is the same, as far as this command knows: `other`, unless HEAD is at another one by now)
    let not_again = |why: String| Ok(refused(s, base, StaleReason::Other, why));
    for attempt in 0..=INDEX_ONLY_RETRIES {
        index_only_rewrite_hook(&s.op, attempt);
        if let Some((reason, why)) = publish_refusal(s, &reused, &named)? {
            out.put("head_retries", attempt);
            return Ok(refused(s, base, reason, why));
        }
        // (every index file the new list adds beyond the base HEAD's: one this command may name (its backup's own, or
        //  one it loaded), every pack it names stored at its size, checked before every attempt. Existence and size
        //  only: an old pack a loaded file names is no reason to refuse here, the age bound above is the orphans' own)
        if let Some(why) = added_index_refusal(s, &new.index, &list_base)? {
            out.put("head_retries", attempt);
            return Ok(refused(s, base, StaleReason::Other, why));
        }
        if cas_head(&s.op, &new, etag.as_deref())? {
            out.put("head_retries", attempt);
            return Ok(Published::Head(new));
        }
        out.put("head_retries", attempt);
        #[cfg(feature = "test-index-hooks")]
        test_pause(if attempt == INDEX_ONLY_RETRIES { "SBCLOUD_TEST_PAUSE_LAST_LOST_HEAD" } else { "SBCLOUD_TEST_PAUSE_LOST_HEAD" });
        // (a first HEAD has no base to compare with: whoever wrote one first is a real conflict)
        let Some(b) = &base.head else { return Ok(Published::Lost) };
        if attempt == INDEX_ONLY_RETRIES {
            return not_again(format!("HEAD was rewritten on every one of {} tries; giving up", INDEX_ONLY_RETRIES + 1));
        }
        let cur = read_head(&s.op, repair::repo_dir_of(s.c), || Ok(true))?;
        let Some(c) = cur.head.as_ref() else { return Ok(Published::Lost) };
        if !same_version(c, b) {
            return Ok(Published::Lost);
        }
        if let Some(gone) = first_gone([&b.snapshot, &new.snapshot], |i| repair::snapshot_exists(s, i))? {
            return not_again(format!("snapshot {}, {}, is gone: HEAD isn't retried", short(gone),
                if gone == new.snapshot { "which this command wrote" } else { "which HEAD names" }));
        }
        let listed = repo_index_ids(s)?;
        if let Some(gone) = mine.iter().find(|i| !listed.contains(i)) {
            return not_again(format!("an index file this push wrote ({}) is gone: HEAD isn't retried", short(gone)));
        }
        // (the new list: HEAD's as it is now, plus this command's own index files; never a relisting, which may still
        //  show files a prune has retired and is deleting)
        let fresh = publish_index_list(Some(c), &listed);
        // (retried only when the prune removed nothing this command could have used: every index file any of its
        //  repositories loaded (what its backup deduplicated against) is still there. An index file still there
        //  keeps every pack it names from the prune's deletes, #1184)
        let Some(loaded) = loaded_index() else {
            return not_again("the index files this push loaded aren't known: HEAD isn't retried".into());
        };
        if let Some(gone) = loaded.iter().find(|i| !fresh.contains(i)) {
            return not_again(format!("an index file this push loaded ({}) is no longer in HEAD's list: HEAD isn't retried", short(gone)));
        }
        out.say(format!("index-only HEAD rewrite (same snapshot {}, generation {}): publishing again with the index \
            files there now (retry {} of {INDEX_ONLY_RETRIES})", short(&b.snapshot), b.generation, attempt + 1));
        new.index = fresh;
        // (the retry's list is built on the HEAD it reread: what it adds is counted from that one's list)
        list_base = c.index.iter().cloned().collect();
        etag = cur.etag;
    }
    unreachable!("the loop returns on its last attempt")
}

/// The end of a refusal's text: what became of the command's snapshot, `id`. (What refused it can have taken that away too, so this looks)
fn not_head(s: &Session, id: &str) -> String {
    format!("snapshot {} is {}", short(id), if matches!(repair::snapshot_exists(s, id), Ok(true)) { "stored but is not HEAD" } else { "not HEAD" })
}

/// The first of `ids` that isn't `there`. They are asked for one after the other, and none after the first that is gone: its
/// answer is enough, and another question could fail.
fn first_gone<'a>(ids: [&'a str; 2], there: impl Fn(&str) -> Result<bool>) -> Result<Option<&'a str>> {
    for id in ids {
        if !there(id)? {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// A publish refused for `reason`. What the command used may be gone because someone published another version and a
/// prune ran after it: with HEAD at another version than `base`, `Other` is `Moved` (only the reason: the text stays).
fn refused(s: &Session, base: &HeadRef, reason: StaleReason, why: String) -> Published {
    let moved = reason == StaleReason::Other
        && read_head_inner(&s.op).is_ok_and(|cur| match (&cur.head, &base.head) {
            (Some(c), Some(b)) => !same_version(c, b),
            (c, b) => c.is_some() != b.is_some(),
        });
    Published::Refused(if moved { StaleReason::Moved } else { reason }, why)
}

/// What became of a publish (see [`publish_head`]).
enum Published {
    /// `new`, as published.
    Head(Head),
    /// HEAD is at another version than the base, or gone: seen, not only supposed.
    Lost,
    /// This command may not publish at all (see [`publish_refusal`]), or not try again: why.
    Refused(StaleReason, String),
}

/// How much younger than the prune grace a push must be when it publishes: more than the longest gap between this
/// check and the compare-and-swap (a store call, with its retries, is bounded well under an hour) plus any difference
/// between the storage server's clocks.
const PUBLISH_AGE_MARGIN: i64 = 6 * 3600;

/// The packs this command reuses that HEAD's index files didn't name when it started, with their sizes: those named
/// by an index file it wrote (an add-only repair's, which adopts an interrupted push's packs) or loaded (one a crashed
/// or refused push left) that `base`'s list doesn't name, other than the packs it wrote itself. A prune that never
/// moves HEAD may delete them once they are older than its grace, so they bound this command's age as its own start
/// does, and each must still be stored when it publishes. A load known neither way counts every index file listed now
/// as loaded.
fn reused_packs(s: &Session, base: &HeadRef) -> Result<Vec<(String, u64)>> {
    let named: std::collections::BTreeSet<String> = base.head.as_ref().map(|h| h.index.iter().cloned().collect()).unwrap_or_default();
    let Some(loaded) = loaded_for_checks() else {
        bail!("the index files this command loaded aren't known; nothing was published. Run it again");
    };
    let own = prune::written_packs();
    // (one gone already isn't read here: the check before each attempt refuses the publish for it, exit 3)
    let listed: std::collections::BTreeSet<String> = repo_index_ids(s)?.into_iter().collect();
    // (loaded only: an index file this command wrote but didn't load (an add-only repair's, left out for its old packs)
    //  is reused by nothing; the backup's own name only packs it wrote)
    let ids: std::collections::BTreeSet<String> = loaded.into_iter()
        .filter(|i| !named.contains(i) && listed.contains(i)).collect();
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for id in ids {
        let iid: rustic_core::Id = id.parse().map_err(|e| anyhow!("index id {}: {e:?}", short(&id)))?;
        let ix: rustic_core::repofile::IndexFile = with_files!(s, r => r.get_file(&rustic_core::repofile::IndexId::from(iid)))
            .map_err(|e| said!(e, "reading index file {} (this command reuses what it names): {e}", short(&id)))?;
        for p in &ix.packs {
            let pid = p.id.to_hex().to_string();
            if !own.contains_key(&pid) {
                out.insert(pid, u64::from(p.pack_size()));
            }
        }
    }
    Ok(out.into_iter().collect())
}

/// How old an orphan index file's oldest pack may be and still be reused (see `Conf::without_old_orphans`): the
/// publish bound less one more margin, so a push that starts just under it still publishes inside the bound.
const ORPHAN_REUSE_MAX_AGE: i64 = retention::GRACE_DEFAULT - 2 * PUBLISH_AGE_MARGIN;

/// Each of `packs` stored at its size? (the ones that aren't, and the oldest LastModified among those that are)
fn stat_packs(s: &Session, packs: &[(String, u64)], what: &'static str) -> Result<(Vec<String>, Option<jiff::Timestamp>)> {
    let dir = format!("{}data/", repair::repo_dir_of(s.c));
    stat_packs_in(&s.op, &dir, packs, what)
}

fn stat_packs_op(op: &opendal::Operator, dir: &str, packs: &[(String, u64)]) -> Result<(Vec<String>, Option<jiff::Timestamp>)> {
    stat_packs_in(op, dir, packs, "an orphan index file's packs")
}

fn stat_packs_in(op: &opendal::Operator, dir: &str, packs: &[(String, u64)], what: &'static str) -> Result<(Vec<String>, Option<jiff::Timestamp>)> {
    let op = op.clone();
    rt().block_on(async {
        let (mut bad, mut oldest) = (Vec::new(), None::<jiff::Timestamp>);
        for chunk in packs.chunks(32) {
            let mut set = tokio::task::JoinSet::new();
            for (id, size) in chunk.iter().cloned() {
                let (op, key) = (op.clone(), format!("{dir}{}/{id}", &id[..2]));
                set.spawn(async move {
                    match op.stat(&key).await {
                        Ok(m) if m.content_length() == size => Ok((None, m.last_modified().map(|t| t.into_inner()))),
                        Ok(_) => Ok((Some(id), None)),
                        Err(e) if e.kind() == opendal::ErrorKind::NotFound => Ok((Some(id), None)),
                        Err(e) => Err(said!(e, "checking {what}: {}", e.kind())),
                    }
                });
            }
            while let Some(r) = set.join_next().await {
                let (gone, modified) = r.map_err(|e| anyhow!("checking {what}: {e}"))??;
                if let Some(id) = gone {
                    bad.push(id);
                }
                // (a pack with no LastModified: prune never deletes it, so it bounds nothing)
                if let Some(m) = modified {
                    oldest = Some(oldest.map_or(m, |o| o.min(m)));
                }
            }
        }
        Ok::<_, anyhow::Error>((bad, oldest))
    })
}

/// Why this command may not publish now (None: it may), checked right before each compare-and-swap (#1184):
/// - an index file it wrote (recorded as written) or loaded is no longer listed, or one it loaded that `named` (the
///   index list of the HEAD it began from) holds is no longer in HEAD's list now;
/// - a pack it reuses ([`reused_packs`]) isn't stored at its size;
/// - it is older than the prune grace less [`PUBLISH_AGE_MARGIN`]: the storage server's clock now, read afresh, against
///   the earlier of its reading before this command's first write and the oldest LastModified of the packs it reuses.
///   Both are the server's clock, the one prune ages objects by; this host's is never used. A command that wrote
///   nothing has no reading, and doesn't publish;
/// - a pack it wrote isn't stored at the size it wrote.
/// The refusal of a HEAD whose list adds (beyond the base HEAD's, `named`) an index file this command may not name, or
/// one naming a pack that isn't stored at the size it gives. None: every added file is this command's own or loaded,
/// and all their packs are there.
/// The first of `added` (index files a new HEAD list adds beyond its base) that isn't one of `usable` (this command's
/// own, that it may name).
fn addition_not_ours<'a>(added: &[&'a String], usable: &std::collections::BTreeSet<String>) -> Option<&'a String> {
    added.iter().find(|i| !usable.contains(**i)).copied()
}

fn added_index_refusal(s: &Session, new: &[String], named: &std::collections::BTreeSet<String>) -> Result<Option<String>> {
    let added: Vec<&String> = new.iter().filter(|i| !named.contains(*i)).collect();
    if added.is_empty() {
        return Ok(None);
    }
    // (an addition is only ever one this command may name: its backup's, an add-only repair's that its load used, or
    //  one an unfinished push of the folder recorded and this command's load adopted (`resume`).
    //  Loaded ids are never added by union: a HEAD-named one is in the base list already, and the retry checks those
    //  against the HEAD it reread)
    if let Some(bad) = addition_not_ours(&added, &usable_written()) {
        return Ok(Some(format!("the new HEAD would name index file {}, which isn't one this command wrote or adopted, and may name", short(bad))));
    }
    let mut packs: BTreeMap<String, u64> = BTreeMap::new();
    for id in added {
        let iid: rustic_core::Id = id.parse().map_err(|e| anyhow!("index id {}: {e:?}", short(id)))?;
        let ix: rustic_core::repofile::IndexFile = with_files!(s, r => r.get_file(&rustic_core::repofile::IndexId::from(iid)))
            .map_err(|e| said!(e, "reading index file {} (the new HEAD names it): {e}", short(id)))?;
        for p in &ix.packs {
            packs.insert(p.id.to_hex().to_string(), u64::from(p.pack_size()));
        }
    }
    let packs: Vec<(String, u64)> = packs.into_iter().collect();
    let (missing, _) = stat_packs(s, &packs, "the packs the new HEAD's added index files name")?;
    if let Some(p) = missing.first() {
        return Ok(Some(format!("{} pack(s) that an index file the new HEAD adds names (one is {}) aren't stored at their \
            size", missing.len(), short(p))));
    }
    Ok(None)
}

/// Why a publish is safe against a prune running meanwhile (the argument; see the README):
/// - HEAD's new list adds only index files this command's backup wrote (packs it wrote, checked as stored) or that it
///   loaded (HEAD-named, or an orphan whose packs were all younger than ORPHAN_REUSE_MAX_AGE when loaded); never a
///   rejected add-only repair file (REJECTED_INDEX);
/// - this check, before every attempt, refuses a command older than GRACE_DEFAULT - PUBLISH_AGE_MARGIN counted from
///   the earlier of its start and its oldest reused orphan pack, on the storage server's clock;
/// - a prune deletes only packs older than its grace (GRACE_DEFAULT unless --no-push-in-flight) on the same clock, and
///   none any index file listed right before its deletes names (prune.rs, Gate::finish);
/// - a HEAD-named file a prune retires is retired only by its CAS, which this command's CAS (If-Match on the HEAD it
///   began from) then loses; a retry needs every loaded file still in HEAD's list.
/// Outside the argument: a process stalled longer than PUBLISH_AGE_MARGIN between this check and its CAS.
fn publish_refusal(s: &Session, reused: &[(String, u64)], named: &std::collections::BTreeSet<String>) -> Result<Option<(StaleReason, String)>> {
    let listed: std::collections::BTreeSet<String> = repo_index_ids(s)?.into_iter().collect();
    if let Some(gone) = prune::written_index().iter().find(|i| !listed.contains(*i)) {
        return Ok(Some((StaleReason::Other, format!("an index file this command wrote ({}) is gone", short(gone)))));
    }
    // (every one it loaded, HEAD's included: a file it deduplicated against may have been replaced by one that no
    //  longer names what it used. Loads are always recorded; unknown ones fail closed)
    let Some(loaded) = loaded_for_checks() else {
        return Ok(Some((StaleReason::Other, "the index files this command loaded aren't known".into())));
    };
    if let Some(gone) = loaded.iter().find(|i| !listed.contains(*i)) {
        return Ok(Some((StaleReason::Other, format!("an index file this command loaded ({}) is gone", short(gone)))));
    }
    // (and HEAD as it is now must still name every one it loaded that the HEAD it began from named: a prune whose
    //  compare-and-swap won removes the old ones right after, so a HEAD that names them again can't be published)
    // (a second check, said here for its clearer message: such a HEAD has another ETag, so the compare-and-swap would
    //  lose, and the retry after that requires every loaded file in HEAD's list)
    // (read raw: before a first HEAD the volume already has this command's snapshot, which isn't a HEAD problem here)
    if let Some(cur) = read_head_inner(&s.op)?.head {
        if let Some(gone) = loaded.iter().find(|i| named.contains(*i) && !cur.index.contains(*i)) {
            return Ok(Some((StaleReason::Other, format!("an index file this command loaded ({}) is no longer in HEAD's list (a prune replaced it)", short(gone)))));
        }
    }
    // (missing ones are a second check: they are named by index files the new HEAD adds, whose packs added_index_refusal
    //  checks too. Their age is checked only here)
    let (gone, oldest) = stat_packs(s, reused, "the packs this command reuses")?;
    if let Some(id) = gone.first() {
        return Ok(Some((StaleReason::Other, format!("{} of the packs this command reuses (one is {}) aren't stored", gone.len(), short(id)))));
    }
    let Some(own_start) = prune::write_start() else {
        return Ok(Some((StaleReason::Other, "this command's start on the storage server's clock isn't known".into())));
    };
    let start = oldest.map_or(own_start, |o| o.min(own_start));
    let now = prune::server_date(&prune::ClockSrc::of(s.c)).map_err(|why| anyhow!("the storage server's clock couldn't be read before publishing ({why}); HEAD wasn't moved"))?;
    let (age, bound) = (now.as_second() - start.as_second(), retention::GRACE_DEFAULT - PUBLISH_AGE_MARGIN);
    if age >= bound {
        return Ok(Some((StaleReason::Age, format!("this command, counting the packs it reuses, began {} h ago by the storage server's \
            clock: older than the prune grace allows for publishing ({} h). Push again: data this old is no longer \
            reused, and the next prune clears it", age / 3600, bound / 3600))));
    }
    let own: Vec<(String, u64)> = prune::written_packs().into_iter().collect();
    let (missing, _) = stat_packs(s, &own, "the packs this command wrote")?;
    if let Some(id) = missing.first() {
        return Ok(Some((StaleReason::Other, format!("{} of the packs this command wrote (one is {}) aren't stored as written", missing.len(), short(id)))));
    }
    Ok(None)
}

/// Tests only: HEAD can't be read while the file that SBCLOUD_TEST_HEAD_UNREADABLE names is there.
#[cfg(feature = "test-index-hooks")]
fn head_unreadable_hook() -> bool {
    std::env::var_os("SBCLOUD_TEST_HEAD_UNREADABLE").is_some_and(|p| Path::new(&p).exists())
}

/// Tests only: SBCLOUD_TEST_INDEX_ONLY_REWRITE=once (before the first publish attempt) or =always (before every one)
/// rewrites HEAD as a prune that listed the index files before this push wrote its own would: the same snapshot,
/// generation, host and time, its index list reversed (another body, so another ETag) and so without this push's.
#[cfg(feature = "test-index-hooks")]
fn index_only_rewrite_hook(op: &opendal::Operator, attempt: u32) {
    match std::env::var("SBCLOUD_TEST_INDEX_ONLY_REWRITE").as_deref() {
        Ok("always") => {}
        Ok("once") if attempt == 0 => {}
        _ => return,
    }
    if let Ok(HeadRef { head: Some(mut h), etag }) = read_head_inner(op) {
        h.index.reverse();
        let _ = cas_head(op, &h, etag.as_deref());
    }
}
#[cfg(not(feature = "test-index-hooks"))]
fn index_only_rewrite_hook(_: &opendal::Operator, _: u32) {}

/// The same version of the volume in both: a prune writes HEAD again with another index list, and nothing else of it changed.
fn same_version(a: &Head, b: &Head) -> bool {
    a.snapshot == b.snapshot && a.generation == b.generation && a.host == b.host && a.time == b.time
}

/// Whether HEAD still names the version this command read: the same object, or a prune wrote it again meanwhile, with
/// another index list. (For a command that commits nothing: one that publishes looks at the list too, `publish_head`)
fn head_is(op: &opendal::Operator, read: &HeadRef) -> Result<bool> {
    let meta = rt().block_on(reread(0, || op.stat("HEAD")));
    match meta {
        Ok(m) if read.etag.is_some() && m.etag() == read.etag.as_deref() => Ok(true),
        Err(e) if e.kind() != opendal::ErrorKind::NotFound => Err(said!(e, "HEAD: {e}")),
        _ => Ok(match (read_head_inner(op)?.head, &read.head) {
            (Some(now), Some(then)) => same_version(&now, then),
            (now, then) => now.is_none() && then.is_none(),
        }),
    }
}

/// The newest HEAD this process saw (read, or moved to): what its records in `bases/` say of HEAD (#1272).
static HEAD_SEEN: std::sync::Mutex<Option<(u64, String)>> = std::sync::Mutex::new(None);

fn saw_head(h: &Head) {
    let mut seen = HEAD_SEEN.lock().unwrap_or_else(|e| e.into_inner());
    if seen.as_ref().is_none_or(|(g, _)| *g < h.generation) {
        *seen = Some((h.generation, h.snapshot.clone()));
    }
}

/// Ok(false): someone moved HEAD first (412).
fn cas_head(op: &opendal::Operator, new: &Head, etag: Option<&str>) -> Result<bool> {
    progress::phase("commit");
    writable()?;
    if new.generation >= HEAD_GENERATIONS {
        bail!("HEAD's generation can't go higher than {}: nothing was written", new.generation);
    }
    let body = serde_json::to_vec(new)?;
    HEAD_WRITE.store(NOT_SENT, std::sync::atomic::Ordering::SeqCst);
    rt().block_on(async {
        let w = op.write_with("HEAD", body);
        test_step("move HEAD");
        let r = match etag {
            Some(e) => w.if_match(e).await,
            None => w.if_not_exists(true).await,
        };
        test_step("HEAD moved");
        match r {
            Ok(_) => {
                saw_head(new);
                Ok(true)
            }
            Err(e) if e.kind() == opendal::ErrorKind::ConditionNotMatch => Ok(false),
            Err(e) if may_be_written(HEAD_WRITE.load(std::sync::atomic::Ordering::SeqCst)) => {
                Err(HeadUnknown { text: format!("HEAD write: {e}"), by: refusal::Cause::by(&e) }.into())
            },
            Err(e) => Err(said!(e, "HEAD write: {e}")),
        }
    })
}

// ---------- local state: which HEAD each folder last matched ----------

/// Create directory `d` and any missing parents for this user alone (0700 on unix, whatever the umask): the state
/// directory holds the local index, which is refused when others can write to it (#823). An existing `d` that group
/// or others can write to is made 0700 (chmod succeeds only for its owner; one owned by someone else stays as it is,
/// and the index still refuses it).
fn private_dir(d: &Path) -> Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
    b.create(d).at("can't create", d)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(md) = std::fs::symlink_metadata(d) {
            if md.is_dir() && md.permissions().mode() & 0o022 != 0 {
                let _ = std::fs::set_permissions(d, std::fs::Permissions::from_mode(0o700));
            }
        }
    }
    Ok(())
}

/// The home directory this user's local state lives under ($HOME). Unit tests use a private one of their own, so they
/// never read or write the real state.
#[cfg(not(test))]
fn home_dir() -> String {
    std::env::var("HOME").unwrap_or_else(|_| ".".into())
}
#[cfg(test)]
fn home_dir() -> String {
    static TEST_HOME: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    TEST_HOME.get_or_init(|| {
        let d = std::env::temp_dir().join(format!("sbcloud-unit-home-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).expect("a test home");
        d.to_string_lossy().into_owned()
    }).clone()
}

fn state_path(c: &Conf) -> PathBuf {
    let home = home_dir();
    Path::new(&home).join(".sb-cloud").join(format!("{}.json", c.name))
}

/// Per folder: the HEAD it last matched, and, when it got there by a pull, when that restore returned (the fork's
/// `restored_before`: files the restore wrote match their parent node without their new ctime and inode).
#[derive(Serialize, Deserialize, Clone, Default)]
struct FolderState {
    base: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    restored_before: Option<String>,
    /// This folder's random id in the volume's base registry (bases/<id>.json on R2).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    client: String,
    /// The state format: [`STATE_VERSION`] for a state this CLI wrote, 0 (absent) for an older one. A
    /// `restored_before` in an older state may come from a fast pull of a CLI before #786, so it is never trusted
    /// (#804): the next backup reads every file once.
    #[serde(default)]
    state_version: u32,
    /// The volume path this folder was pulled from, when it was a sub-path (`pull foo/blah --to X`): X holds only that
    /// subtree, so a push, sync or status treating X as the whole volume would drop everything outside it from HEAD
    /// (#899). Such a folder is refused by those commands (`whole_folder`) and records no base ([`NO_BASE`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prefix: Option<String>,
    /// For a sub-path folder: the snapshot whose `/<prefix>` subtree the folder last matched, set when a sub-path pull
    /// finishes and by each push or sync of the folder (#899 part 2). The folder pushes as that subtree only: a push
    /// is stale when HEAD's subtree differs from this snapshot's, whatever changed elsewhere in the volume. None
    /// (a pull that didn't finish, or an older CLI's state): push, sync and status refuse, as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    prefix_base: Option<String>,
    /// When the last push that found the folder equal to `base`'s snapshot began its backup. That push read every file whose
    /// mtime was too close to the snapshot's own backup to trust, so from then on only a later mtime is
    /// (see `backup_at_in`): otherwise such a file, never committed again, would be read by every push that changes nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unchanged_at: Option<String>,
    /// A folder of the whole volume that a pull is changing, or was when it stopped ([`put_aside`]): it matches no version, so for
    /// every command it is as one never synced ([`load_state_checked`] leaves it out), but its files are still a synced folder's
    /// for [`not_anothers`]. An older version finds no base in the entry.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    aside: bool,
    /// When this entry was written, in ns: no two are alike, though the folder came back to the version it had ([`Publishing`]). An
    /// older version leaves it out, so what that one wrote is told apart too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stamp: Option<i64>,
    /// Which folder this entry is of ([`DirId`]). None, as in an older version's entry: it isn't known, so it is of none that is there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    folder: Option<DirId>,
    /// The folder's tag couldn't be renewed for this entry, so it is that of an earlier one: an older copy of the folder, from between the
    /// two, has it too. A push goes by this entry all the same; whatever could take files for deleted from HEAD's side, a sync, doesn't.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    old_tag: bool,
    /// Why the command that wrote this entry, which ended well, gave the folder no tag: the entry has no version then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    untagged: Option<Untagged>,
    /// The other disks that were below the folder ([`places`]). None, as in an older version's entry: that isn't known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    other_disks: Option<Vec<places::Place>>,
    /// Those of an entry that isn't gone by ([`not_by`]): what is on one that isn't there wasn't deleted in the other folder either.
    #[serde(skip)]
    was_disks: Option<Vec<places::Place>>,
    /// For this command only ([`settle`]): why the entry's version doesn't count.
    #[serde(skip)]
    not: Option<NotBy>,
}

/// Why a folder's entry isn't gone by, though it has a version.
#[derive(Clone, Copy, Debug, PartialEq)]
enum NotBy {
    /// The folder that is there isn't the one of the entry
    Another,
    /// [`FolderState::old_tag`]
    OldTag,
}

/// How many entries of a version lack something that it says of them where it was restored: it couldn't be set there, and the pull went
/// on. One entry counts at most once in each number. `not_set` in --json, with all three, 0 too; without it nothing is known.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
struct NotSet {
    /// The permissions: the mode, or an access control list, by which others may be allowed more
    modes: u64,
    times: u64,
    /// Other extended attributes
    attributes: u64,
}

impl std::ops::AddAssign for NotSet {
    fn add_assign(&mut self, other: Self) {
        self.modes += other.modes;
        self.times += other.times;
        self.attributes += other.attributes;
    }
}

/// What the restore into `dest` couldn't set, with `own` for the folder itself, in words and in `out`; and the devices it left out.
fn say_not_set(dest: &LocalDestination, own: NotSet, out: &mut Out) {
    let of = dest.not_set();
    let mut all = NotSet { modes: of.modes, times: of.times, attributes: of.attributes };
    all += own;
    let some: Vec<String> = [(all.modes, "permissions"), (all.times, "times"), (all.attributes, "extended attributes")].into_iter()
        .filter(|(n, _)| *n > 0).map(|(n, what)| format!("{n} without the {what}")).collect();
    if !some.is_empty() {
        say_err(&format!("sb-cloud: warning: not all that the version says of its files and folders could be set here: {} that it gives them. \
            The next push of the folder stores them as they are now{}", some.join(", "),
            if all.modes > 0 && !of.any_mode_changed { ". No permissions could be changed at all: some filesystems keep none (exFAT, say)" } else { "" }));
    }
    let devices = dest.left_out();
    if !devices.is_empty() {
        let shown: Vec<String> = devices.iter().take(5).map(|p| plain_path(&p.to_string_lossy())).collect();
        say_err(&format!("sb-cloud: warning: this command may not make device files, so {} left out: {}{}. The next push of the folder \
            takes them for deleted", if devices.len() == 1 { "one was".into() } else { format!("{} were", devices.len()) }, shown.join(", "),
            if devices.len() > shown.len() { ", ..." } else { "" }));
    }
    out.put("not_set", all);
    if !devices.is_empty() {
        out.put("devices_left_out", devices.len());
    }
}

/// An extended attribute is larger than its filesystem allows an entry: `attribute-too-large` in --json. (The system says "no space" of it.)
#[derive(Debug)]
struct AttributeTooLarge(String);

impl std::fmt::Display for AttributeTooLarge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for AttributeTooLarge {}

/// Whether the system says that something can't be set by this user, or on this filesystem, rather than that the disk fails.
#[cfg(unix)]
fn not_here(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::EPERM | libc::EACCES | libc::EINVAL | libc::ENOTSUP | libc::ENOSYS))
}

/// The library's error in making a plan's changes in `dest`: in its words, after `what`, but for an attribute that is too large.
fn restore_error(dest: &Destination, what: &str, e: Box<rustic_core::RusticError>) -> anyhow::Error {
    match e.context_value("too_large_attribute") {
        Some(name) => AttributeTooLarge(format!("the extended attribute {name} of {} is too large for the filesystem here, though there is room \
            on it: the restore stopped there. Pull into a folder on another filesystem", e.context_value("path").unwrap_or("an entry"))).into(),
        None if refusal::disk_failed(&e) => dest.said(what, e).context(NotOnDisk(dest.place().to_path_buf())),
        None => dest.said(what, e),
    }
}

/// The folder state format written by this CLI (see [`FolderState::state_version`]).
const STATE_VERSION: u32 = 2;

fn load_state(c: &Conf) -> BTreeMap<String, FolderState> {
    load_state_checked(c).unwrap_or_default()
}

/// The volume's folder states. A missing file is no state; a file that can't be read or parsed, or holds an entry
/// that doesn't parse, is an error: a reader that took it for empty would miss a sub-path folder's mark (#913 Codex
/// item 5), and a writer would drop every other folder's state.
fn load_state_checked(c: &Conf) -> Result<BTreeMap<String, FolderState>> {
    let mut states = load_state_at(&state_path(c))?;
    states.retain(|_, f| !f.aside);
    // (what the note of a push says that was stopped, or found no room, before it was recorded: see `settle`)
    states.extend(SETTLED.lock().unwrap_or_else(|e| e.into_inner()).clone());
    Ok(states)
}

/// (Only a state that isn't there is none: a link that leads nowhere is one that can't be read, and one that isn't a file isn't
/// opened, since that could wait for ever)
fn load_state_at(p: &Path) -> Result<BTreeMap<String, FolderState>> {
    if std::fs::metadata(p).is_ok_and(|m| !m.is_file()) {
        bail!("the folder state {} isn't a regular file", p.display());
    }
    let b = match std::fs::read(p) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && std::fs::symlink_metadata(p).is_err() => return Ok(BTreeMap::new()),
        Err(e) => return Err(told_at(p, format!("can't read the folder state {}: {e}", p.display()), &e)),
    };
    let v: BTreeMap<String, serde_json::Value> =
        serde_json::from_slice(&b).with_context(|| format!("the folder state {} is damaged; fix or remove it", p.display()))?;
    v.into_iter()
        .map(|(k, v)| match v {
            serde_json::Value::String(base) => Ok((k, FolderState { base, state_version: 0, ..Default::default() })),
            other => serde_json::from_value(other).map(|f| (k.clone(), f))
                .with_context(|| format!("the folder state {} has a damaged entry for {k}; fix or remove it", p.display())),
        })
        .collect()
}

fn folder_state(c: &Conf, dir: &Path) -> Option<FolderState> {
    load_state(c).get(&dir.to_string_lossy().to_string()).cloned()
}

/// Whether a folder state is a sub-path folder's: its prefix, or its sentinel base alone, as an older CLI leaves it
/// when it rewrites the state without the field it doesn't know (#913 Codex item 2).
fn is_partial(f: &FolderState) -> bool {
    f.prefix.is_some() || f.base == NO_BASE
}

/// The files in the state directory that a volume has under `ending`: each with the volume's name, for one that [`conf`] gives, and its
/// path. And what couldn't be listed.
fn state_files(c: &Conf, ending: &str) -> (Vec<(String, PathBuf)>, Option<anyhow::Error>) {
    let own = state_path(c);
    let (mut all, mut unread) = (vec![], None);
    let Some(d) = own.parent().filter(|d| d.exists()) else { return (all, unread) };
    let unlisted = |e| told_at(d, format!("can't list the folder states in {}: {e}", d.display()), &e);
    let entries = match std::fs::read_dir(d) {
        Ok(entries) => entries,
        Err(e) => return (all, Some(unlisted(e))),
    };
    for e in entries {
        match e {
            Ok(e) => if let Some(name) = e.path().file_name().and_then(|n| n.to_str()).and_then(|n| n.strip_suffix(ending)).filter(|n| {
                let n = n.strip_prefix("v.").unwrap_or(n);
                // (a note's name, and a mark's, has the folder's id too)
                !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' && ending != ".json")
            }) {
                all.push((name.to_string(), e.path()));
            },
            Err(e) => unread = unread.or_else(|| Some(unlisted(e))),
        }
    }
    (all, unread)
}

/// The folders synced with the other volumes, by path, each with that volume's name. And the first state that can't be read, by its name
/// (or that they can't be listed): which folders it has isn't known.
fn others_folders(c: &Conf) -> (BTreeMap<String, String>, Option<anyhow::Error>) {
    let (files, unread) = state_files(c, ".json");
    let mut unread = unread.map(|e| e.context("--delete is refused; nothing was changed"));
    let mut all = BTreeMap::new();
    for (name, p) in files.into_iter().filter(|(_, p)| *p != state_path(c)) {
        match load_state_at(&p) {
            Ok(states) => all.extend(states.into_keys().map(|k| (k, name.clone()))),
            Err(e) => unread = unread.or_else(|| Some(e.context(format!("which folders are synced with the volume {name} isn't known, so --delete is refused; \
                                                                        nothing was changed. (Without that file no folder counts as synced with it)")))),
        }
    }
    (all, unread)
}

/// What the other volumes' states have for the folder `dir`, by their names, as it is there ([`Publishing`]).
fn others_entries(c: &Conf, dir: &Path) -> Result<BTreeMap<String, serde_json::Value>> {
    let (files, unread) = state_files(c, ".json");
    unread.map_or(Ok(()), Err)?;
    let mut all = BTreeMap::new();
    for (name, p) in files.into_iter().filter(|(_, p)| *p != state_path(c)) {
        // (it says of a damaged one what to do)
        load_state_at(&p)?;
        let read = || -> Result<Option<serde_json::Value>> {
            let mut st: BTreeMap<String, serde_json::Value> = match std::fs::read(&p) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                b => serde_json::from_slice(&b?)?,
            };
            Ok(st.remove(&*dir.to_string_lossy()))
        };
        if let Some(e) = read().with_context(|| p.display().to_string())? {
            all.insert(name, e);
        }
    }
    Ok(all)
}

/// The folders that are noted as about to be published ([`Publishing`]), whatever came of it: with the volume's name, and what its record
/// is then. The first push of one has no entry yet, and its files are a synced folder's all the same for [`not_anothers`]. `dir`'s own
/// note for this volume is left out when it says nothing ([`settle`] speaks of that).
fn noted_folders(c: &Conf, dir: &Path) -> (Vec<(String, Publishing)>, Option<anyhow::Error>) {
    let (files, unread) = state_files(c, NOTE);
    let mut unread = unread.map(|e| e.context("--delete is refused; nothing was changed"));
    let mut all = vec![];
    for (name, p) in files {
        let name = name.rsplit_once('.').map_or(name.as_str(), |(volume, _)| volume).to_string();
        match read_note(&p) {
            Ok(Some(n)) if p != note_path(c, dir) || which(dir).ok() == Some(n.is) => all.push((name, n)),
            Err(_) if p == note_path(c, dir) => {}
            Ok(_) => {}
            Err(e) => unread = unread.or_else(|| Some(said!(e, "which folder of the volume {name} was being pushed isn't known, since {} {e}, so --delete is refused; \
                                                               nothing was changed. A sync of that folder settles it. (Without that file, a folder whose first push was stopped doesn't count as synced)", p.display()))),
        }
    }
    (all, unread)
}

/// Refuses a --delete in `dir` where that would reach a folder that is marked ([`Mark`]), for any volume: `dir` itself, one in it, or one that it
/// lies in. Such a folder has no record, or an older one, and files that may be nowhere else. Its path counts, whatever stands there now, and
/// the folder itself, wherever it is by now: only when one isn't at its path any more are the folders in `dir` looked at for it. `dir`'s own mark
/// of this volume is the pull's to look at ([`trusted`]), but for that: the folder may be another one now, and the marked one in it, or above it.
fn not_marked_ones(c: &Conf, dir: &Path) -> Result<()> {
    let (files, unread) = state_files(c, MARK);
    unread.map_or(Ok(()), |e| Err(e.context("--delete is refused; nothing was changed")))?;
    let above = std::cell::OnceCell::new();
    let mut moved = vec![];
    let refuse = |at: &Path, volume: &str, then: &str| Err(anyhow!("{} was synced with the volume {volume}, and its disk didn't say that it has the files: with --delete in {}, \
        files there that were never pushed could go, and they may be nowhere else; nothing was changed. Pull into a new folder.{then}", at.display(), dir.display()));
    for (name, p) in files {
        let own = p == mark_path(c, dir);
        let volume = name.rsplit_once('.').map_or(name.as_str(), |(volume, _)| volume);
        let mark = match read_noted::<Mark>(&p) {
            Ok(None) => continue,
            Ok(Some(mark)) => mark,
            Err(_) if own => continue,
            Err(e) => return Err(said!(e, "the disk of a folder of the volume {volume} didn't say that it has the files, and which folder that is can't be told, since {} {e}. So --delete is \
                refused; nothing was changed. (Pull into a new folder without --delete; or, if that folder is gone for good, delete that one file)", p.display())),
        };
        let its = Path::new(&mark.dir);
        let there = !matches!(std::fs::symlink_metadata(its), Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory));
        let there_now = which(its).ok();
        if there && !own && (its.starts_with(dir) || dir.starts_with(its)) {
            return refuse(its, volume, &Some(()).filter(|()| mark.is.is_some() && there_now != mark.is).map(|()| format!(" Another folder is at that path now: a pull into \
                it without --delete, or a sync of it, with the volume {volume} takes this away; or, if the folder that was there is gone for good, delete the file {}",
                p.display())).unwrap_or_default());
        }
        if mark.is.is_some() && there_now != mark.is {
            let above: &Vec<_> = above.get_or_init(|| dir.ancestors().map(|p| (p, which(p).ok())).collect());
            if let Some((at, _)) = above.iter().find(|(_, is)| *is == mark.is) {
                return refuse(at, volume, "");
            }
            moved.push((mark.is, volume.to_string()));
        }
    }
    let mut left = if moved.is_empty() { vec![] } else { vec![dir.to_path_buf()] };
    while let Some(d) = left.pop() {
        let unlisted = |e: std::io::Error| told_at(&d, format!("a folder that --delete mustn't reach was moved, and {} can't be looked at for it ({e}); nothing was changed. Pull into a new folder", d.display()), &e);
        for e in std::fs::read_dir(&d).map_err(unlisted)? {
            let e = e.map_err(unlisted)?;
            if e.file_type().map_err(unlisted)?.is_dir() {
                let is = stat_which(None, &e.path(), false).ok();
                if let Some((_, volume)) = moved.iter().find(|(m, _)| *m == is) {
                    return refuse(&e.path(), volume, "");
                }
                left.push(e.path());
            }
        }
    }
    Ok(())
}

/// Refuses a pull of /`rel` with --delete into `dir` (its canonical path, with files in it) when `dir` is synced with something else, or
/// lies in a synced folder where that has something else: it would become /`rel`'s copy, and all else in it go, files that were
/// never pushed too. What a folder is synced with counts, not whether its base is known. The nearest synced folder decides, another
/// volume's too; one synced with both volumes goes by this one. Not refused: the whole volume into a path's own folder, which is
/// how that becomes a whole one. And refuses it when a synced folder with files lies in `dir`, since those would go too, unless
/// `dir` is synced and has at that place just what that one is synced with. A `sync`, which has found `dir` as it was pushed or
/// pulled, looks at this volume's folders at or above it only; a `plan` is made with damaged states too, and gets the error of
/// one. With `was`, `dir`'s own entry counts as that: a pull changes it before it writes.
fn not_anothers(c: &Conf, dir: &Path, rel: &str, plan: bool, sync: bool, was: Option<&Option<FolderState>>) -> Result<Option<anyhow::Error>> {
    let (mut states, own_unread) = match load_state_at(&state_path(c)) {
        Err(e) if plan => (BTreeMap::new(), Some(e)),
        states => (states?, None),
    };
    if let Some(was) = was {
        let key = dir.to_string_lossy().into_owned();
        match was {
            Some(f) => drop(states.insert(key, f.clone())),
            None => states.retain(|k, f| *k != key || f.aside),
        }
    }
    let (mut others, mut unread) = if sync { (BTreeMap::new(), None) } else { others_folders(c) };
    if !sync {
        not_marked_ones(c, dir)?;
        let (noted, e) = noted_folders(c, dir);
        unread = unread.or(e);
        let own = state_path(c).file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        for (volume, n) in noted {
            if volume == own {
                states.entry(n.dir).or_insert(n.then);
            } else {
                others.entry(n.dir).or_insert(volume);
            }
        }
    }
    // (a path's --delete into a folder whose own note says nothing any more: a first push of it, say, that was stopped, and it has no entry.
    //  All that it has besides would go)
    if let (false, true, None, Err(e)) = (sync, !rel.is_empty(), states.get(&*dir.to_string_lossy()), read_note(&note_path(c, dir))) {
        unread = unread.or_else(|| Some(said!(e, "what an earlier push of {} noted ({}) {e}, so what the folder was synced with isn't known, and \
            --delete is refused; nothing was changed. Pull into a new folder", dir.display(), note_path(c, dir).display())));
    }
    let unread = if plan { own_unread.or(unread) } else { unread.map_or(Ok(None), Err)? };
    // (None: a path's folder whose entry doesn't say which, as an older version leaves it: none is its own then)
    let synced = |f: &FolderState| match f.prefix.as_deref().filter(|p| !p.is_empty()) {
        Some(p) => Some(p.to_string()),
        None => Some(String::new()).filter(|_| !is_partial(f)),
    };
    let name = |p: &str| if p.is_empty() { "the whole volume".to_string() } else { format!("/{p}") };
    let holder = dir.ancestors().find_map(|p| {
        let k = p.to_string_lossy();
        states.get(&*k).map(|f| Ok(synced(f))).or_else(|| others.get(&*k).map(Err)).map(|s| (p, s))
    });
    // (by components, joined with `/` as the volume names paths)
    let join = |prefix: &str, p: &Path| Some(prefix.to_string()).filter(|p| !p.is_empty()).into_iter()
        .chain(p.iter().map(|n| n.to_string_lossy().into_owned())).collect::<Vec<_>>().join("/");
    let (at, prefix, own) = match &holder {
        Some((at, Ok(None))) if rel.is_empty() && *at == dir => (*at, "", String::new()),
        Some((at, Ok(None))) => bail!("{} is synced with a path of the volume, and its entry doesn't say which (an older sb-cloud wrote it): with --delete, pulling \
                                       {} into {} could remove files that were never pushed too; nothing was changed. Pull it into a new folder", at.display(), name(rel), dir.display()),
        Some((at, Ok(Some(prefix)))) => (*at, prefix.as_str(), join(prefix, dir.strip_prefix(at).unwrap_or(Path::new("")))),
        Some((at, Err(v))) => bail!("{} is synced with the volume {v}: with --delete, pulling {} of another volume into {} would remove everything else in it, \
                                     files that were never pushed too; nothing was changed. Pull it into a new folder", at.display(), name(rel), dir.display()),
        None => (dir, "", rel.to_string()),
    };
    if own == rel || (rel.is_empty() && at == dir) {
        // (a path that isn't UTF-8 can't be looked up: its entry counts as a folder with files. A link on the way isn't followed by
        //  a pull, so what it leads to stays)
        let base = PathBuf::from(dir.to_string_lossy().into_owned());
        let files = |p: &Path| match std::fs::canonicalize(p) {
            Ok(p) => p.starts_with(dir) && p.is_dir() && !is_empty(&p),
            Err(e) => !matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory),
        };
        let lost = states.keys().chain(others.keys()).filter(|_| !sync).find(|k| {
            let Ok(inside) = Path::new(k).strip_prefix(&base) else { return false };
            let its_own = matches!(holder, Some((_, Ok(Some(_))))) && own == rel && !others.contains_key(*k) && states.get(*k).and_then(synced).is_some_and(|p| p == join(rel, inside));
            !inside.as_os_str().is_empty() && !its_own && (k.contains('\u{FFFD}') || files(Path::new(k)))
        });
        if let Some(lost) = lost {
            let of = others.get(lost).map(|v| format!(" (with the volume {v})")).unwrap_or_default();
            bail!("{lost} is a synced folder{of} and lies in {}: with --delete, pulling {} there would remove files in it, files that were never pushed too; \
                   nothing was changed. Pull it into a new folder", dir.display(), name(rel));
        }
        return Ok(unread);
    }
    // (where /rel has its place in that folder, if it has one there)
    let place = if prefix.is_empty() { Some(rel) } else { rel.strip_prefix(prefix).and_then(|r| r.strip_prefix('/')) }.filter(|r| !r.is_empty())
        .map(|r| format!(", or to its own place ({})", at.join(r).display())).unwrap_or_default();
    bail!("{d} is synced with {}: with --delete, pulling {} into it would remove everything else in it, files that were never pushed too; \
           nothing was changed. Pull it into a new folder{place}. (Without --delete, files of the same names are overwritten, and the folder is synced with {} only \
           from then on: the next sync pushes its other files there)",
        name(&own), name(rel), name(rel), d = dir.display());
}

/// Refuse a folder pulled from a sub-path (#899): push, sync and status take a folder for the whole volume, so a push
/// of one (even `--force` or `--keep-both`) would make HEAD just that subtree, at the root. A state that can't be
/// read refuses too: it can't show the folder isn't one.
fn whole_folder(c: &Conf, dir: &Path) -> Result<()> {
    if let Some(f) = load_state_checked(c)?.get(&dir.to_string_lossy().to_string()).filter(|f| is_partial(f)) {
        let p = f.prefix.as_deref().map(|p| format!("/{p}")).unwrap_or_else(|| "a sub-path".into());
        bail!(
            "{} holds only {p} of the volume (it was pulled from that sub-path), so it can't be pushed, synced or \
             compared as the whole volume: that would drop everything outside {p} from HEAD. Pull the whole volume \
             into a folder (`{}`) and work in that part of DIR instead.",
            dir.display(), pull_cmd(None, "DIR")
        );
    }
    Ok(())
}

/// The base a folder pulled from a sub-path records (#899): not an id, nor a prefix of one (never hex), since a
/// snapshot id is matched by prefix and an empty one would match a volume's only snapshot.
const NO_BASE: &str = "none: pulled from a sub-path";

/// A whole folder's base: None when it has none (never pulled, or recorded with none: an empty base is never an id,
/// whose prefix match would name every snapshot).
fn base_of(c: &Conf, dir: &Path) -> Option<String> {
    folder_state(c, dir).filter(|f| !is_partial(f)).map(|f| f.base).filter(|b| !b.is_empty())
}

#[cfg(test)]
fn set_base(c: &Conf, dir: &Path, snap: &str) -> Result<()> {
    set_state(c, dir, FolderState { base: snap.to_string(), ..Default::default() })
}

/// An exclusive lock on the volume's folder state (`<volume>.lock` beside it), held while it is read, changed and
/// written back, so two commands updating different folders at once can't drop each other's change (#913 Codex
/// item 1: a whole pull elsewhere erased a sub-path folder's new mark). Released when the file is dropped.
#[cfg(unix)]
fn state_lock(p: &Path) -> Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    let l = p.with_extension("lock");
    let f = std::fs::OpenOptions::new().read(true).write(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW)
        .open(&l).at("can't open the folder state lock", &l)?;
    use std::os::fd::AsRawFd;
    // SAFETY: flock on a descriptor this function owns.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).at("can't lock the folder state", &l).map_err(Into::into);
    }
    Ok(f)
}
#[cfg(not(unix))]
fn state_lock(_: &Path) -> Result<()> {
    Ok(())
}

/// One command's exclusive hold on a folder (pull, push, sync, merge), for as long as it works on it: a second
/// command on the same folder refuses at once instead of racing the first. A whole pull and a sub-path pull into one
/// folder at once let the one that finished last save its state over the other's, so a sub-path folder could come
/// out recorded as whole (#913 Codex round 2). The lock is `~/.sb-cloud/locks/<hash of the folder's path>.lock`
/// (flock, released when the process ends, even killed). Re-entrant within the process (sync pulls and pushes).
struct FolderLock {
    #[allow(dead_code)]
    file: Option<std::fs::File>,
    dir: PathBuf,
}

static HELD_FOLDERS: std::sync::Mutex<std::collections::BTreeSet<PathBuf>> = std::sync::Mutex::new(std::collections::BTreeSet::new());

impl Drop for FolderLock {
    fn drop(&mut self) {
        if self.file.is_some() {
            if let Ok(mut h) = HELD_FOLDERS.lock() {
                h.remove(&self.dir);
            }
        }
    }
}

/// The name of `dir`'s files among this machine's records of a volume: no path, so none is shown by a listing.
fn folder_id(dir: &Path) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(dir.as_os_str().as_encoded_bytes()).iter().take(16).map(|b| format!("{b:02x}")).collect()
}

#[cfg(unix)]
fn lock_folder(c: &Conf, dir: &Path) -> Result<FolderLock> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let mut held = HELD_FOLDERS.lock().map_err(|_| anyhow!("folder lock table poisoned"))?;
    if held.contains(dir) {
        return Ok(FolderLock { file: None, dir: dir.to_path_buf() });
    }
    let d = state_path(c).parent().map(|p| p.join("locks")).unwrap_or_else(|| PathBuf::from("locks"));
    private_dir(&d)?;
    let l = d.join(format!("{}.lock", folder_id(dir)));
    let mut f = std::fs::OpenOptions::new().read(true).write(true).create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW)
        .open(&l).at("can't open the folder lock", &l)?;
    // SAFETY: flock on a descriptor this function owns.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let e = std::io::Error::last_os_error();
        if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
            let who = std::fs::read_to_string(&l).ok().map(|p| p.trim().to_string()).filter(|p| !p.is_empty());
            return Err(Busy(format!("another sb-cloud command{} is working on {}; wait for it to finish, then run this again",
                who.map(|p| format!(" (process {p})")).unwrap_or_default(), dir.display())).into());
        }
        return Err(e).at("can't lock", &l).map_err(Into::into);
    }
    // (written over, at a length that no older one had: ext4 has a file that was emptied and written again on the disk before its last close
    //  returns, and that can be the end of this command)
    let _ = write!(f, "{:<10}", std::process::id());
    held.insert(dir.to_path_buf());
    Ok(FolderLock { file: Some(f), dir: dir.to_path_buf() })
}
#[cfg(not(unix))]
fn lock_folder(_: &Conf, dir: &Path) -> Result<FolderLock> {
    Ok(FolderLock { file: None, dir: dir.to_path_buf() })
}

/// The file `~/.sb-cloud/locks/<hash of the folder's path>.<kind>` (see [`mark`]).
fn mark_file(c: &Conf, dir: &Path, kind: &str) -> PathBuf {
    state_path(c).with_file_name("locks").join(format!("{}.{kind}", folder_id(dir)))
}

/// Says, as long as the result lives, that this command writes into `dir` (`pull`), or removes files there (`delete`): for one that
/// works on another folder, in this one or that this one is in, of any volume. The file `l` has the folder's path. (A lock, gone
/// with the process, even killed)
#[cfg(unix)]
fn mark(l: &Path, dir: &Path) -> Result<Option<std::fs::File>> {
    use std::io::{Read, Seek, Write};
    use std::os::fd::AsRawFd;
    use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
    let mut f = std::fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).mode(0o600).custom_flags(libc::O_NOFOLLOW)
        .open(l).at("can't open", l)?;
    // (no other pull has it, since the folder is locked: at most one that looks, for a moment)
    // SAFETY: flock on a descriptor this function owns.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX) } != 0 {
        return Err(std::io::Error::last_os_error()).at("can't lock", l).map_err(Into::into);
    }
    let (mut had, path) = (vec![], dir.as_os_str().as_bytes());
    (|| {
        f.read_to_end(&mut had)?;
        if had != path {
            f.rewind()?;
            f.write_all(path)?;
            // (never emptied: see `lock_folder`)
            f.set_len(path.len() as u64)?;
        }
        Ok(())
    })().map_err(|e: std::io::Error| told_at(l, format!("can't write {}: {e}", l.display()), &e))?;
    Ok(Some(f))
}
#[cfg(not(unix))]
fn mark(_: &Path, _: &Path) -> Result<Option<std::fs::File>> {
    Ok(None)
}

/// Whether a command says so of `dir` ([`mark`]). One that can't be looked at is an error.
#[cfg(unix)]
fn is_marked(c: &Conf, dir: &Path, kind: &str) -> Result<bool> {
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    let l = mark_file(c, dir, kind);
    let f = match std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(&l) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(e).at("can't open", &l).map_err(Into::into),
    };
    // SAFETY: flock on a descriptor this function owns.
    if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) } == 0 {
        return Ok(false);
    }
    let e = std::io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EWOULDBLOCK) { Ok(true) } else { Err(e).at("can't lock", &l).map_err(Into::into) }
}
#[cfg(not(unix))]
fn is_marked(_: &Conf, _: &Path, _: &str) -> Result<bool> {
    Ok(false)
}

/// Refuses a pull into `dir` while another one removes files in a folder that `dir` is in: what this one writes could go too.
fn none_deleting_above(c: &Conf, dir: &Path) -> Result<()> {
    for above in dir.ancestors().skip(1) {
        if is_marked(c, above, "delete")? {
            return Err(Busy(format!("another sb-cloud command is making {} equal to a version and removes the other files in it, so what is pulled into {} now \
                                     could go too; nothing there was changed. Wait for it to finish, then run this again", above.display(), dir.display())).into());
        }
    }
    Ok(())
}

/// Refuses a command that removes files in `dir` while another one writes into a folder in it, of any volume. (One whose mark hasn't
/// its path yet looks after this one has marked, and is refused itself)
#[cfg(unix)]
fn none_writing_in(c: &Conf, dir: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStringExt;
    let locks = state_path(c).with_file_name("locks");
    for e in std::fs::read_dir(&locks).at("can't read", &locks)? {
        let l = e.at("can't read", &locks)?.path();
        if l.extension().is_none_or(|x| x != "pull") {
            continue;
        }
        let p = PathBuf::from(std::ffi::OsString::from_vec(std::fs::read(&l).at("can't read", &l)?));
        if p != dir && p.starts_with(dir) && is_marked(c, &p, "pull")? {
            return Err(Busy(format!("another sb-cloud command is pulling into {}, which lies in {}, and this one would remove what it writes there; \
                                     nothing there was changed. Wait for it to finish, then run this again", p.display(), dir.display())).into());
        }
    }
    Ok(())
}
#[cfg(not(unix))]
fn none_writing_in(_: &Conf, _: &Path) -> Result<()> {
    Ok(())
}

/// A folder that another command has locked ([`lock_folder`]).
#[derive(Debug)]
struct Busy(String);

impl std::fmt::Display for Busy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Busy {}

/// Records the folder's new base locally, and in the volume's base registry: `bases/<client>.json` = {base, host,
/// time, head}.  Retention (slice 3) must keep every registered base (of folders seen recently), since a three-way merge
/// needs it; a folder whose base is gone falls back to a two-way merge, where every difference is a conflict.  The
/// registry holds no local paths.
fn set_state(c: &Conf, dir: &Path, f: FolderState) -> Result<()> {
    set_state_of(c, dir, None, f)
}

/// What became of the last record of a folder that couldn't say which version it has: its registration in the volume isn't certain, so
/// nothing may keep that version for it.
#[derive(Clone, Debug, PartialEq)]
enum Unbased {
    /// A note says it ([`Publishing`]), and the next command here records it
    Noted,
    /// Nothing says it (the class for `no_base` in --json, and why)
    Lost(&'static str, String),
}

static UNBASED: std::sync::Mutex<Option<Unbased>> = std::sync::Mutex::new(None);

/// Why a base isn't recorded. What can pass is no word on the version: the next command can still record it. A removed one is gone for good.
#[derive(Clone, Debug, PartialEq)]
enum NoBase {
    Passing(&'static str),
    Removed(&'static str),
    /// The folder can't be told from another one ([`DirId`])
    Untagged(Untagged),
}

/// Whether it is said already that the folder `dir`, whose entry is `was`, has the version of `f`: by the note from before a push moved
/// HEAD, which would say nothing any more with another entry or of another folder, or by the entry, when the push found nothing new.
fn says_so(c: &Conf, dir: &Path, here: Option<&MadeDir>, was: Option<&serde_json::Value>, f: &FolderState) -> bool {
    let is = here.map_or_else(|| which(dir), |here| stat_which(here.held.as_deref(), &here.path, true)).ok();
    let same = |o: &FolderState| (&o.base, &o.prefix, &o.prefix_base) == (&f.base, &f.prefix, &f.prefix_base);
    matches!(read_note(&note_path(c, dir)), Ok(Some(n)) if n.dir == dir.to_string_lossy() && Some(n.is) == is && n.was.as_ref() == was && same(&n.then))
        || folder_state(c, dir).is_some_and(|o| same(&o))
}

/// Notes that the folder `here` has the version of `then`, for a push that found nothing new there, but another version in the folder's
/// entry. It is HEAD, or was when this command read it.
fn note_head(c: &Conf, here: &MadeDir, then: &FolderState) -> bool {
    let id = if is_partial(then) { then.prefix_base.as_deref() } else { Some(&*then.base) };
    let seen = HEAD_SEEN.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let Some((generation, id)) = seen.filter(|(_, snap)| Some(&**snap) == id) else { return false };
    note_and_tag(c, here, &id, generation, then.clone(), &note_path(c, &here.path)).is_ok()
}

/// Says that a folder's base isn't recorded, and why; the last word on it goes into --json ([`Out::put_last`]).
fn say_unbased(why: Option<(String, NoBase)>, noted: bool, part: bool) {
    let last = why.map(|(base, why)| {
        let (class, why, never) = match why {
            NoBase::Passing(why) => ("unchecked", why.to_string(), None),
            NoBase::Removed(why) => ("removed", why.to_string(), None),
            NoBase::Untagged(u) => ("untagged", u.why, Some(u.never)),
        };
        say_err(&if noted {
            format!("sb-cloud: warning: this folder's base {}: {why}; it is noted, and the next command here records it", short(&base))
        } else if let (true, Some(never)) = (part, never) {
            format!("sb-cloud: warning: this folder's base {}: {why}; the folder records no base, so nothing can be pushed or synced from it: {}", short(&base),
                if never { "for that, pull into a folder on another filesystem" } else { "once that is put right, the same pull again records it" })
        } else if part {
            // (one of a path isn't merged, nor pushed without a base: see `sparse_of`)
            format!("sb-cloud: warning: this folder's base {}: {why}; the folder records no base, so it can't be pushed or synced now, and the next command there says how to go on", short(&base))
        } else {
            format!("sb-cloud: warning: this folder's base {}: {why}; the folder records no base, so its next sync merges two-way", short(&base))
        });
        if noted { Unbased::Noted } else { Unbased::Lost(class, why) }
    });
    *UNBASED.lock().unwrap_or_else(|e| e.into_inner()) = last;
}

fn random_name() -> String {
    let mut b = [0u8; 16];
    let _ = std::fs::File::open("/dev/urandom").and_then(|mut r| { use std::io::Read; r.read_exact(&mut b) });
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// [`set_state`]; with `here`, only while no other folder is at its path, looked at once more under the state's lock (one that is
/// gone is recorded: a sync refuses it as that).
fn set_state_of(c: &Conf, dir: &Path, here: Option<&MadeDir>, f: FolderState) -> Result<()> {
    set_state_as(c, dir, here, f, false)
}

/// [`set_state_of`]; `unwritten`: for a command that hasn't written into the folder, a push. When the storage can't say that the version
/// stays, the folder's entry is left as it is, and a note says the rest ([`Publishing`]): the next command records it. After a pull or a
/// merge the entry is of files that aren't there any more, so the folder has no base then.
fn set_state_as(c: &Conf, dir: &Path, here: Option<&MadeDir>, mut f: FolderState, unwritten: bool) -> Result<()> {
    f.state_version = STATE_VERSION;
    let key = dir.to_string_lossy().to_string();
    let p = state_path(c);
    private_dir(p.parent().unwrap())?;
    let client = load_state_at(&state_path(c))?.get(&key).map(|o| o.client.clone()).filter(|x| !x.is_empty());
    // (what a push noted before HEAD moved says which folder that was, and the id that a first push gave it)
    if let (Some(_), None, Ok(Some(n))) = (version_of(&f), &f.folder, read_note(&note_path(c, dir))) {
        if n.dir == key && (&n.then.base, &n.then.prefix, &n.then.prefix_base) == (&f.base, &f.prefix, &f.prefix_base) {
            f.client = Some(n.then.client).filter(|x| !x.is_empty()).unwrap_or(f.client);
            (f.folder, f.old_tag, f.other_disks) = (n.then.folder, n.then.old_tag, n.then.other_disks);
        }
    }
    // (an entry that was taken out for a pull keeps its own id, so its record in the registry is replaced, not added to)
    f.client = client.or_else(|| Some(std::mem::take(&mut f.client)).filter(|x| !x.is_empty())).unwrap_or_else(random_name);
    // (a browser volume has no base registry here, and a sub-path folder registers the snapshot its subtree last
    //  matched, with its prefix (#899 part 2), or nothing before its pull finished. The registry is written before the
    //  lock is taken, so no network call holds it)
    let registered = if is_partial(&f) { f.prefix_base.clone() } else { Some(f.base.clone()) };
    #[cfg(target_os = "linux")]
    let mut give = None;
    #[cfg(target_os = "linux")]
    let mut untagged = None;
    #[cfg(target_os = "linux")]
    if let (Some(here), Some(_), None) = (here, version_of(&f), &f.folder) {
        // (a folder that has this very version by its entry already: whatever has its tag came from that version)
        if let Some(id) = load_state_checked(c)?.get(&key).and_then(|o| same_yet(here, o, &f)) {
            f.folder = Some(id);
        } else {
            match next_tag(here, &f.client, path_mark(c, &f).as_deref(), !unwritten)? {
                NextTag::New(id) => {
                    give = Some(id.clone());
                    f.folder = Some(id);
                }
                NextTag::Old(id, why) => {
                    say_old_tag(dir, &why);
                    (f.folder, f.old_tag) = (Some(id), true);
                }
                NextTag::No(why) => untagged = Some(why),
            }
        }
    }
    // (and which other disks are below it. One that got no new tag above has places all the same)
    #[cfg(target_os = "linux")]
    let (mut places_give, places_tag) = (places::Give::default(), f.folder.as_ref().filter(|_| !f.old_tag).map_or_else(random_name, |id| id.tag.clone()));
    #[cfg(target_os = "linux")]
    if here.is_some() && version_of(&f).is_some() && f.other_disks.is_none() {
        let (all, next) = places::next(dir, &f.client, version_of(&f), &places_tag, !unwritten)?;
        (f.other_disks, places_give) = (Some(all), next);
    }
    // (tests: a pull's files restored, its base not yet registered; a forget may run here)
    test_pause("SBCLOUD_TEST_PAUSE_BEFORE_SET_STATE");
    test_step("register");
    // (unit tests have no store behind the registry; rows cover it)
    let (whole, mut unbased) = (f.clone(), None);
    // (one that can't be told from another has no version by its entry: see `DirId`)
    #[cfg(target_os = "linux")]
    let registered = match (untagged, registered) {
        (Some(why), Some(base)) => {
            if is_partial(&f) {
                f.prefix_base = None;
            } else {
                f.base = String::new();
            }
            unbased = Some((base, NoBase::Untagged(why.clone())));
            f.untagged = Some(why);
            None
        }
        (_, registered) => registered,
    };
    if let (Ok(op), Some(base), false, false) = (c.op(), registered, browser_layout(), cfg!(test)) {
        // (and HEAD as this process saw it last, which `repair-head` goes by (#1272). The base doesn't say it: it can be a
        //  version HEAD never named, from a pull --rev, or this folder's own backup in a merge)
        let head = HEAD_SEEN.lock().unwrap_or_else(|e| e.into_inner()).as_ref().map(|(g, snap)| serde_json::json!({"snapshot": snap, "generation": g}));
        let mut rec = serde_json::json!({"base": base, "host": host(), "time": now(), "head": head, "v": 2});
        if let (true, Some(p)) = (is_partial(&f), &f.prefix) {
            rec["prefix"] = serde_json::Value::String(p.clone());
        }
        let name = format!("bases/{}.json", f.client);
        // (the registration written, THEN the forgotten list read, THEN the snapshot's file checked: a forget either
        //  read this registration before deleting (and keeps the snapshot), or marked it before this read, or has
        //  already deleted the file. Anything else (a failed write or read, the base forgotten or gone) and the folder
        //  records no base, failing closed: its next sync merges two-way rather than rely on a base that may be gone.
        //  A write or read that failed says nothing of the base, though: with a note, the next command does all this again)
        let stat = || match test_errno("SBCLOUD_TEST_FAIL_BASE_STAT") {
            Some(e) => Err(opendal::Error::new(opendal::ErrorKind::Unexpected, e.to_string())),
            None => rt().block_on(op.stat(&format!("{}snapshots/{base}", repair::repo_dir_of(c)))),
        };
        let why = storage_only(|| {
            let written = test_errno("SBCLOUD_TEST_FAIL_BASE_WRITE").is_none() && rt().block_on(async { op.write(&name, serde_json::to_vec(&rec).unwrap_or_default()).await }).is_ok();
            // (one that was removed is that also when nothing could be written)
            let unregistered = (!written).then_some(NoBase::Passing("its registration couldn't be written"));
            match prune::read_forgotten(&op) {
                Err(_) => unregistered.or(Some(NoBase::Passing("the forgotten list couldn't be read"))),
                Ok((fl, _)) if fl.contains(&base) => Some(NoBase::Removed("it was removed from history meanwhile (a forget)")),
                Ok(_) => match stat() {
                    Ok(_) => unregistered,
                    Err(e) if e.kind() == opendal::ErrorKind::NotFound => Some(NoBase::Removed("its snapshot is gone (a forget)")),
                    Err(_) => unregistered.or(Some(NoBase::Passing("its snapshot couldn't be checked"))),
                },
            }
        });
        if let Some(why) = why {
            if is_partial(&f) {
                f.prefix_base = None;
            } else {
                f.base = String::new();
            }
            unbased = Some((base, why));
        }
    }
    // (read, change and write back under the lock: the state as it is now, not as it was before the registry write)
    let _lock = state_lock(&p)?;
    let mut st = raw_states(c)?;
    test_hook("state-loaded", dir, None);
    if here.is_some_and(other_there) {
        return Err(Other.into());
    }
    let has_base = if is_partial(&f) { f.prefix_base.is_some() } else { !f.base.is_empty() };
    if has_base {
        // (nothing in a folder that is marked takes that away: every command has looked before)
        trusted(c, dir)?;
    }
    let noted = unwritten && matches!(unbased, Some((_, NoBase::Passing(_))))
        && (says_so(c, dir, here, st.get(&key), &whole) || here.is_some_and(|here| note_head(c, here, &whole)));
    say_unbased(unbased, noted, is_partial(&f));
    if noted {
        // (until that is recorded, this command goes by it too)
        SETTLED.lock().unwrap_or_else(|e| e.into_inner()).insert(key, FolderState { state_version: STATE_VERSION, ..whole });
        return Ok(());
    }
    f.stamp = Some(index::now_ns());
    #[cfg(target_os = "linux")]
    let client = f.client.clone();
    // (by what the folder has, not by its entry, which may have no version: see `untagged` and `unbased`. One whose pull was cut off isn't recorded here)
    #[cfg(target_os = "linux")]
    let ended_whole = !whole.aside && !is_partial(&whole) && version_of(&whole).is_some();
    st.insert(key, serde_json::to_value(f)?);
    write_states(&p, &st)?;
    // (the entry first, on the disk: until the folder has this tag it isn't that of any entry, and so has no version. The other way round it would
    //  have the older one's, and what this command has written there would count as the user's)
    #[cfg(target_os = "linux")]
    if let (Some(here), Some(mut id)) = (here, give) {
        if let Err(e) = give_tag(here, &client, &mut id, !unwritten) {
            return Err(e.context("the folder isn't recorded as synced"));
        }
    }
    // (the same for the disks in it: one that hasn't it isn't the one of the entry)
    #[cfg(target_os = "linux")]
    places::give(dir, &client, &places_give, &mut [], !unwritten).context("the folder isn't recorded as synced")?;
    #[cfg(target_os = "linux")]
    if let Some(here) = here.filter(|_| ended_whole && (has_base || mark_of(c, dir).is_none())) {
        no_path_any_more(c, here, !unwritten);
    }
    // (a mark that a pull has begun doesn't: the entry can be put back as it was, and then the note says what it said)
    if has_base {
        drop_note(c, dir);
        // (what is left there is of another folder, one that was at this place before. One that is gone may come back)
        if dir.exists() {
            let _ = std::fs::remove_file(mark_path(c, dir));
        }
    }
    test_step("recorded");
    Ok(())
}

fn write_states(p: &Path, st: &BTreeMap<String, serde_json::Value>) -> Result<()> {
    test_step("record");
    write_whole(p, &p.with_extension("tmp"), &serde_json::to_vec_pretty(st)?)
}

/// Writes `b` to `p`, by way of `tmp` beside it: when this returns, all of it is on the disk under that name, and when it fails, or the
/// machine stops meanwhile, what was there still is.
fn write_whole(p: &Path, tmp: &Path, b: &[u8]) -> Result<()> {
    let write = || -> std::io::Result<()> {
        // (over what is there: see `reserve_note`)
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(false).open(tmp)?;
        f.write_all(b)?;
        f.set_len(b.len() as u64)?;
        test_step("written");
        f.sync_all()?;
        test_step("synced");
        std::fs::rename(tmp, p)?;
        test_step("renamed");
        #[cfg(unix)]
        if let Some(d) = p.parent() {
            // (not every filesystem can do that for a directory, and then there is nothing more to do)
            if let Err(e) = test_errno("SBCLOUD_TEST_FAIL_DIRSYNC").map_or_else(|| std::fs::File::open(d)?.sync_all(), Err) {
                if !matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOTSUP)) {
                    return Err(e.into());
                }
            }
        }
        Ok(())
    };
    write().inspect_err(|_| {
        let _ = std::fs::remove_file(tmp);
    }).at("can't write", p).map_err(Into::into)
}

// ---------- which folder an entry is of ----------

/// What tells the folder of an entry ([`FolderState`]) from every other one that can be at its path. Its number and the time it was made
/// tell it from other folders on that disk, a copy of it too. The tag, a random one that each entry gives the folder anew (an extended
/// attribute, see [`tag_name`]), tells it from what it was itself at another entry: an older state of the disk, put back, has an older
/// tag; and another disk can have a folder with that number and time, but not with that tag. So the entry is of the folder that is there only
/// when all three are the same. Of any other it says nothing: what that one lacks was never deleted there.
#[derive(Serialize, Deserialize, Clone, PartialEq, Debug)]
struct DirId {
    inode: u64,
    born_ns: i64,
    tag: String,
    /// The tag that it had before, when it couldn't be made sure that the new one is on the disk: after a power failure it can have either
    #[serde(default, skip_serializing_if = "Option::is_none")]
    or_tag: Option<String>,
}

impl DirId {
    /// Whether the folder there is this one. `or`: tags that are as good as its own ([`Publishing::tags`]).
    fn is(&self, at: (u64, Option<u64>), tag: &str, or: &[String]) -> bool {
        same_one(&Told { inode: self.inode, born: Some(self.born_ns), tags: Some(self.tags().chain(or.iter().map(|t| &**t)).collect()), ..Default::default() }, &Now::of(at, Some(tag), None))
    }

    fn tags(&self) -> impl Iterator<Item = &str> {
        [Some(&*self.tag), self.or_tag.as_deref()].into_iter().flatten()
    }
}

/// What was written down of a folder when something was said of it: that it has a version, say.
#[derive(Default)]
struct Told<'a> {
    inode: u64,
    born: Option<i64>,
    /// Any of them. None: it had none, or that wasn't written down
    tags: Option<Vec<&'a str>>,
    /// See [`mount_of`]
    mount: Option<&'a str>,
}

/// What is there now.
#[derive(Default)]
struct Now<'a> {
    inode: u64,
    born: Option<i64>,
    tag: Option<&'a str>,
    mount: Option<&'a str>,
}

impl<'a> Now<'a> {
    fn of(at: (u64, Option<u64>), tag: Option<&'a str>, mount: Option<&'a str>) -> Self {
        Now { inode: at.0, born: ns(at.1), tag, mount }
    }
}

fn ns(t: Option<u64>) -> Option<i64> {
    t.and_then(|t| i64::try_from(t).ok())
}

/// The one question for all that was written down of a folder, in an entry, a push's note or a mark: is what is there now that very one? By its number,
/// the time it was made, and one of its tags; or, when it had no tag, the very mount it was on. (The number alone says nothing on the same mount either: a folder that is
/// made there after this one was removed often gets it.) Whatever isn't known is no. (Elsewhere than on Linux, where there are no tags: by number and time)
fn same_one(told: &Told<'_>, now: &Now<'_>) -> bool {
    if cfg!(not(target_os = "linux")) {
        return (told.inode, told.born) == (now.inode, now.born);
    }
    if now.inode == 0 || told.inode != now.inode || told.born.is_none() || told.born != now.born {
        return false;
    }
    match &told.tags {
        Some(tags) => now.tag.is_some_and(|tag| tags.contains(&tag)),
        None => told.mount.is_some() && told.mount == now.mount,
    }
}

/// The mount that the folder is on, by a number that no other mount gets until the machine is started anew, and that start. None: the system has no such numbers (Linux
/// before 6.8); the folder is in a btrfs subvolume which isn't what is mounted: a snapshot can be put in its place there, with the same numbers, times and tags; or it is on
/// a filesystem that can be set back while it stays mounted ([`stays`]).
#[cfg(target_os = "linux")]
fn mount_of(d: &MadeDir) -> Option<String> {
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    let held = d.held.as_ref().filter(|f| stays(f))?;
    let id = mount_at(held.as_raw_fd(), Path::new(""), true)?;
    let dev = held.metadata().ok()?.dev();
    for above in d.path.ancestors().skip(1) {
        if mount_at(libc::AT_FDCWD, above, true)? != id {
            break;
        }
        if std::fs::symlink_metadata(above).ok()?.dev() != dev {
            return None;
        }
    }
    Some(format!("{}:{id}", system_start()?))
}
#[cfg(not(target_os = "linux"))]
fn mount_of(_: &MadeDir) -> Option<String> {
    None
}

/// Whether the filesystem of `f` is one that nothing sets back to an older state while it is mounted: one on a disk of this machine, or in its memory. ZFS does that
/// (`zfs rollback`), a server can for a network's, and of a program's (FUSE), an overlay (its upper layer can lie on any of these) and any other it isn't known.
#[cfg(target_os = "linux")]
fn stays(f: &std::fs::File) -> bool {
    use std::os::fd::AsRawFd;
    const EXT: u64 = 0xef53;
    const XFS: u64 = 0x5846_5342;
    const BTRFS: u64 = 0x9123_683e;
    const F2FS: u64 = 0xf2f5_2010;
    const TMPFS: u64 = 0x0102_1994;
    // SAFETY: a zeroed statfs is valid, and the kernel writes one statfs.
    let kind = unsafe {
        let mut st: libc::statfs = std::mem::zeroed();
        (libc::fstatfs(f.as_raw_fd(), &mut st) == 0).then_some(st.f_type as u64 & 0xffff_ffff)
    };
    matches!(kind, Some(EXT | XFS | BTRFS | F2FS | TMPFS))
}

/// The number of the mount that `p` is on; `unique`: one that no other gets until the machine is started anew.
#[cfg(target_os = "linux")]
fn mount_at(fd: std::os::fd::RawFd, p: &Path, unique: bool) -> Option<u64> {
    use std::os::unix::ffi::OsStrExt;
    // (libc doesn't have it: Linux 6.8)
    const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
    // (tests only: as if the system had only the numbers that a later mount gets again)
    if unique && cfg!(feature = "test-index-hooks") && std::env::var_os("SBCLOUD_TEST_OLD_MOUNT_IDS").is_some() {
        return None;
    }
    let path = std::ffi::CString::new(p.as_os_str().as_bytes()).ok()?;
    let want = if unique { STATX_MNT_ID_UNIQUE } else { libc::STATX_MNT_ID };
    // SAFETY: a zeroed statx is valid, the path is NUL-terminated, and the kernel writes one statx.
    let st = unsafe {
        let mut st: libc::statx = std::mem::zeroed();
        (libc::statx(fd, path.as_ptr(), libc::AT_SYMLINK_NOFOLLOW | libc::AT_NO_AUTOMOUNT | libc::AT_EMPTY_PATH, want, &mut st) == 0).then_some(st)
    }?;
    (st.stx_mask & want != 0).then_some(st.stx_mnt_id)
}

const TAG: &str = "user.sb-cloud.";

/// The attribute that has the tag for the entry with the id `client`: two volumes, or two users, that have entries of one folder don't take
/// away each other's.
fn tag_name(client: &str) -> String {
    format!("{TAG}{client}")
}

/// Whether an extended attribute is a tag, of this machine's entries or of others': it says something of this very folder, here. So it is in no
/// version, isn't compared, and no version's is ever put on a folder.
fn is_tag(name: &str) -> bool {
    name.strip_prefix(TAG).is_some_and(|id| id.len() == 32 && id.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
}

/// With what the tags begin that the entry with the id `client` gives a path's folder of the volume `name`. So the folder itself says that it holds
/// only a path, also when its entry is gone.
fn path_begin(name: &str, client: &str) -> String {
    use sha2::Digest;
    sha2::Sha256::digest(format!("path\0{client}\0{name}")).iter().take(8).map(|b| format!("{b:02x}")).collect()
}

/// [`path_begin`] for an entry `f`; None: it is of the whole volume.
#[cfg(target_os = "linux")]
fn path_mark(c: &Conf, f: &FolderState) -> Option<String> {
    is_partial(f).then(|| path_begin(&c.name, &f.client))
}

/// A tag that no folder has: a random one, as long as any other, after `begin`.
#[cfg(target_os = "linux")]
fn new_tag(begin: Option<&str>) -> String {
    let random = random_name();
    begin.map_or(random.clone(), |b| format!("{b}{}", &random[b.len()..]))
}

/// The names of the tags of the folder `at` that say it is a path's of this volume ([`path_begin`]), from whatever entries, ones that are gone too.
fn path_tags(c: &Conf, at: &Path) -> Vec<String> {
    let is = |name: &str, tag: &[u8]| name.strip_prefix(TAG).is_some_and(|client| tag.starts_with(path_begin(&c.name, client).as_bytes()));
    tags_of(at).into_iter().filter(|(name, tag)| is(name, tag)).map(|(name, _)| name).collect()
}

/// `here` is recorded as a folder of the whole volume: no older tag says anything else any more. (One that can't be taken off, or is back after the machine
/// stopped, only refuses.) `anyway`: see [`tag_anyway`]
#[cfg(target_os = "linux")]
fn no_path_any_more(c: &Conf, here: &MadeDir, anyway: bool) {
    let Ok(at) = held_at(here) else { return };
    let names = path_tags(c, Path::new(&format!("{}/", at.to_string_lossy())));
    if names.is_empty() {
        return;
    }
    test_step("untell");
    for name in names.into_iter().filter_map(|name| std::ffi::CString::new(name).ok()) {
        // SAFETY: NUL-terminated path and name.
        let off = || match unsafe { libc::removexattr(at.as_ptr(), name.as_ptr()) } {
            0 => Ok(()),
            _ => Err(std::io::Error::last_os_error()),
        };
        let _ = if anyway { tag_anyway(here, off) } else { off() };
    }
    let _ = flush_tag(here);
}

/// The tag with which the folder at a path was found to be the one of its entry, by [`settle`] in this command, or that it got since.
static TAGGED: std::sync::Mutex<BTreeMap<PathBuf, String>> = std::sync::Mutex::new(BTreeMap::new());

fn tagged(dir: &Path) -> Option<String> {
    TAGGED.lock().unwrap_or_else(|e| e.into_inner()).get(dir).cloned()
}

fn set_tagged(dir: &Path, tag: Option<String>) {
    let mut all = TAGGED.lock().unwrap_or_else(|e| e.into_inner());
    match tag {
        Some(tag) => drop(all.insert(dir.to_path_buf(), tag)),
        None => drop(all.remove(dir)),
    }
}

/// The folders of this command, held open from when it is asked whether each is the one of its record ([`settle`]) until the command ends.
static OPENED: std::sync::Mutex<BTreeMap<PathBuf, std::sync::Arc<std::fs::File>>> = std::sync::Mutex::new(BTreeMap::new());

fn opened(dir: &Path) -> Option<MadeDir> {
    let held = OPENED.lock().unwrap_or_else(|e| e.into_inner()).get(dir).cloned()?;
    Some(MadeDir { path: dir.to_path_buf(), held: Some(held), disks: Default::default() })
}

fn set_opened(dir: &Path, here: Option<&MadeDir>) {
    let mut all = OPENED.lock().unwrap_or_else(|e| e.into_inner());
    match here.and_then(|here| here.held.clone()) {
        Some(held) => drop(all.insert(dir.to_path_buf(), held)),
        None => drop(all.remove(dir)),
    }
}

/// The folder of `dir` that this command holds, or else the one that is there.
fn held_or_there(dir: &Path) -> std::io::Result<MadeDir> {
    opened(dir).map_or_else(|| hold_dir(dir), Ok)
}

/// The same, held from now on.
fn open_there(dir: &Path) -> std::io::Result<MadeDir> {
    if let Some(here) = opened(dir) {
        return Ok(here);
    }
    let here = hold_dir(dir)?;
    set_opened(dir, Some(&here));
    Ok(here)
}

/// The path by which `held` is reached wherever it is now, under its own path or not. None: there is no /proc.
#[cfg(target_os = "linux")]
fn by_proc(held: &std::fs::File) -> std::io::Result<Option<String>> {
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    let (p, is) = (format!("/proc/self/fd/{}", held.as_raw_fd()), held.metadata()?);
    Ok(Some(p).filter(|p| std::fs::metadata(p).is_ok_and(|m| (m.dev(), m.ino()) == (is.dev(), is.ino()))))
}

/// Where a folder is read, see [`inside`].
struct Inside {
    at: PathBuf,
    /// (its number is part of `at`)
    _held: Option<std::sync::Arc<std::fs::File>>,
}

impl std::ops::Deref for Inside {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.at
    }
}

/// The path to read the folder `dir` by: through the one that this command holds open ([`OPENED`]), so what is read is of the folder that was judged,
/// and not of another one that is at `dir` for a while, the place of a disk that goes away and comes back. Only to read there: records, notes and
/// messages go by `dir`. (A slash is at its end: without one the last name is a link, on another device.)
#[cfg(target_os = "linux")]
fn inside(dir: &Path) -> std::io::Result<Inside> {
    let held = opened(dir).map_or_else(|| hold_dir(dir), Ok)?.held.ok_or_else(|| std::io::Error::other("it isn't held open"))?;
    let p = by_proc(&held)?.ok_or_else(|| std::io::Error::other("folders are read through /proc, which isn't there"))?;
    // (it can be one in another that is read so)
    let name = named(dir);
    NAMES.lock().unwrap_or_else(|e| e.into_inner()).insert(p.clone(), name);
    Ok(Inside { at: format!("{p}/").into(), _held: Some(held) })
}
#[cfg(not(target_os = "linux"))]
fn inside(dir: &Path) -> std::io::Result<Inside> {
    Ok(Inside { at: dir.to_path_buf(), _held: None })
}

/// `is` asked of the folder that this command holds, or else of the one at `dir`.
fn held_is(dir: &Path, is: fn(&Path) -> bool) -> bool {
    inside(dir).map_or_else(|_| is(dir), |at| is(&at))
}

/// The folder behind each path that [`inside`] gave, for what is said.
static NAMES: std::sync::Mutex<BTreeMap<String, PathBuf>> = std::sync::Mutex::new(BTreeMap::new());

/// `path`, where it is one of [`inside`], as the folder's own.
fn named(path: &Path) -> PathBuf {
    let names = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    let own = names.iter().find_map(|(at, dir)| Some((dir, path.strip_prefix(at).ok()?)));
    own.map_or_else(|| path.to_path_buf(), |(dir, rest)| if rest.as_os_str().is_empty() { dir.clone() } else { dir.join(rest) })
}

/// The same in a text of the library's.
fn named_in(text: &str) -> String {
    let names = NAMES.lock().unwrap_or_else(|e| e.into_inner());
    names.iter().fold(text.to_string(), |text, (at, dir)| {
        let dir = dir.to_string_lossy();
        text.replace(&format!("{at}/`"), &format!("{dir}`")).replace(&format!("{at}/"), &format!("{dir}/"))
    })
}

/// Where the calls for extended attributes find the folder held open (it is held without access, which those by descriptor refuse).
#[cfg(target_os = "linux")]
fn held_at(d: &MadeDir) -> std::io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    let held = d.held.as_ref().ok_or_else(|| std::io::Error::other("it isn't held open"))?;
    if let Some(p) = by_proc(held)? {
        return Ok(std::ffi::CString::new(p)?);
    }
    // (without /proc its path, after a look)
    if !same_dir(d) {
        return Err(std::io::Error::other(format!("{} was replaced meanwhile", d.path.display())));
    }
    Ok(std::ffi::CString::new(d.path.as_os_str().as_bytes())?)
}

/// The tag of the folder for the entry with the id `client`; None: it has none.
#[cfg(target_os = "linux")]
fn read_tag(d: &MadeDir, client: &str) -> std::io::Result<Option<String>> {
    if let Some(e) = test_errno("SBCLOUD_TEST_FAIL_TAG_READ") {
        return Err(e);
    }
    let (at, name, mut b) = (held_at(d)?, std::ffi::CString::new(tag_name(client))?, [0u8; 64]);
    // SAFETY: NUL-terminated path and name, and a buffer of the given length.
    let n = unsafe { libc::getxattr(at.as_ptr(), name.as_ptr(), b.as_mut_ptr().cast(), b.len()) };
    if let Ok(n) = usize::try_from(n) {
        return Ok(Some(String::from_utf8_lossy(&b[..n]).into_owned()));
    }
    let e = std::io::Error::last_os_error();
    match e.raw_os_error() {
        Some(libc::ENODATA) => Ok(None),
        // (longer than any tag)
        Some(libc::ERANGE) => Ok(Some(String::new())),
        _ => Err(e),
    }
}

#[cfg(target_os = "linux")]
fn write_tag(d: &MadeDir, client: &str, tag: &str) -> std::io::Result<()> {
    if let Some(e) = test_errno("SBCLOUD_TEST_FAIL_TAG") {
        return Err(e);
    }
    let (at, name) = (held_at(d)?, std::ffi::CString::new(tag_name(client))?);
    // SAFETY: NUL-terminated path and name, and a buffer of the given length.
    match unsafe { libc::setxattr(at.as_ptr(), name.as_ptr(), tag.as_ptr().cast(), tag.len(), 0) } {
        0 => Ok(()),
        _ => Err(std::io::Error::last_os_error()),
    }
}

/// [`write_tag`], for a pull: see [`tag_anyway`].
#[cfg(target_os = "linux")]
fn write_tag_anyway(d: &MadeDir, client: &str, tag: &str) -> std::io::Result<()> {
    tag_anyway(d, || write_tag(d, client, tag))
}

/// Changes a tag also where the folder's mode, which is the version's by now, doesn't let its owner write there.
#[cfg(target_os = "linux")]
fn tag_anyway(d: &MadeDir, change: impl Fn() -> std::io::Result<()>) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let mode = d.held.as_ref().ok_or_else(|| std::io::Error::other("it isn't held open"))?.metadata()?.permissions().mode() & 0o7777;
    match change() {
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied && mode & 0o700 != 0o700 => {}
        done => return done,
    }
    chmod_held(d, mode | 0o700)?;
    let done = change();
    chmod_held(d, mode)?;
    done
}

/// The folder's tag is on its disk when this returns.
#[cfg(target_os = "linux")]
fn flush_tag(d: &MadeDir) -> std::io::Result<()> {
    use std::os::fd::AsRawFd;
    if let Some(e) = test_errno("SBCLOUD_TEST_FAIL_TAG_SYNC") {
        return Err(e);
    }
    let held = d.held.as_ref().ok_or_else(|| std::io::Error::other("it isn't held open"))?;
    // SAFETY: a descriptor that is open, and a NUL-terminated name.
    let opened = own_opened_fd(unsafe { libc::openat(held.as_raw_fd(), c".".as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) });
    match opened.map(|f| std::fs::File::from(f).sync_all()) {
        Some(Ok(())) => Ok(()),
        Some(Err(e)) if !matches!(e.raw_os_error(), Some(libc::EINVAL | libc::ENOTSUP)) => Err(e),
        // (a folder that its owner may not read, or a filesystem that can't do that for a folder: all that is written there)
        _ => filesystems_on_disk(d).map_err(|e| std::io::Error::other(format!("{e:#}"))),
    }
}

/// The folder's tag for its next entry.
enum NextTag {
    /// A new one, which can be written there: it was tried
    New(DirId),
    /// It can't be renewed, for this reason, and the one that is there is that of the entry
    Old(DirId, String),
    /// None: the folder can't be told from another one
    No(Untagged),
}

/// Why a folder has no tag.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
struct Untagged {
    why: String,
    /// It can't get one there at all: a pull that is run once more wouldn't give it one either.
    never: bool,
}

const NO_TIME: &str = "its filesystem doesn't say when a folder was made";

fn untagged(why: &str, never: bool) -> NextTag {
    NextTag::No(Untagged { why: why.into(), never })
}

/// Whether a tag can't be written for a reason that is no fault: want of room or of a permission. (A disk that is mounted read-only gives
/// no permission either.)
#[cfg(target_os = "linux")]
fn no_tag_yet(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT | libc::EACCES | libc::EPERM | libc::EROFS))
}

/// Tries whether `here` can get another tag, by writing the one that it has once more, or one that no entry names: so what is said before HEAD
/// moves ([`Publishing`]) is right. `anyway`: see [`write_tag_anyway`].
#[cfg(target_os = "linux")]
fn next_tag(here: &MadeDir, client: &str, path: Option<&str>, anyway: bool) -> Result<NextTag> {
    if !is_tag(&tag_name(client)) {
        return Ok(untagged("its id in the volume isn't one that this version gives", true));
    }
    const NONE: &str = "its filesystem keeps no extended attributes of a user's";
    let none = |e: &std::io::Error| matches!(e.raw_os_error(), Some(libc::ENOTSUP | libc::ENOSYS));
    let had = match read_tag(here, client) {
        Ok(had) => had,
        Err(e) if none(&e) => return Ok(untagged(NONE, true)),
        Err(e) => return Err(e).at_with(&here.path, || format!("the tag of {} can't be read", here.path.display())).map_err(Into::into),
    };
    let new = || new_tag(path);
    let tried = had.clone().unwrap_or_else(new);
    let wrote = if anyway { write_tag_anyway(here, client, &tried) } else { write_tag(here, client, &tried) }.and_then(|()| flush_tag(here));
    // (only now: an overlay gives a folder another time with the first write to it)
    let at = stat_which(here.held.as_deref(), &here.path, true).at("can't look at", &here.path)?;
    let Some(born_ns) = at.1.and_then(|t| i64::try_from(t).ok()) else {
        // (no entry names a tag there. One that doesn't say that the folder is a path's, from when it was one of the whole volume, say, gives way to one that does. This is before
        //  the entry is written: until then there is the one that says that a pull of a path has begun)
        if let Some(tag) = path.filter(|begin| wrote.is_ok() && !tried.starts_with(begin)).map(|begin| new_tag(Some(begin))) {
            test_step("tell");
            let _ = if anyway { write_tag_anyway(here, client, &tag) } else { write_tag(here, client, &tag) }.and_then(|()| flush_tag(here));
            test_step("told");
        }
        return Ok(untagged(NO_TIME, true));
    };
    let id = |tag| DirId { inode: at.0, born_ns, tag, or_tag: None };
    match wrote {
        Ok(()) => Ok(NextTag::New(id(new()))),
        Err(e) if none(&e) => Ok(untagged(NONE, true)),
        Err(e) if no_tag_yet(&e) => Ok(match had.filter(|had| tagged(&here.path).as_ref() == Some(had)) {
            Some(had) => NextTag::Old(id(had), e.to_string()),
            None if e.kind() == std::io::ErrorKind::ReadOnlyFilesystem => untagged("its filesystem is mounted read-only", true),
            None => untagged("its tag, an extended attribute, couldn't be written, for want of room or of the permission to write there", false),
        }),
        Err(e) => Err(e).at_with(&here.path, || format!("the tag of {} can't be written", here.path.display())).map_err(Into::into),
    }
}

/// Gives `here` the tag of `id`. When it can't be made sure that it is there, for want of room, say, it can have either: `id` says so then
/// (true: it is sure).
#[cfg(target_os = "linux")]
fn give_tag(here: &MadeDir, client: &str, id: &mut DirId, anyway: bool) -> Result<bool> {
    test_step("tag");
    let done = if anyway { write_tag_anyway(here, client, &id.tag) } else { write_tag(here, client, &id.tag) }.and_then(|()| flush_tag(here));
    let sure = match done {
        Ok(()) => true,
        Err(e) if no_tag_yet(&e) => {
            id.or_tag = tagged(&here.path);
            false
        }
        Err(e) => return Err(e).at_with(&here.path, || format!("the tag of {} can't be written", here.path.display())).map_err(Into::into),
    };
    set_tagged(&here.path, read_tag(here, client).ok().flatten());
    test_step("tagged");
    Ok(sure)
}

// (elsewhere an entry is gone by as before there were tags)
#[cfg(not(target_os = "linux"))]
fn read_tag(_: &MadeDir, _: &str) -> std::io::Result<Option<String>> {
    Ok(None)
}
#[cfg(not(target_os = "linux"))]
fn write_tag(_: &MadeDir, _: &str, _: &str) -> std::io::Result<()> {
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn flush_tag(_: &MadeDir) -> std::io::Result<()> {
    Ok(())
}

/// Whether the last entry of a folder has an old tag ([`FolderState::old_tag`]), for `tag_not_renewed` in --json.
static OLD_TAG: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The folder's id by its entry `had`, when the new one, `f`, has the same version, and the folder is still the one of `had` by its tag.
fn same_yet(here: &MadeDir, had: &FolderState, f: &FolderState) -> Option<DirId> {
    let id = had.folder.clone().filter(|_| !had.old_tag && version_of(had).is_some() && version_of(had) == version_of(f) && had.prefix == f.prefix)?;
    let tag = read_tag(here, &had.client).ok().flatten()?;
    id.is(stat_which(here.held.as_deref(), &here.path, true).ok()?, &tag, &[]).then_some(id)
}

fn say_old_tag(dir: &Path, why: &str) {
    if !OLD_TAG.swap(true, std::sync::atomic::Ordering::Relaxed) {
        say_err(&format!("sb-cloud: warning: the tag of {}, by which it is told from an older copy of itself, couldn't be renewed ({why}). Pushes go on, and \
                          each one tries again; until one has renewed it, a sync doesn't rely on what the folder last matched", dir.display()));
    }
}

/// The id that the entry of `dir` has in the volume, or gets.
fn client_of(c: &Conf, dir: &Path) -> Result<String> {
    Ok(load_state_at(&state_path(c))?.remove(&*dir.to_string_lossy()).map(|f| f.client).filter(|x| !x.is_empty()).unwrap_or_else(random_name))
}

/// The version that an entry says the folder last matched.
fn version_of(f: &FolderState) -> Option<&str> {
    if is_partial(f) { f.prefix_base.as_deref() } else { Some(&*f.base).filter(|b| !b.is_empty()) }
}

/// Has the folder's entry count as one without a version, for this command.
fn not_by(dir: &Path, f: FolderState, why: NotBy) {
    let f = FolderState { base: if is_partial(&f) { NO_BASE.into() } else { String::new() }, prefix_base: None, restored_before: None, unchanged_at: None, folder: None, other_disks: None, was_disks: f.other_disks.clone(), not: Some(why), ..f };
    SETTLED.lock().unwrap_or_else(|e| e.into_inner()).insert(dir.to_string_lossy().into_owned(), f);
}

/// The folder that is at `dir` isn't the one of its entry, or of a push's note, `f`: it counts as one that was never synced, and `f` stays, since that
/// folder may come back, with its disk.
fn another(dir: &Path, f: FolderState, anew: bool) {
    static SAID: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(vec![]);
    let mut said = SAID.lock().unwrap_or_else(|e| e.into_inner());
    // (an empty one is refused, which says it: see `check_place`)
    if !anew && !vacant(dir) && !said.iter().any(|d| d == dir) {
        said.push(dir.to_path_buf());
        say_err(&format!("sb-cloud: warning: {} isn't the folder that was last synced there (another disk, a copy or an older state of it, or one that an \
                          earlier sb-cloud recorded), so it counts as one that was never synced", dir.display()));
    }
    set_tagged(dir, None);
    not_by(dir, f, NotBy::Another);
}

/// [`which`] of the folder that this command holds, or else of the one that is there.
fn which_held(dir: &Path) -> std::io::Result<(u64, Option<u64>)> {
    stat_which(opened(dir).and_then(|here| here.held).as_deref(), dir, true)
}

/// [`read_tag`] of the folder of `dir`, where one is there and its filesystem keeps any.
fn tag_there(dir: &Path, client: &str) -> Result<Option<String>> {
    let unread = || format!("whether {} is the folder that was last synced there can't be told", dir.display());
    match open_there(dir).and_then(|here| read_tag(&here, client)) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        #[cfg(unix)]
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTSUP | libc::ENOSYS)) => Ok(None),
        tag => tag.at_with(dir, unread).map_err(Into::into),
    }
}

/// Whether the entry of `dir` is of the folder that is there ([`DirId`]); its tag may also be one of `or`. If it isn't, it counts as one
/// without a version from here on ([`another`]); so does one with an old tag, unless that is `enough`.
#[cfg(target_os = "linux")]
fn by_entry(c: &Conf, dir: &Path, or: &[String], anew: bool, enough: bool) -> Result<()> {
    let key = dir.to_string_lossy();
    let settled = SETTLED.lock().unwrap_or_else(|e| e.into_inner()).get(&*key).cloned();
    let entry = match settled.map_or_else(|| load_state_at(&state_path(c)).map(|mut all| all.remove(&*key)), |f| Ok(Some(f))) {
        // (a pull doesn't go by it, and says it itself; the plan of one goes on without it)
        Err(_) if anew => return Ok(()),
        entry => entry?,
    };
    let Some(f) = entry.filter(|f| !f.aside && version_of(f).is_some()) else { return Ok(()) };
    // (one that isn't there: that is another matter. See `MADE_GONE`.
    //  One that is held is judged, whatever is at the path by now; and with none held `hold_seen` takes none)
    test_pause("SBCLOUD_TEST_PAUSE_ENTRY");
    if opened(dir).is_none() && !dir.exists() || held_is(dir, is_empty) && MADE_GONE.lock().unwrap_or_else(|e| e.into_inner()).as_deref() == Some(dir) {
        return Ok(());
    }
    let tag = match tag_there(dir, &f.client) {
        // (one that its owner may not read, say: a pull makes it readable when it writes, and doesn't go by the entry)
        Err(_) if anew => {
            another(dir, f, anew);
            return Ok(());
        }
        tag => tag?,
    };
    let at = which_held(dir).at("can't look at", dir)?;
    match (&f.folder, tag) {
        (Some(id), Some(tag)) if id.is(at, &tag, or) && f.other_disks.is_some() => {
            set_tagged(dir, Some(tag));
            if f.old_tag && !enough {
                // (a path's folder is refused, with the same words: `sparse_of`)
                static SAID: std::sync::Once = std::sync::Once::new();
                if !anew && !is_partial(&f) {
                    SAID.call_once(|| say_err(&format!("sb-cloud: warning: the tag of {}, by which it is told from an older copy of itself, couldn't be renewed when it was last \
                        recorded, so this doesn't go by what the folder last matched: what was deleted here since may come back. `{}` first renews the tag, once that is \
                        possible", dir.display(), dir_cmd("push", dir))));
                }
                not_by(dir, f, NotBy::OldTag);
            }
        }
        _ => another(dir, f, anew),
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn by_entry(_: &Conf, _: &Path, _: &[String], _: bool, _: bool) -> Result<()> {
    Ok(())
}

/// What a command that publishes a folder writes down before it moves HEAD, synced to the disk: the folder's record can only be written
/// after that, and with a full disk, or a command that is killed between the two, it isn't. The next command would then find a HEAD
/// it doesn't know, its own, and say that somebody else had pushed.
///
/// A file of its own, not the new record written ahead and only renamed after: the record is one file for all the volume's folders, and
/// another folder's command may write it meanwhile.
#[derive(Serialize, Deserialize)]
struct Publishing {
    dir: String,
    /// The folder's inode, and when it was made: another one in its place has none of what was published.
    is: (u64, Option<u64>),
    /// The full id of the version, and its generation as HEAD.
    snapshot: String,
    generation: u64,
    /// The folder's entries in the other volumes' states as they were then. Any other by now: that one's pull may have brought its files.
    /// None: they couldn't be read.
    others: Option<BTreeMap<String, serde_json::Value>>,
    /// The folder's entry as it was then ([`raw_state`]). Any other by now, and the note says nothing any more.
    was: Option<serde_json::Value>,
    /// The folder's record, once HEAD has that version. With the tag that the folder gets after this is written, and before HEAD moves: so a folder
    /// without it, an older copy, isn't taken for the one that was pushed.
    then: FolderState,
    /// The tags with which the folder, and the disks in it, are still those of its entry `was`, as long as HEAD never had the version: the new one
    /// among them, but not for a folder or a disk that wasn't the entry's when this was written.
    #[serde(default)]
    tags: Vec<String>,
}

/// The folders' records that a note says and the state file doesn't have ([`settle`]).
static SETTLED: std::sync::Mutex<BTreeMap<String, FolderState>> = std::sync::Mutex::new(BTreeMap::new());

/// The version of a note that HEAD never had, as [`settle`] found, and which one HEAD was then.
static NEVER_HEAD: std::sync::Mutex<Option<(String, String)>> = std::sync::Mutex::new(None);

/// How the name of a note ends.
const NOTE: &str = ".publishing";
const MARK: &str = ".not-on-disk";

fn note_path(c: &Conf, dir: &Path) -> PathBuf {
    state_path(c).with_extension(format!("{}{NOTE}", folder_id(dir)))
}

/// A note as it is written, a [`Publishing`] or a [`Mark`]: a line with the SHA-256 of the rest, and the rest.
fn note_bytes<T: Serialize>(n: &T) -> Result<Vec<u8>> {
    use sha2::Digest;
    let b = serde_json::to_vec(n)?;
    let mut out = sha2::Sha256::digest(&b).iter().map(|b| format!("{b:02x}")).collect::<String>().into_bytes();
    out.push(b'\n');
    out.extend(b);
    Ok(out)
}

/// The note `p`; None: there is none. The error says what is wrong with it.
fn read_note(p: &Path) -> std::result::Result<Option<Publishing>, NoteError> {
    read_noted(p)
}

fn read_noted<T: serde::de::DeserializeOwned>(p: &Path) -> std::result::Result<Option<T>, NoteError> {
    use sha2::Digest;
    let unread = |e| NoteError::Unread(told_at(p, format!("{e}"), &e));
    match std::fs::metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        // (opening a named pipe would wait for somebody to write into it)
        Ok(md) if !md.is_file() => return Err(NoteError::Damaged),
        Ok(_) => {}
        Err(e) => return Err(unread(e)),
    }
    let b = std::fs::read(p).map_err(unread)?;
    let (sum, rest) = b.split_at_checked(65).ok_or(NoteError::Damaged)?;
    if sha2::Sha256::digest(rest).iter().map(|b| format!("{b:02x}")).chain(["\n".into()]).collect::<String>().as_bytes() != sum {
        return Err(NoteError::Damaged);
    }
    serde_json::from_slice(rest).map(Some).map_err(|_| NoteError::Damaged)
}

enum NoteError {
    Damaged,
    Unread(anyhow::Error),
}

impl std::fmt::Display for NoteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoteError::Damaged => f.write_str("is damaged"),
            NoteError::Unread(e) => write!(f, "can't be read ({e})"),
        }
    }
}

/// Which folder is at `p`, for [`Publishing`]: its inode's number, and when it was made where the filesystem keeps that (the number is used again).
fn which(p: &Path) -> std::io::Result<(u64, Option<u64>)> {
    stat_which(None, p, true)
}

/// Asked of the kernel itself: in a static build (musl) the standard library doesn't know when a folder was made, and one that was made anew with
/// the number of the old one would be that. Of the folder that is `held` open, else of the one at `p`, a link there followed or not.
fn stat_which(held: Option<&std::fs::File>, p: &Path, follow: bool) -> std::io::Result<(u64, Option<u64>)> {
    #[cfg(target_os = "linux")]
    {
        use std::os::{fd::AsRawFd, unix::ffi::OsStrExt};
        let path = if held.is_some() { c"".to_owned() } else { std::ffi::CString::new(p.as_os_str().as_bytes())? };
        let (fd, flags) = match held {
            Some(f) => (f.as_raw_fd(), libc::AT_EMPTY_PATH),
            None => (libc::AT_FDCWD, if follow { 0 } else { libc::AT_SYMLINK_NOFOLLOW }),
        };
        // SAFETY: a zeroed statx is valid, the path is NUL-terminated, and the kernel writes one statx.
        let st = unsafe {
            let mut st: libc::statx = std::mem::zeroed();
            (libc::statx(fd, path.as_ptr(), flags, libc::STATX_INO | libc::STATX_BTIME, &mut st) == 0).then_some(st)
        };
        if let Some(st) = st.filter(|st| st.stx_mask & libc::STATX_INO != 0) {
            let made = (st.stx_mask & libc::STATX_BTIME != 0).then(|| {
                u64::try_from(st.stx_btime.tv_sec).ok()?.checked_mul(1_000_000_000)?.checked_add(st.stx_btime.tv_nsec.into())
            });
            return Ok((st.stx_ino, made.flatten()));
        }
    }
    // (not Linux, or a kernel or sandbox without that call)
    let md = match held {
        Some(f) => f.metadata(),
        None if follow => std::fs::metadata(p),
        None => std::fs::symlink_metadata(p),
    }?;
    #[cfg(unix)]
    let ino = std::os::unix::fs::MetadataExt::ino(&md);
    #[cfg(not(unix))]
    let ino = 0;
    let made = md.created().ok().and_then(|t| t.duration_since(UNIX_EPOCH).ok()).and_then(|d| u64::try_from(d.as_nanos()).ok());
    Ok((ino, made))
}

#[cfg(all(test, target_os = "linux"))]
mod which_folder_tests {
    use super::*;

    /// (in a static build too, where the standard library leaves O_PATH out; root may read anything, so the flag itself is looked at)
    #[test]
    fn a_folder_that_cant_be_read_is_held_and_a_link_isnt() {
        use std::os::{fd::AsRawFd, unix::fs::PermissionsExt};
        let t = std::env::temp_dir().join(format!("sbcloud-hold-{}", std::process::id()));
        let (a, l) = (t.join("a"), t.join("l"));
        std::fs::create_dir_all(&a).unwrap();
        std::os::unix::fs::symlink(&a, &l).unwrap();
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o300)).unwrap();
        let d = hold_dir(&a).unwrap();
        // SAFETY: asks for the flags of a descriptor that is open.
        let flags = unsafe { libc::fcntl(d.held.as_ref().unwrap().as_raw_fd(), libc::F_GETFL) };
        assert!(flags & libc::O_PATH != 0 && same_dir(&d), "{flags:o}");
        assert!(hold_dir(&l).is_err() && hold_dir(&t.join("none")).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound));
        std::fs::set_permissions(&a, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::remove_dir_all(&t).unwrap();
    }

    /// (in a static build too, where the standard library doesn't know when a folder was made)
    #[test]
    fn a_folder_that_was_made_anew_at_its_path_is_another() {
        use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
        let t = std::env::temp_dir().join(format!("sbcloud-which-{}", std::process::id()));
        let (a, l) = (t.join("a"), t.join("l"));
        std::fs::create_dir_all(&a).unwrap();
        std::os::unix::fs::symlink(&a, &l).unwrap();
        let held = hold_dir(&a).unwrap();
        let is = which(&a).unwrap();
        // (it was made just now; and a filesystem that keeps when something was made has to say so: ext4, btrfs and xfs do)
        let path = std::ffi::CString::new(a.as_os_str().as_bytes()).unwrap();
        // SAFETY: a zeroed statfs is valid, the path is NUL-terminated, and the kernel writes one statfs.
        let kind = unsafe {
            let mut st: libc::statfs = std::mem::zeroed();
            (libc::statfs(path.as_ptr(), &mut st) == 0).then_some(st.f_type as u64 & 0xffff_ffff)
        };
        let keeps = kind.is_some_and(|k| [0xef53, 0x9123_683e, 0x5846_5342].contains(&k));
        let now = std::time::SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos() as u64;
        assert!(is.0 == std::fs::metadata(&a).unwrap().ino() && is.1.map_or(!keeps, |made| now.abs_diff(made) < 60_000_000_000), "{now} {is:?} {kind:x?}");
        assert_eq!((is, is), (stat_which(held.held.as_deref(), Path::new("/"), true).unwrap(), which(&l).unwrap()));
        assert_ne!(is, stat_which(None, &l, false).unwrap());
        drop(held);
        for _ in 0..20 {
            std::fs::remove_dir(&a).unwrap();
            std::thread::sleep(std::time::Duration::from_millis(20));
            std::fs::create_dir(&a).unwrap();
            assert!(is.1.is_none() || which(&a).unwrap() != is);
        }
        std::fs::remove_dir_all(&a).unwrap();
        assert_eq!(which(&a).unwrap_err().kind(), std::io::ErrorKind::NotFound);
        std::fs::remove_dir_all(&t).unwrap();
    }
}

/// The room that [`reserve_note`] took, given back when the push ends without a note.
struct Room(PathBuf);

impl Drop for Room {
    fn drop(&mut self) {
        test_step("room");
        if !disk_hangs() {
            let _ = std::fs::remove_file(&self.0);
        }
    }
}

/// The room for the note, taken before anything is uploaded: a push that finds none then has stored nothing yet, and once its version is
/// stored the note is written over this.
#[must_use = "the room is given back when this is dropped"]
fn reserve_note(c: &Conf, here: &MadeDir) -> Result<Room> {
    let p = note_path(c, &here.path);
    let id = "0".repeat(64);
    let reserve = |room: Room, len: usize| -> Result<Room> {
        let mut f = std::fs::File::create(&room.0).at("can't create", &room.0)?;
        f.write_all(&vec![b' '; len]).and_then(|()| f.sync_all()).at("can't write", &room.0)?;
        Ok(room)
    };
    const NO_ROOM: &str = "there is no way to note which version this folder is about to be pushed as; nothing was uploaded";
    // (a marked folder's push writes the mark instead)
    if let Some(m) = going(&here.path) {
        let at = || Some(Was::Version(id.clone()));
        let len = note_bytes(&Mark { disks: Some(places::largest(&here.path).0), head_before: at(), stored_before: Some(id.clone()), word: Some(id.clone()), ..m.then.before(&id) })?.len();
        return reserve(Room(mark_path(c, &here.path).with_extension("tmp")), len).context(NO_ROOM);
    }
    // (the record as large as it can get: a version's id, and the path of a folder of part of the volume)
    let prefix = load_state_at(&state_path(c))?.get(&*here.path.to_string_lossy()).and_then(|f| f.prefix.clone());
    let tag = "0".repeat(32);
    let (places, places_tags) = places::largest(&here.path);
    let folder = Some(DirId { inode: u64::MAX, born_ns: i64::MIN, tag: tag.clone(), or_tag: Some(tag.clone()) });
    let then = FolderState { base: id.clone(), prefix_base: Some(id.clone()), prefix, client: tag.clone(), folder, old_tag: true, other_disks: Some(places), ..Default::default() };
    test_step("reserve");
    let room = Room(p.with_extension("publishing-tmp"));
    (|| -> Result<Room> {
        private_dir(p.parent().unwrap())?;
        stamp_entry(c, &here.path)?;
        // (its own two, and those of a push that was stopped before)
        let tags = tags_so_far(c, &here.path).len() + places_tags + 2;
        let len = note_of(c, here, &id, u64::MAX, then, vec![tag; tags])?.len();
        reserve(room, len)
    })().context(NO_ROOM)
}

/// `push --last-save`: the folder is given up after this push, with the disk that it is on.
struct LastSave {
    id: String,
    wait: std::time::Duration,
}

static LAST_SAVE: std::sync::OnceLock<LastSave> = std::sync::OnceLock::new();

fn last_save() -> Option<&'static LastSave> {
    LAST_SAVE.get()
}

fn parse_save_id(id: &str) -> std::result::Result<String, String> {
    if (1..=64).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_') {
        Ok(id.to_string())
    } else {
        Err("letters, digits, `-` and `_`, at most 64".into())
    }
}

/// What a push with --last-save couldn't do on this machine.
struct Unwritten {
    /// The first of it: a class as in `error`, and the words
    why: Option<(&'static str, String)>,
    /// The disk didn't answer in time: nothing there is touched any more, neither written nor taken away
    hung: bool,
}

static UNWRITTEN: std::sync::Mutex<Unwritten> = std::sync::Mutex::new(Unwritten { why: None, hung: false });

/// With --last-save, a step that only writes on this machine and fails is passed over (`None`). Else its result.
fn or_given_up<T>(done: Result<T>) -> Result<Option<T>> {
    match done {
        Err(e) if last_save().is_some() && !e.is::<Busy>() => {
            trace(&format!("given up: {}", redact::scrub(&format!("{e:#}"))));
            let mut to = UNWRITTEN.lock().unwrap_or_else(|e| e.into_inner());
            if to.why.is_none() {
                to.why = Some((local_class(&e).unwrap_or("other"), redact::scrub(&format!("{e:#}"))));
            }
            Ok(None)
        }
        done => done.map(Some),
    }
}

fn disk_hangs() -> bool {
    UNWRITTEN.lock().unwrap_or_else(|e| e.into_inner()).hung
}

/// Says that a push hasn't recorded the folder: with --last-save the first thing that stood in the way, or that the folder is marked ([`Mark`]).
fn say_not_recorded(dir: &Path, out: &mut Out) {
    let why = UNWRITTEN.lock().unwrap_or_else(|e| e.into_inner()).why.take();
    for line in not_recorded(dir, why, out) {
        say_err(&line);
    }
}

fn not_recorded(dir: &Path, why: Option<(&'static str, String)>, out: &mut Out) -> Vec<String> {
    let mark = going(dir);
    let (class, why) = why.unwrap_or_else(|| if mark.is_some() {
        ("not-on-disk", "an earlier command wrote into it, and its disk didn't say that it has all of that".to_string())
    } else {
        ("other", String::new())
    });
    let (has, then) = if last_save().is_some() {
        ("HEAD has all of the folder, but this machine's disk doesn't, or not for certain, so the folder", "This was its last push (--last-save): go on")
    } else {
        ("HEAD has all of the folder, but the folder", "It can't be synced any more: go on")
    };
    let mut said = vec![format!("sb-cloud: warning: {has} isn't recorded as having that version: {why}. {then} in a new folder, pulled from HEAD")];
    out.put("not_recorded", serde_json::json!({"error": class, "why": why}));
    if let Some(m) = mark.filter(|m| last_save().is_some() && m.restarted).map(|m| m.then) {
        let head = match m.head_before {
            Some(Was::Version(id)) => Some(id),
            _ => None,
        };
        let was = match (&head, &m.stored_before) {
            (Some(id), _) => format!("The version before it is {id}"),
            (_, Some(id)) => format!("The volume had no HEAD before it; the last version that was stored is {id}"),
            _ => "There was no version before it".into(),
        };
        said.push(format!("sb-cloud: warning: the machine was started anew since that was written, or its disk mounted anew, or that can't be told: files that this push took from the folder can \
            be old, empty or gone. {was}"));
        let mut since = serde_json::json!({"head_before": head});
        if let (None, Some(id)) = (head, m.stored_before) {
            since["stored_before"] = id.into();
        }
        out.put("restarted_since_mark", since);
    }
    said
}

/// What a push with --last-save answers when the disk holds it up, or it is killed ([`limit`]): `say` puts it into the answer that there is so
/// far, and gives its lines for stderr and for stdout.
#[cfg(target_os = "linux")]
fn instead(out: &Out, code: i32, say: impl FnOnce(&mut Out) -> (Vec<String>, Option<String>)) -> limit::Answer {
    instead_of(out, |o| {
        let (err, line) = say(o);
        (code, err, line)
    })
}

#[cfg(target_os = "linux")]
fn instead_of(out: &Out, say: impl FnOnce(&mut Out) -> (i32, Vec<String>, Option<String>)) -> limit::Answer {
    let mut o = Out { json: out.json, obj: out.obj.clone(), opened: false };
    let (code, mut err, line) = say(&mut o);
    o.put_last();
    err.extend(put_unseen(&mut o));
    let plain = line.filter(|_| !o.json).map(|l| redact::scrub(&l) + "\n").unwrap_or_default();
    let last = progress::done_line(code, ended_with(&o));
    let mut b = vec![];
    let _ = o.done_to(&mut b);
    limit::Answer { last, out: plain + &String::from_utf8_lossy(&b), err: err.iter().map(|l| redact::scrub(l) + "\n").collect(), code }
}

/// From here on the push with --last-save may wait for this machine's disk, and HEAD isn't moved. `stored`: the version that a volume without a HEAD has by now.
#[cfg(target_os = "linux")]
fn may_wait(dir: &Path, stored: Option<&str>, out: &Out) {
    let Some(l) = last_save().filter(|_| limit::on()) else { return };
    let not_moved = |why: &str, class: &str| instead(out, 1, |o| {
        let mut said = vec![format!("sb-cloud: {}: {why}. HEAD isn't moved; nothing was committed", dir.display())];
        if let Some(id) = stored {
            said.push(format!("sb-cloud: what was read is stored as the version {id}, but the volume has no HEAD yet"));
            o.put("stored", id);
        }
        o.put("error", class);
        (said, None)
    });
    let late = not_moved(&format!("this machine's disk didn't answer within {} seconds", l.wait.as_secs()), "not-on-disk");
    limit::waits(late.clone(), not_moved(ENDED, "ended"), late);
}
#[cfg(not(target_os = "linux"))]
fn may_wait(_: &Path, _: Option<&str>, _: &Out) {}

const ENDED: &str = "the process that did the push was ended, by the system or by somebody, before it said how it went";

/// Runs `ask`, which waits for the storage alone, and touches nothing here: that isn't the disk's time.
fn storage_only<T>(ask: impl FnOnce() -> T) -> T {
    #[cfg(target_os = "linux")]
    return limit::storage(ask);
    #[cfg(not(target_os = "linux"))]
    ask()
}

/// The disk isn't waited for now.
fn waits_no_more() {
    #[cfg(target_os = "linux")]
    limit::goes_on();
}

/// Before HEAD is moved, with --last-save: returns only when it may be. Nobody may be there to say it any more, or the answer was given already.
#[cfg(target_os = "linux")]
fn may_move(dir: &Path, out: &Out) {
    if limit::on() {
        test_step("ask");
        limit::asks(not_known(dir, &format!("the storage didn't say within {} minutes what came of the push", limit::HEAD.as_secs() / 60), out), not_known(dir, ENDED, out));
        // (tests: nothing here touches a local disk until it is known what came of it)
        trace("HEAD may be moved");
        test_step("yes");
        test_pause("SBCLOUD_TEST_PAUSE_AFTER_YES");
    }
}
#[cfg(not(target_os = "linux"))]
fn may_move(_: &Path, _: &Out) {}

#[cfg(target_os = "linux")]
fn not_known(dir: &Path, why: &str, out: &Out) -> limit::Answer {
    instead(out, 1, |o| {
        (vec![format!("sb-cloud: {}", put_unknown(dir, why, o))], None)
    })
}

/// Whether HEAD was moved isn't known, for the reason `why`: puts that into the answer, and gives the text.
fn put_unknown(dir: &Path, why: &str, out: &mut Out) -> String {
    let id = last_save().map(|l| l.id.as_str()).unwrap_or_default();
    out.put("error", "head-unknown");
    out.put("last_save", id);
    // (a write that is still on its way can arrive after the answer)
    format!("{}: {why}. Whether HEAD was moved isn't known: it was if HEAD's `last_save` is {id} (`sb-cloud status --json`). If it isn't, ask again some minutes \
        later before you rely on it", dir.display())
}

/// What came of it, before anything here is touched. `stored`: the version that a volume without a HEAD has by now.
#[cfg(target_os = "linux")]
fn came_of_it(dir: &Path, published: &Result<Published>, stored: Option<&str>, then: &str, out: &Out) {
    let Some(l) = last_save().filter(|_| limit::on()) else { return };
    trace("it is known what came of HEAD");
    match published {
        Ok(Published::Head(new)) => has_it(dir, new, l, out, |o| o.put("head", new)),
        Ok(Published::Lost) => will_end(&Ok(Err(Stale(StaleReason::Moved, format!("{}: someone pushed first (while we uploaded). {then}", dir.display())))), dir, out),
        Ok(Published::Refused(reason, why)) => {
            let mut o = Out { json: out.json, obj: out.obj.clone(), opened: false };
            if let Some(id) = stored.filter(|_| *reason != StaleReason::Moved) {
                o.put("stored", id);
            }
            will_end(&Ok(Err(Stale(*reason, format!("{}: {why}. HEAD isn't moved", dir.display())))), dir, &o);
        }
        // (`push_held` says it: this is what it ends with)
        Err(_) => {}
    }
}
#[cfg(not(target_os = "linux"))]
fn came_of_it(_: &Path, _: &Result<Published>, _: Option<&str>, _: &str, _: &Out) {}

/// HEAD, `head`, has all of the folder, and what is left is this machine's, and to register the folder's version in the volume.
#[cfg(target_os = "linux")]
fn has_it(dir: &Path, head: &Head, l: &LastSave, out: &Out, put: impl Fn(&mut Out)) {
    let answer = |class, why: String| instead(out, 0, |o| {
        let (class, why) = UNWRITTEN.lock().unwrap_or_else(|e| e.into_inner()).why.clone().unwrap_or((class, why));
        let said = not_recorded(dir, Some((class, why)), o);
        put(o);
        (said, Some(format!("pushed {}: HEAD is {} (generation {})", dir.display(), short(&head.snapshot), head.generation)))
    });
    let late = answer("not-on-disk", format!("this machine's disk didn't answer within {} seconds, or the push was ended", l.wait.as_secs()));
    limit::waits(late.clone(), late, answer("other", format!("the storage didn't answer in time: all was ended {} minutes after HEAD was asked for", limit::HEAD.as_secs() / 60)));
}

/// What the push will end with, `done`, before anything here is touched again on the way to that end: said if the disk holds it up.
#[cfg(target_os = "linux")]
fn will_end(done: &Result<Result<(), Stale>>, dir: &Path, out: &Out) {
    if !limit::on() {
        return;
    }
    let answer = match done {
        // (`has_it`)
        Ok(Ok(())) => return,
        Ok(Err(Stale(reason, m))) => instead(out, 3, |o| {
            stale_put(*reason, o);
            (vec![format!("sb-cloud: {m}")], None)
        }),
        Err(e) => instead_of(out, |o| {
            let (code, said, line) = ended_by(e, Some(dir), false, o);
            (code, vec![said], line)
        }),
    };
    limit::waits(answer.clone(), answer.clone(), answer);
}
#[cfg(not(target_os = "linux"))]
fn will_end(_: &Result<Result<(), Stale>>, _: &Path, _: &Out) {}

/// What a command ends with that failed with `e`: puts it into the answer, and gives the exit code, the text for stderr, and a line for the plain
/// output. `last`: the folder of a push with --last-save. `deleting`: it is a forget, prune or squash.
fn ended_by(e: &anyhow::Error, last: Option<&Path>, deleting: bool, out: &mut Out) -> (i32, String, Option<String>) {
    // (an error may replace a stop already put on `out`, a HEAD problem found after it say (exit 5): only the
    //  reason of the error itself is left, and none if another folder is in its place by now)
    out.obj.remove("stale_reason");
    match e.downcast_ref::<Stale>() {
        Some(Stale(why, _)) if stopped_by(e).is_none() => out.put("stale_reason", why),
        _ => {}
    }
    let unknown = last.filter(|_| e.is::<HeadUnknown>()).map(|dir| put_unknown(dir, &format!("{e:#}"), out));
    // (every message through the redaction of the credentials, #1008)
    let full = redact::scrub(&unknown.clone().unwrap_or_else(|| format!("{e:#}")));
    let by = refusal::of(e);
    let said = match &by {
        Some(Refusal::Storage(why)) => format!("sb-cloud: {why}\nsb-cloud: {full}"),
        // (the path is said, whatever the words are)
        Some(Refusal::Local(Some(p))) if !full.contains(&*p.to_string_lossy()) => format!("sb-cloud: {full} ({})", plain_path(&refusal::full(p).to_string_lossy())),
        _ => format!("sb-cloud: {full}"),
    };
    if let Some(why) = ended_why(e, &by, access::over()) {
        out.put("ended", why);
    }
    // (the files: only on stdout, the list or the plain summary; the message above names none)
    let line = e.downcast_ref::<FileReport>().map(|r| r.put(out));
    let code = if let Some(problem) = e.downcast_ref::<HeadProblem>() {
        out.put("error", "head");
        out.put("head_problem", redact::scrub(&problem.to_string()));
        5
    } else if deleting {
        // (forget, prune and squash: --json says what stopped them as a fixed class, never a raw error; the
        //  message is on stderr)
        out.put("error", e.downcast_ref::<prune::Stop>().map(|s| s.class).unwrap_or("failed"));
        if e.downcast_ref::<prune::Stop>().is_some_and(|s| s.class == "usage") { 2 } else { 1 }
    } else {
        if let Some(st) = e.downcast_ref::<prune::Stop>() {
            // (another command stopped by the volume's lease or the server's clock, repair-head --apply's among
            //  them: the same fixed class (lease-held, lease-refused, lease-lost, ...), the message on stderr)
            out.put("error", st.class);
        } else if unknown.is_none() {
            // (a disk here without room is a class of its own: trying again doesn't help, and nobody else has pushed)
            let by = e.downcast_ref::<FileReport>().and_then(|r| r.refused()).map(|p| Refusal::Local(Some(p))).or(by);
            match (local_class(e), by) {
                (Some(class), _) => out.put("error", class),
                (_, Some(Refusal::Local(Some(p)))) => {
                    // (this machine's own system refused: getting other credentials doesn't help)
                    out.put("error", "local-refused");
                    out.put("path", redact::scrub(&refusal::full(&p).to_string_lossy()));
                }
                (_, by) => {
                    out.put("error", redact::scrub(&e.to_string()));
                    if let Some(Refusal::Storage(why)) = by {
                        out.put("credentials_refused", why);
                    }
                }
            }
        }
        put_stopped(e, out);
        1
    };
    (code, said, line)
}

/// For whoever runs this program, as `ended`: "access" (it ended and wasn't renewed: go on with new access), "refused" (the
/// storage refused the credentials), "line" (the storage wasn't reached, or too slowly: later). None: anything else. By the
/// error that ended the command alone: `over`, that some request was given up for want of access, only tells more of a
/// request that this error is about.
fn ended_why(e: &anyhow::Error, by: &Option<Refusal>, over: bool) -> Option<&'static str> {
    match by {
        _ if local_class(e).is_some() => None,
        Some(Refusal::Storage(_)) => Some("refused"),
        // (a request may have run out of time while it waited for access)
        Some(Refusal::Unsent | Refusal::Unanswered) if over => Some("access"),
        Some(Refusal::Unanswered) => Some("line"),
        // (Unsent, and it isn't over: the credential file here can't be read)
        Some(Refusal::Unsent | Refusal::Local(_)) | None => None,
    }
}

/// The class in `error` of a failure of this machine's own disks.
fn local_class(e: &anyhow::Error) -> Option<&'static str> {
    let read_only = || e.chain().any(|e| e.downcast_ref::<std::io::Error>().is_some_and(|e| e.kind() == std::io::ErrorKind::ReadOnlyFilesystem));
    // (first: the system says "no space" of it too)
    if e.is::<AttributeTooLarge>() {
        Some("attribute-too-large")
    } else if no_space(e) {
        Some("disk-full")
    } else if e.is::<NotOnDisk>() || e.is::<Unsure>() || read_only() {
        Some("not-on-disk")
    } else {
        None
    }
}

/// Gives the entry of `dir` a stamp ([`FolderState::stamp`]) when an older version wrote it: only then does the note say of which.
fn stamp_entry(c: &Conf, dir: &Path) -> Result<()> {
    let p = state_path(c);
    let _lock = state_lock(&p)?;
    let mut st = raw_states(c)?;
    match st.get_mut(&*dir.to_string_lossy()).and_then(|e| e.as_object_mut()) {
        Some(e) if !e.contains_key("stamp") => drop(e.insert("stamp".into(), index::now_ns().into())),
        _ => return Ok(()),
    }
    write_states(&p, &st)
}

fn note_of(c: &Conf, here: &MadeDir, id: &str, generation: u64, mut then: FolderState, tags: Vec<String>) -> Result<Vec<u8>> {
    then.state_version = STATE_VERSION;
    let (dir, was) = (here.path.to_string_lossy().into_owned(), raw_state(c, &here.path)?);
    // (the folder that was read, held since, whatever is at its path by now)
    let is = stat_which(here.held.as_deref(), &here.path, true).unwrap_or_default();
    note_bytes(&Publishing { is, dir, snapshot: id.to_string(), generation, others: others_entries(c, &here.path).ok(), was, then, tags })
}

/// Notes that the folder `here` is about to be published as `new` in place of the version `head`, after which its record is `then` (see
/// [`Publishing`]; for a marked folder in its [`Mark`]). When this fails, HEAD must not be moved, but for a push with --last-save.
fn note_publishing(c: &Conf, here: &MadeDir, head: Option<&str>, new: &Head, then: FolderState) -> Result<Noted> {
    let p = note_path(c, &here.path);
    // (what a push makes HEAD is what the folder has, with what it kept of HEAD; a merge has others' changes too)
    if version_of(&then) == Some(&*new.snapshot) {
        places::also(&here.path, &new.snapshot);
    }
    mkdir_race_hook("noted", &here.path);
    if other_there(here) {
        let rel = then.prefix.clone().unwrap_or_default();
        return Err(replaced(c, here, &rel, None).context("nothing was pushed"));
    }
    mkdir_race_hook("noting", &here.path);
    let marked = going(&here.path);
    // (after the last read: what the version has of each file is there from now on. Whatever was written since is only newer. What the
    //  disk of a marked folder says changes nothing: with --last-save it is asked for whether it answers at all)
    if marked.is_none() || last_save().is_some() {
        let said = files_on_disk(here);
        if let (Err(e), None) = (&said, last_save()) {
            // (what this folder has is stored: a repair can make it HEAD, that of a volume that had none, say. For a merge that is the folder's
            //  own side: the merged version has others' changes too, which the folder doesn't)
            set_mark(c, here, e, Mark::new(c, here, then.prefix.clone(), had_now(c, here, head)).before(then.prefix_base.as_ref().unwrap_or(&then.base)));
        }
        let had_all = or_given_up(said.context(if last_save().is_some() { "the folder's own disk" } else { "HEAD isn't moved; nothing was committed" }))?.is_some();
        if had_all && marked.is_none() {
            return note_push(c, here, head, new, then, &p);
        }
        // (~/.sb-cloud can be on the same disk: not even its state is read for a mark that couldn't be written)
        if disk_hangs() {
            if marked.is_none() {
                say_unmarked(here, ", which isn't written to any more either");
            }
            return Ok(Noted::Hangs);
        }
    }
    // (HEAD's next version stands in the mark before it is HEAD: a push that is killed right after goes on from there. Nothing else of
    //  what only a push that gets to HEAD may change: see `pushed`)
    let (next, mark) = marked.map_or_else(|| (None, Mark::new(c, here, then.prefix, had_now(c, here, head))), |m| (m.now.next, m.then));
    let mark = mark.before(&new.snapshot);
    let earlier = Mark { next, ..mark.clone() };
    test_step("mark");
    let done = write_mark(c, here, &mark)
        .inspect_err(|e| if going(&here.path).is_none() { say_unmarked(here, &format!(" ({e:#})")) })
        .context(if last_save().is_some() { "it couldn't be noted what was pushed" } else {
            "HEAD isn't moved, since it couldn't be noted that this folder is about to be; nothing was committed" });
    // (as in `note_push`)
    if done.is_err() {
        put_mark_back(c, here, &earlier);
    }
    or_given_up(done)?;
    Ok(Noted::Marked(Box::new(earlier)))
}

fn note_push(c: &Conf, here: &MadeDir, head: Option<&str>, new: &Head, then: FolderState, p: &Path) -> Result<Noted> {
    const NOT_NOTED: &str = "HEAD isn't moved, since it couldn't be noted that this folder is about to be; nothing was committed";
    test_step("note");
    let earlier = match or_given_up(earlier_note(c, &here.path, head, p).context(if last_save().is_some() { "it couldn't be noted what was pushed" } else { NOT_NOTED }))? {
        Some(earlier) => earlier,
        // (and what that one says still holds)
        None => return Ok(Noted::No),
    };
    let before = (tagged(&here.path), places::tagged_places(&here.path));
    let done = note_and_tag(c, here, &new.snapshot, new.generation, then, p)
        .context(if last_save().is_some() { "it couldn't be noted what was pushed" } else { NOT_NOTED });
    // (it can be there all the same, when only the directory couldn't be synced, or the folder's tag: HEAD never was that)
    if done.is_err() && matches!(read_note(p), Ok(Some(n)) if n.snapshot == new.snapshot) {
        unnote(c, here, earlier.as_deref(), &before);
    }
    Ok(if or_given_up(done)?.is_some() { Noted::Yes(earlier, before) } else { Noted::No })
}

/// The tags that an earlier note gives the folder's entry, when HEAD never had what that note says.
fn tags_so_far(c: &Conf, dir: &Path) -> Vec<String> {
    read_note(&note_path(c, dir)).ok().flatten().map(|n| n.tags).unwrap_or_default()
}

/// Writes the note `p` ([`Publishing`]), and gives the folder its tag. Both are on the disk when this returns: the note first, since the folder's entry
/// would no longer be its own with that tag alone.
fn note_and_tag(c: &Conf, here: &MadeDir, id: &str, generation: u64, mut then: FolderState, p: &Path) -> Result<()> {
    then.client = client_of(c, &here.path)?;
    #[cfg(not(target_os = "linux"))]
    return note_of(c, here, id, generation, then, vec![]).and_then(|note| write_whole(p, &p.with_extension("publishing-tmp"), &note));
    #[cfg(target_os = "linux")]
    {
        let had = tagged(&here.path);
        // (all that an earlier note has too: which of them is on the disk after a power failure isn't known)
        let mut tags = tags_so_far(c, &here.path);
        tags.extend(had.filter(|had| !tags.contains(had)));
        tags.extend(places::tags(&here.path));
        let next = next_tag(here, &then.client, path_mark(c, &then).as_deref(), false)?;
        let new = match next {
            NextTag::New(id) => Some(id),
            NextTag::Old(id, why) => {
                say_old_tag(&here.path, &why);
                (then.folder, then.old_tag) = (Some(id), true);
                None
            }
            // (then the entry gets no version: see `set_state_as`)
            NextTag::No(_) => None,
        };
        if let Some(id) = &new {
            then.folder = Some(id.clone());
        }
        // (the disks in it get the same one, and another when the folder has none. So they do in a folder that isn't the entry's, an older copy of it, say:
        //  with its new tag among `tags` it would be the entry's while HEAD never has this version, and what it lacks deleted)
        let other = SETTLED.lock().unwrap_or_else(|e| e.into_inner()).get(&*here.path.to_string_lossy()).is_some_and(|f| f.not == Some(NotBy::Another));
        let tag = new.as_ref().filter(|_| !other).map_or_else(random_name, |id| id.tag.clone());
        let (places, give) = places::next(&here.path, &then.client, version_of(&then), &tag, false)?;
        then.other_disks = Some(places);
        tags.push(tag);
        let write = |then: &FolderState| note_of(c, here, id, generation, then.clone(), tags.clone()).and_then(|note| write_whole(p, &p.with_extension("publishing-tmp"), &note));
        write(&then)?;
        let mut unsure = false;
        if let Some(mut id) = new {
            if !give_tag(here, &then.client, &mut id, false)? {
                say_old_tag(&here.path, "it isn't sure that the new one is on the disk");
                (then.folder, then.old_tag) = (Some(id), true);
                unsure = true;
            }
        }
        unsure |= places::give(&here.path, &then.client, &give, then.other_disks.as_mut().expect("just set"), false)?;
        if unsure {
            write(&then)?;
        }
        Ok(())
    }
}

/// The note that is there, for [`unnote`], before a push that is about to replace the version `head` writes its own over it. HEAD had, or
/// may have had, what that note says, and the folder's entry is older: if this push doesn't get to HEAD, its note says nothing, and by the
/// entry the next sync would take out again what others have put back since. So the entry loses its version first, and the folder has no
/// base until one is recorded. Not when HEAD never had what the note says: then the entry is right.
fn earlier_note(c: &Conf, dir: &Path, head: Option<&str>, p: &Path) -> Result<Option<Vec<u8>>> {
    let was = match read_note(p) {
        Ok(None) => return Ok(None),
        Ok(Some(note)) => Some(note),
        Err(_) => None,
    };
    // (looked at when this command began: HEAD is still the same if this push gets there)
    let never = |note: &Publishing| matches!(&*NEVER_HEAD.lock().unwrap_or_else(|e| e.into_inner()), Some((id, then)) if *id == note.snapshot && head == Some(then));
    if let Some(note) = &was {
        if note.dir != dir.to_string_lossy() || note.was != raw_state(c, dir)? {
            // (of another entry: it says nothing any more, see `settle`)
            return Ok(None);
        }
        if never(note) {
            return Ok(std::fs::read(p).ok());
        }
    }
    lose_base(c, dir)?;
    // (put back, it is of the entry as it is now)
    let entry = raw_state(c, dir)?;
    was.map(|note| note_bytes(&Publishing { was: entry, ..note })).transpose()
}

/// Takes the version out of the folder's entry: it has no base then, as after a pull that couldn't be recorded.
fn lose_base(c: &Conf, dir: &Path) -> Result<()> {
    let (p, key) = (state_path(c), dir.to_string_lossy().to_string());
    let _lock = state_lock(&p)?;
    let (mut st, entry) = (raw_states(c)?, load_state_at(&p)?.remove(&key));
    let Some(mut f) = entry.filter(|f| if is_partial(f) { f.prefix_base.is_some() } else { !f.base.is_empty() }) else { return Ok(()) };
    if is_partial(&f) {
        f.prefix_base = None;
    } else {
        f.base = String::new();
    }
    f.stamp = Some(index::now_ns());
    st.insert(key, serde_json::to_value(f)?);
    write_states(&p, &st)?;
    test_step("lost");
    Ok(())
}

/// The tag of the folder, and those of the disks in it ([`places`]).
type HadTags = (Option<String>, BTreeMap<PathBuf, String>);

/// What became of [`note_publishing`]: with --last-save, HEAD moves in any case.
enum Noted {
    /// With the note that was there, and the folder's tag then, for [`unnote`]
    Yes(Option<Vec<u8>>, HadTags),
    /// It couldn't be written
    No,
    /// The folder's disk doesn't answer: nothing is read or written here any more
    Hangs,
    /// The folder is marked, and isn't recorded: with the mark as it is when the version doesn't become HEAD, which names the version
    /// that the push before was about to make HEAD, and still has what is stored
    Marked(Box<Mark>),
}

impl Noted {
    /// The version didn't become HEAD.
    fn undo(&self, c: &Conf, here: &MadeDir) {
        test_step("undo");
        match self {
            Noted::Yes(earlier, tags) => unnote(c, here, earlier.as_deref(), tags),
            Noted::Marked(earlier) => put_mark_back(c, here, earlier),
            Noted::No | Noted::Hangs => {}
        }
    }
}

/// The version that was noted didn't become HEAD: an earlier note that nothing had settled yet (see [`settle`]) is there again.
/// (Not when the command is killed before it knows: then the later note is there, of a version that HEAD never was)
/// The folder gets back the tag that it had, `tag`. Where that can't be done, the note stays when there was none before (HEAD never had what it says, so
/// the folder's entry counts by it), and an earlier one names the newer tag too.
fn unnote(c: &Conf, here: &MadeDir, earlier: Option<&[u8]>, tags: &HadTags) {
    let (p, tag) = (note_path(c, &here.path), tags.0.as_deref());
    if let (false, Ok(Some(note))) = (tags.1.is_empty(), read_note(&p)) {
        places::give_back(&here.path, &note.then.client, &tags.1);
    }
    let mut earlier = earlier.map(<[u8]>::to_vec);
    if let (Some(tag), Ok(Some(note))) = (tag, read_note(&p)) {
        let now = || read_tag(here, &note.then.client).ok().flatten();
        let back = if now().as_deref() == Some(tag) { Ok(()) } else { write_tag(here, &note.then.client, tag) }.and_then(|()| flush_tag(here));
        let now = now();
        if back.is_ok() {
            set_tagged(&here.path, Some(tag.to_string()));
        } else if let (Some(now), true) = (now, earlier.is_some()) {
            let both = || -> Option<Vec<u8>> {
                let mut old: Publishing = serde_json::from_slice(earlier.as_ref()?.get(65..)?).ok()?;
                if let Some(id) = old.then.folder.as_mut().filter(|id| id.tag == tag && now != tag) {
                    id.or_tag = Some(now.clone());
                }
                old.tags.push(now.clone());
                note_bytes(&old).ok()
            };
            earlier = both().or(earlier.clone());
        } else {
            return;
        }
    }
    let earlier = earlier.as_deref();
    if !earlier.is_some_and(|b| write_whole(&p, &p.with_extension("publishing-tmp"), b).is_ok() || std::fs::read(&p).is_ok_and(|now| now == b)) {
        drop_note(c, &here.path);
    }
}

/// The note of `dir` says nothing any more: the folder has a new record, with a version. ([`settle`] deletes it too.)
fn drop_note(c: &Conf, dir: &Path) {
    SETTLED.lock().unwrap_or_else(|e| e.into_inner()).remove(&*dir.to_string_lossy());
    let _ = std::fs::remove_file(note_path(c, dir));
}

/// Goes by the note that an earlier command left of the folder `dir` ([`Publishing`]), if HEAD has, or had since, the very version it
/// names, by its full id: the folder is recorded as that command would have done it, with `write` (the caller holds the folder's lock)
/// in the state file, else for this command only. A note of a version that was never published says nothing: whatever HEAD is now is
/// somebody else's. Nor does one that is damaged, and then this says so. `anew`: the command doesn't go by what the folder last matched
/// (a pull, or a push that takes the folder's files whatever HEAD has).
///
/// What can pass stops a command that would go by the older record, since it would take out again what others have put back since that
/// push; and it leaves the note, which is deleted only when it can't say anything any more: damaged, or with another entry for the
/// folder. (No pull's mark is there then that may still be taken back: that one has the folder's lock)
/// Returns whether that push may be in HEAD, though this couldn't tell: then the folder's record may say an older version than the folder has.
///
/// And whether the folder's entry is of the folder that is there, for every command that goes by one: see [`by_entry`]. `old_tag`: also with a
/// tag that couldn't be renewed ([`FolderState::old_tag`]).
fn settle(s: &Session, dir: &Path, write: bool, anew: bool, old_tag: bool) -> Result<bool> {
    // (asked anew each time: a sync that pushes goes by it otherwise than the push)
    set_tagged(dir, None);
    test_pause("SBCLOUD_TEST_PAUSE_JUDGE");
    // (and of one folder: from here on this command reads no other one there, see `inside`, nor goes on with one, see `hold_seen`)
    set_opened(dir, hold_dir(dir).ok().as_ref());
    test_pause("SBCLOUD_TEST_PAUSE_MARK");
    {
        let mut all = SETTLED.lock().unwrap_or_else(|e| e.into_inner());
        if all.get(&*dir.to_string_lossy()).is_some_and(|f| f.not.is_some()) {
            all.remove(&*dir.to_string_lossy());
        }
    }
    // (a marked folder isn't recorded, and what is noted stays as it is)
    if let Some(mark) = mark_of(s.c, dir) {
        // (a command that goes by it has asked before, and found none: that was of another folder, which was at the path then)
        if write {
            return Err(marked(s.c, dir, mark));
        }
        by_mark(s, dir, &mark, false)?;
        return Ok(false);
    }
    let mut tags = vec![];
    let untold = settle_note(s, dir, write, anew, &mut tags)?;
    let done = SETTLED.lock().unwrap_or_else(|e| e.into_inner()).get(&*dir.to_string_lossy()).is_some_and(|f| f.not.is_some());
    if !done {
        by_entry(s.c, dir, &tags, anew, old_tag)?;
    }
    // (and the disks in the folder, by the entry that is gone by: see `places`)
    let key = dir.to_string_lossy();
    let settled = SETTLED.lock().unwrap_or_else(|e| e.into_inner()).get(&*key).cloned();
    let entry = match settled.map_or_else(|| load_state_at(&state_path(s.c)).map(|mut all| all.remove(&*key)), |f| Ok(Some(f))) {
        // (as in `by_entry`)
        Err(_) if anew => None,
        entry => entry?,
    };
    places::judge(dir, entry.as_ref().filter(|f| !f.aside && (f.not.is_none() && version_of(f).is_some() || f.was_disks.is_some())), &tags, old_tag)?;
    Ok(untold)
}

/// [`settle`], for the note. `tags`: those with which the folder is still that of its entry, by a note whose version HEAD never had.
fn settle_note(s: &Session, dir: &Path, write: bool, anew: bool, tags: &mut Vec<String>) -> Result<bool> {
    let p = note_path(s.c, dir);
    let warn = |why: String| {
        say_err(&format!("sb-cloud: warning: what an earlier push of this folder noted ({}) {why}, so it isn't gone by: if HEAD has that push, it \
                          counts as somebody else's", p.display()));
    };
    // (one that only reads says it, and goes on)
    let unread = |why: anyhow::Error| {
        if write && !anew {
            return Err(said!(why, "an earlier push of {} was stopped before it was recorded here, and what it noted can't be used now: {why}. Nothing \
                                   was changed. Run it again once that is put right", dir.display()));
        }
        warn(format!("can't be used now ({why})"));
        Ok(true)
    };
    let mut note = match read_note(&p) {
        Ok(None) => return Ok(false),
        Err(NoteError::Unread(e)) => return unread(said!(e, "{} can't be read ({e})", p.display())),
        Ok(Some(n)) if n.dir == dir.to_string_lossy() && raw_state(s.c, dir)? == n.was => n,
        void => {
            if void.is_err() {
                warn("is damaged".into());
            }
            if write {
                drop_note(s.c, dir);
            }
            return Ok(false);
        }
    };
    // (another folder there has nothing of what was pushed, and the entry isn't of it either: by that older version it would take out what
    //  others have put back since. So this command takes it for one without a base; entry and note stay, since the folder that was pushed
    //  may come back. With --fail-on-empty an empty one is the place of a disk that isn't mounted, and isn't filled: see `replaced`)
    // (nor has an older copy of that very folder, by its tag. One of the entry's is that folder too, when it was stopped before it got the new one)
    let tag = tag_there(dir, &note.then.client)?;
    let there = which_held(dir).unwrap_or_default();
    let is_one = |tags: Vec<&str>| same_one(&Told { inode: note.is.0, born: ns(note.is.1), tags: Some(tags), ..Default::default() }, &Now::of(there, tag.as_deref(), None));
    let then_has = is_one(note.then.folder.iter().flat_map(|id| id.tags()).collect());
    let entry_has = is_one(note.tags.iter().map(|t| &**t).chain(note.was.as_ref().and_then(|e| e.pointer("/folder/tag")?.as_str())).collect());
    if !then_has && !entry_has {
        if opened(dir).is_some() || dir.exists() {
            another(dir, note.then, anew);
        }
        return Ok(true);
    }
    // (when what the note says can't be told, a pull or a push with --force goes on: the folder is the one of the entry all the same, with a later tag,
    //  if it was that when it was pushed)
    if then_has && entry_has {
        tags.extend(tag.clone());
    }
    let had = was_head(s, &note.snapshot, note.generation).with_context(|| format!("an earlier push of {} was stopped before it was recorded here, \
                       and it couldn't be read whether HEAD has had its version {}; nothing was changed. Run it again", dir.display(), short(&note.snapshot)))?;
    // (gone on with the version from before that push, what others have put back since would be taken out again)
    let untold = |why: &str| {
        if anew {
            return Ok(true);
        }
        let prefix = note.then.prefix.as_deref();
        let next = match prefix.and_then(|p| head_lacks(s, p)) {
            Some(l) => format!("{}. {}", l.is(), l.way_on(dir, None)),
            None => format!("Pull HEAD into a new folder ({}), compare the two, copy there the files you changed or added here (one that differs in HEAD too: \
                             put both changes together by hand), and go on in the new one", pull_new(prefix, dir, "NEW")),
        };
        bail!("an earlier push of {} was stopped before it was recorded here, and whether HEAD and this folder have had its version {} since can't be told: \
               {why}. Nothing was changed. {next}", dir.display(), short(&note.snapshot))
    };
    match had {
        // (HEAD has it, and this folder hasn't its tag: the one that was pushed got it before HEAD moved)
        Some(true) if !then_has => {
            another(dir, note.then, anew);
            return Ok(true);
        }
        Some(true) => {}
        // (not published yet: the note stays, for a write of HEAD that is still under way)
        Some(false) => {
            tags.clone_from(&note.tags);
            // (with no HEAD at all, it may have been)
            *NEVER_HEAD.lock().unwrap_or_else(|e| e.into_inner()) = s.head()?.head.as_ref().map(|h| (note.snapshot, h.snapshot.clone()));
            return Ok(false);
        }
        None => return untold("HEAD's history doesn't go back to it, or versions were removed from it"),
    }
    let others = match others_entries(s.c, dir) {
        Ok(now) => now,
        Err(e) => return unread(said!(e, "whether another volume was pulled into the folder since isn't known: {e:#}")),
    };
    match &note.others {
        None => return untold("which folders were synced with the other volumes couldn't be read then, so another could have been pulled into this one"),
        // (an older version's entry has no stamp, and is the same when that one pulls the same version once more)
        Some(then) if *then != others || then.values().any(|e| e.get("stamp").is_none()) => return untold("another volume was pulled into this folder, or may have been"),
        Some(_) => {}
    }
    // (which of its two tags it has is known by now)
    if let (Some(id), Some(tag)) = (note.then.folder.as_mut(), tag) {
        note.then.old_tag |= id.tag != tag;
        *id = DirId { tag, or_tag: None, ..id.clone() };
    }
    if write && or_given_up(set_state_as(s.c, dir, None, note.then.clone(), true))?.is_some() {
        // (not recorded, and the note stays: what a pull, or a push that doesn't go by it, does then is as when it couldn't be told)
        let pending = matches!(*UNBASED.lock().unwrap_or_else(|e| e.into_inner()), Some(Unbased::Noted));
        if pending && anew {
            SETTLED.lock().unwrap_or_else(|e| e.into_inner()).remove(&note.dir);
        }
        return Ok(pending && anew);
    }
    SETTLED.lock().unwrap_or_else(|e| e.into_inner()).insert(note.dir, note.then);
    Ok(false)
}

/// Whether HEAD is the version `id`, or was at `generation`: another version stands there, or its place in HEAD's history has that id.
/// After a repair of HEAD (an older version with a new generation) the count leads further back than that place. Every version on the way
/// is compared, so one that is in the history is found; one that the repair has left out isn't in it any more, and what it had counts as
/// not published: the folder's changes since its last record are merged again. A walk that ends before the count does can't tell.
/// None: that can't be told, since the history doesn't go back so far, or versions were removed from it on the way.
fn was_head(s: &Session, id: &str, generation: u64) -> Result<Option<bool>> {
    let Some(h) = &s.head()?.head else { return Ok(Some(false)) };
    if h.snapshot == id || h.generation <= generation {
        return Ok(Some(h.snapshot == id));
    }
    with_ids!(s, repo => {
        let (mut cur, mut removed) = (snapshot(repo, &h.snapshot)?, false);
        for left in (0..h.generation - generation).rev() {
            // (named as the parent of the next one, whether it is still there or not)
            let Some(parent) = cur.parent else { return Ok(None) };
            if parent.to_hex().as_str() == id {
                return Ok(Some(true));
            }
            if left > 0 {
                let (older, gap) = history_step(s, repo, &cur)?;
                removed |= gap;
                let Some(older) = older else { return Ok(None) };
                cur = older;
            }
        }
        Ok(Some(false).filter(|_| !removed))
    })
}

/// Whether `e` is for want of room on a disk here: none left, for bytes or for files, or a quota's.
fn no_space(e: &anyhow::Error) -> bool {
    use std::io::ErrorKind::{QuotaExceeded, StorageFull};
    // (a pull that found too little before it began)
    if e.is::<NothingChanged>() {
        return true;
    }
    if e.chain().any(|e| e.downcast_ref::<std::io::Error>().is_some_and(|e| matches!(e.kind(), StorageFull | QuotaExceeded))) {
        return true;
    }
    // (what the system says of something else, of a file with such a name, say)
    if e.chain().any(|e| e.downcast_ref::<std::io::Error>().is_some_and(|e| e.raw_os_error().is_some())) {
        return false;
    }
    // (the library's errors arrive as text; and so do the local index's, which says it of some of its files only in general)
    let text = format!("{e:#}");
    let says = |t: &[&str]| t.iter().any(|t| text.contains(t));
    says(&["(os error 28)", "(os error 122)", "kind: StorageFull", "kind: QuotaExceeded", "`ENOSPC: ", "`EDQUOT: ", "database or disk is full"])
        || says(&["disk I/O error", "unable to open database file"]) && none_free(&Path::new(&home_dir()).join(".sb-cloud"))
}

/// Whether the disk of `at` has no byte or no inode left.
#[cfg(unix)]
fn none_free(at: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    let Ok(p) = std::ffi::CString::new(at.as_os_str().as_bytes()) else { return false };
    // SAFETY: a C string, and a struct of numbers that the call fills.
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    let done = unsafe { libc::statvfs(p.as_ptr(), &mut st) } == 0;
    // (one that doesn't count its inodes says it has none)
    done && (st.f_bavail == 0 || st.f_files > 0 && st.f_favail == 0)
}
#[cfg(not(unix))]
fn none_free(_: &Path) -> bool {
    false
}

/// What the folder's files hold is on their disks when this returns, whoever wrote them: before a record says which version the folder
/// has. After a power failure a file that isn't could be gone or empty beside that record, and the next sync would take that for the user's
/// own change. (The record is synced too, see [`write_whole`].)
///
/// Every filesystem that lies in the folder, as a whole: which files were written lately isn't known, and a million of them would be a
/// million calls. So this also waits for what other programs have written there.
///
/// What it can't tell: syncfs(2) says since Linux 5.8 that a write failed, and only waits before that; it says so once to each descriptor, of
/// what failed since that was opened, or before if nobody was told yet (`errseq_t` in the kernel's documentation). So it is asked through
/// descriptors from before this command's first write ([`open_disks`]), and a write that failed earlier, and that another program was told
/// of, isn't seen. On other systems than Linux nothing here promises the order.
fn files_on_disk(here: &MadeDir) -> Result<()> {
    test_step("files");
    test_errno("SBCLOUD_TEST_FAIL_SYNCFS").map_or_else(|| filesystems_on_disk(here), |e| Err(e.into()))
        .with_context(|| NotOnDisk(here.path.clone()))
}

/// [`files_on_disk`] before `here` is recorded as `version` without a push of it, unless it is recorded as that already.
fn files_on_disk_for(c: &Conf, here: &MadeDir, version: &str) -> Result<()> {
    let was = load_state_checked(c)?.remove(&*here.path.to_string_lossy());
    if was.is_some_and(|f| if is_partial(&f) { f.prefix_base.as_deref() == Some(version) } else { f.base == version }) {
        return Ok(());
    }
    files_on_disk(here).inspect_err(|e| distrust(c, here, e, Some(Was::Version(version.to_string())))).context(NOT_RECORDED)
}

const NOT_RECORDED: &str = "the folder isn't recorded as synced";

/// The mark of a folder that a command wrote into, or read, and whose disk didn't say that it has all of it ([`files_on_disk`]). The system
/// tells of a write that failed once: the same command again would find all well, and record the folder, while its files can be old, empty or
/// gone after the machine's next start. So the folder isn't recorded any more, by no command: a sync, a merge and a pull into it stop. What it
/// shows now is still likely right, so a push brings it to HEAD, by this in place of the record, until the machine was started anew.
///
/// The mark stays as long as that folder is there; the first record of another one at its place takes it away.
#[derive(Serialize, Deserialize, Clone, Default)]
struct Mark {
    /// The folder's path, for a --delete of any volume that would reach it ([`not_marked_ones`])
    dir: String,
    /// As in [`Publishing`]. None: not known, so any folder at the place is taken for it.
    is: Option<(u64, Option<u64>)>,
    /// The tag that the folder has, for the entry with the id `client`: `had` and `next` are only the versions of that very one ([`same_one`]). None: it had none
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tag: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    client: String,
    /// The mount that it was on ([`mount_of`]), while its disk was still the one that didn't say that it has the files: with another one it is as after another start of the
    /// machine. (What marks the folder, and its pushes from then on, give it no new tag, so an older copy can have the same one: only the mount tells them apart.) None: not known
    #[serde(default, skip_serializing_if = "Option::is_none")]
    mount: Option<String>,
    /// Which start of the machine it was ([`system_start`]). None: not known, and counts as another one.
    start: Option<String>,
    /// The path of the volume that the folder is for (None: all of it)
    prefix: Option<String>,
    /// What the folder had: only ever a version that it matched, or that it made HEAD itself. None: not known
    had: Option<Was>,
    /// The version that a push of the folder was about to make HEAD
    next: Option<String>,
    /// HEAD before the first push since the machine was started anew
    head_before: Option<Was>,
    /// While the volume has no HEAD: the versions that this folder's pushes have stored, and what the later ones carry as a tag, so that
    /// one that is killed before it is in this list is known too ([`own_versions`])
    stored: Vec<String>,
    word: Option<String>,
    /// The last of them from before the first push since the machine was started anew
    stored_before: Option<String>,
    /// The other disks in it, for `next` and `had` alike: the folder's record is of an older version. None: not known ([`places::for_mark`])
    #[serde(skip_serializing_if = "Option::is_none")]
    disks: Option<Vec<places::Place>>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq)]
enum Was {
    /// Its full id
    Version(String),
    /// The volume had no HEAD
    NoHead,
}

impl Was {
    fn at(head: Option<&str>) -> Self {
        head.map_or(Was::NoHead, |id| Was::Version(id.to_string()))
    }
}

impl Mark {
    fn new(c: &Conf, here: &MadeDir, prefix: Option<String>, had: Option<Was>) -> Self {
        Mark { dir: here.path.to_string_lossy().into_owned(), start: system_start(), prefix, had, ..Default::default() }.of(c, here)
    }

    /// The same, of the folder `here`. (Not once the disk didn't answer in time: it isn't asked anything any more, and the mark isn't written either)
    fn of(self, c: &Conf, here: &MadeDir) -> Self {
        if disk_hangs() {
            return self;
        }
        let entry = || load_state_at(&state_path(c)).ok()?.remove(&*here.path.to_string_lossy());
        let client = Some(self.client.clone()).filter(|id| !id.is_empty()).or_else(|| Some(entry()?.client)).unwrap_or_default();
        let is = here.held.as_deref().and_then(|f| stat_which(Some(f), &here.path, true).ok());
        let tag = read_tag(here, &client).ok().flatten();
        Mark { is, tag, client, mount: mount_of(here), ..self }
    }

    /// Whether it is of the folder that is at `dir`. (One that an earlier sb-cloud wrote doesn't say)
    fn is_of(&self, dir: &Path) -> bool {
        let (Some(is), Ok(here)) = (self.is, held_or_there(dir)) else { return false };
        let tag = read_tag(&here, &self.client).ok().flatten();
        let mount = mount_of(&here);
        same_one(&Told { inode: is.0, born: ns(is.1), tags: self.tag.as_deref().map(|t| vec![t]), mount: self.mount.as_deref() },
            &Now::of(stat_which(here.held.as_deref(), dir, true).unwrap_or_default(), tag.as_deref(), mount.as_deref()))
    }

    /// With the version `id`, which is stored and is about to be HEAD
    fn before(mut self, id: &str) -> Self {
        self.next = Some(id.to_string());
        if self.had == Some(Was::NoHead) {
            self.stored.push(id.to_string());
            self.word.get_or_insert_with(random_name);
        } else {
            (self.stored, self.word, self.stored_before) = Default::default();
        }
        self
    }

    /// Whether a push of the marked folder stored `v`, while the volume had no HEAD
    fn stored_it(&self, v: &SnapshotFile) -> bool {
        self.stored.iter().any(|id| *id == v.id.to_hex().as_str()) || self.word.as_ref().is_some_and(|w| v.tags.contains(w))
    }

    /// Whether the folder can be as its disk had it, without what that didn't take, or an older copy: after another start of the machine, or on another mount; or that can't be told.
    fn restarted(&self, dir: &Path) -> bool {
        let anew = || self.mount.is_none() || held_or_there(dir).ok().and_then(|here| mount_of(&here)) != self.mount;
        self.start.is_none() || self.start != system_start() || cfg!(target_os = "linux") && anew()
    }
}

/// The machine's start as the system names it: another id each time.
fn system_start() -> Option<String> {
    #[cfg(feature = "test-index-hooks")]
    if let Ok(id) = std::env::var("SBCLOUD_TEST_BOOT_ID") {
        return Some(id).filter(|id| !id.is_empty());
    }
    std::fs::read_to_string("/proc/sys/kernel/random/boot_id").ok().map(|id| id.trim().to_string()).filter(|id| !id.is_empty())
}

fn mark_path(c: &Conf, dir: &Path) -> PathBuf {
    state_path(c).with_extension(format!("{}{MARK}", folder_id(dir)))
}

/// The mark that stands for the folder `dir`, if there is one. One that can't be read says nothing, and is of this folder for all that is known.
fn mark_of(c: &Conf, dir: &Path) -> Option<Mark> {
    let mark = read_noted::<Mark>(&mark_path(c, dir)).unwrap_or(Some(Mark::default()))?;
    let now = which_held(dir);
    if now.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return None;
    }
    let now = now.ok();
    Some(mark).filter(|m| m.is.is_none() || now.is_none() || m.is == now)
}

/// (Not once the disk didn't answer in time: nothing there is touched any more then)
fn write_mark(c: &Conf, here: &MadeDir, mark: &Mark) -> Result<()> {
    if disk_hangs() {
        return Ok(());
    }
    let p = mark_path(c, &here.path);
    let had = match &mark.had {
        Some(Was::Version(id)) => Some(&**id),
        _ => None,
    };
    let of: Vec<&str> = mark.next.as_deref().into_iter().chain(had).collect();
    let mark = Mark { disks: places::for_mark(&here.path, mark.disks.as_deref(), &of), ..mark.clone() };
    write_whole(&p, &p.with_extension("tmp"), &note_bytes(&mark)?)
}

/// The version that a push was about to make HEAD ([`note_publishing`]) didn't become it.
fn put_mark_back(c: &Conf, here: &MadeDir, earlier: &Mark) {
    let _ = write_mark(c, here, earlier);
}

/// Marks `here` when that is why `e` stopped a command. (Best effort: `e` says it in any case)
fn set_mark(c: &Conf, here: &MadeDir, e: &anyhow::Error, mark: Mark) {
    if e.is::<NotOnDisk>() {
        if let Err(e) = write_mark(c, here, &mark) {
            say_unmarked(here, &format!(" ({e:#})"));
        }
    }
}

/// The folder isn't marked, and should be: nothing keeps the next command from recording it.
static UNMARKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn say_unmarked(here: &MadeDir, why: &str) {
    if !UNMARKED.swap(true, std::sync::atomic::Ordering::Relaxed) {
        say_err(&format!("sb-cloud: warning: the disk of {} didn't say that it has the files, and that couldn't be noted in ~/.sb-cloud{why}. So the next command there \
            will find all well. Don't go on in that folder: files there can be old, empty or gone after the machine's next start", here.path.display()));
    }
}

/// [`set_mark`], for a folder that is synced as its record says.
fn distrust(c: &Conf, here: &MadeDir, e: &anyhow::Error, had: Option<Was>) {
    set_mark(c, here, e, Mark::new(c, here, folder_state(c, &here.path).and_then(|f| f.prefix), had));
}

/// What the folder of a push has while HEAD is `head`, by its record: whatever HEAD is, only a version that this folder matched.
fn had_now(c: &Conf, here: &MadeDir, head: Option<&str>) -> Option<Was> {
    if head.is_none() {
        return Some(Was::NoHead);
    }
    folder_state(c, &here.path).and_then(|f| if is_partial(&f) { f.prefix_base } else { Some(f.base) }).filter(|b| !b.is_empty()).map(Was::Version)
}

/// What a push of a marked folder goes by, and leaves.
#[derive(Clone)]
struct Going {
    now: Mark,
    /// What a push writes before HEAD moves (but for `next`, `stored` and `word`): true whatever becomes of it
    then: Mark,
    /// With --force
    force: bool,
    /// The machine was started anew since, or a push with --last-save has said so before
    restarted: bool,
}

static GOING: std::sync::Mutex<BTreeMap<PathBuf, Going>> = std::sync::Mutex::new(BTreeMap::new());

/// None: the folder isn't marked, or no push has asked ([`go_by_mark`]).
fn going(dir: &Path) -> Option<Going> {
    GOING.lock().unwrap_or_else(|e| e.into_inner()).get(dir).cloned()
}

/// What the mark of `dir` says that the folder has goes in place of its record, for this command: `next` if that is HEAD, else `had`. For a
/// path's folder, HEAD is any version that has the same at that path. Returns whether HEAD is one of the two, and whether that can be told. Of a folder that isn't
/// the one of the mark, an older copy of it, say, nothing is known, by its record neither, nor of the disks in it. `given_up`: it isn't asked ([`go_by_mark`]).
fn by_mark(s: &Session, dir: &Path, mark: &Mark, given_up: bool) -> Result<(bool, bool)> {
    let same = given_up || mark.is_of(dir);
    // (and what it says of the disks in it, see `places`)
    let mut entries = if same && mark.disks.is_some() { Default::default() } else { load_state_at(&state_path(s.c))? };
    let entry = entries.remove(&*dir.to_string_lossy());
    if !same {
        places::judge_marked(dir, places::unknown(mark.disks.clone()).as_deref(), entry.as_ref())?;
        // (whatever the entry says, or without one, the mark knows that this is a path's: never taken for the whole volume)
        let of_path = mark.prefix.as_deref().filter(|p| entry.as_ref().and_then(|f| f.prefix.as_deref()) != Some(*p)).map(|p| prefix_state(p, ""));
        if let Some(mut f) = of_path.or(entry) {
            // (it can be that very one, untouched, where nothing tells it from a copy)
            if is_partial(&f) && cfg!(target_os = "linux") && which_held(dir).is_ok_and(|at| at.1.is_none()) {
                f.untagged = Some(Untagged { why: NO_TIME.into(), never: true });
            }
            not_by(dir, f, NotBy::Another);
        }
        return Ok((false, false));
    }
    places::judge_marked(dir, mark.disks.as_deref(), entry.as_ref())?;
    let had = match &mark.had {
        Some(Was::Version(id)) => Some(id),
        _ => None,
    };
    let base = match &s.head()?.head {
        None => return Ok((mark.had.is_some(), mark.had.is_some())),
        Some(h) => {
            let mut mine = None;
            for id in mark.next.iter().chain(had) {
                let same = *id == h.snapshot || match &mark.prefix {
                    None => false,
                    Some(p) => {
                        let root = format!("{VOL}/{p}");
                        // (a version that never became HEAD may not be in the index that HEAD names)
                        !base_outside_head(s, id)? && with_trees!(s, r => subtree_at(r, &h.snapshot, &root)? == subtree_at(r, id, &root)?)
                    }
                };
                if same {
                    mine = Some(id);
                    break;
                }
            }
            mine
        }
    };
    let (mine, known) = (base.is_some(), base.is_some() || mark.had.is_some());
    if known {
        let id = base.or(had).cloned().unwrap_or_default();
        let f = match &mark.prefix {
            Some(p) => prefix_state(p, &id),
            None => FolderState { base: id, ..Default::default() },
        };
        SETTLED.lock().unwrap_or_else(|e| e.into_inner()).insert(dir.to_string_lossy().into_owned(), f);
    }
    Ok((mine, known))
}

/// For a push of the folder `dir`, whether it is marked; and refuses where such a folder isn't pushed: when the machine was started anew since
/// (but with --last-save, which says so), when what it had isn't known, and, for a `merge`, when HEAD has moved. --force goes on, always:
/// somebody has looked at the files.
fn go_by_mark(s: &Session, dir: &Path, force: bool, merge: bool) -> Result<bool> {
    test_pause("SBCLOUD_TEST_PAUSE_GO_BY_MARK");
    // (held first, as in `settle`)
    set_opened(dir, hold_dir(dir).ok().as_ref());
    test_pause("SBCLOUD_TEST_PAUSE_MARK");
    let Some(mut now) = mark_of(s.c, dir) else { return Ok(false) };
    let restarted = now.restarted(dir);
    // (a last save after another start of the machine: the folder is given up, as its disk has it, which can be with an older tag)
    let given_up = restarted && last_save().is_some() && !force;
    let same = given_up || now.is_of(dir);
    let (mine, known) = by_mark(s, dir, &now, given_up)?;
    test_pause("SBCLOUD_TEST_PAUSE_MARK_ASKED");
    if !force {
        let stop = |why| Err(Unsure { dir: dir.to_path_buf(), prefix: now.prefix.clone(), why }.into());
        if !known {
            return stop(if same || now.is.is_none() { Why::Unknown } else { Why::Another });
        }
        if restarted && last_save().is_none() {
            return stop(Why::Restarted);
        }
        if merge && !mine {
            return stop(Why::Moved);
        }
    }
    let head = s.head()?.head.as_ref().map(|h| h.snapshot.as_str());
    let first = restarted && now.head_before.is_none();
    let head_before = now.head_before.clone().or_else(|| first.then(|| Was::at(head)));
    let stored_before = if first { last_stored(s, &now)? } else { now.stored_before.clone() };
    if !same {
        // (what it was noted for is another one's, and HEAD can be that very version: nothing that is written from here on says it of this folder)
        now = Mark { had: None, next: None, disks: places::unknown(now.disks.clone()), ..now }.of(s.c, &open_there(dir).at("can't open", dir)?);
    }
    let then = Mark {
        dir: dir.to_string_lossy().into_owned(),
        prefix: now.prefix.clone().or_else(|| folder_state(s.c, dir).filter(|_| !known).and_then(|f| f.prefix)),
        had: if mine || head.is_none() { Some(Was::at(head)) } else { now.had.clone() },
        head_before: head_before.clone(),
        stored_before,
        ..now.clone()
    };
    let restarted = restarted || head_before.is_some();
    GOING.lock().unwrap_or_else(|e| e.into_inner()).insert(dir.to_path_buf(), Going { now, then, force, restarted });
    Ok(true)
}

/// While the volume has no HEAD: the last version that a push of the marked folder has stored.
fn last_stored(s: &Session, mark: &Mark) -> Result<Option<String>> {
    if s.head()?.head.is_some() || mark.had != Some(Was::NoHead) {
        return Ok(None);
    }
    let versions = s.c.open()?.get_all_snapshots().map_err(|e| said!(e, "{e}"))?;
    Ok(versions.into_iter().filter(|v| mark.stored_it(v)).max_by_key(|v| v.time.timestamp()).map(|v| v.id.to_hex().to_string()))
}

/// A push with --force of the marked folder `here` has made `head` HEAD, or found that HEAD, that version, has all of it: the next push needs no
/// --force then. (Not before: a push that didn't get to HEAD, however it ended, isn't somebody's word for the files after another start of
/// the machine. One that is killed between HEAD and this leaves a mark that says so: the next push asks for --force once more. Without
/// --force nothing is to change: `next` is HEAD)
fn pushed(c: &Conf, here: &MadeDir, head: &str) -> Result<()> {
    let Some(m) = going(&here.path).filter(|m| m.force) else { return Ok(()) };
    test_step("pushed");
    // (somebody who has looked at the files has the versions to look at too; a program that gives the folder up has the answer alone)
    let kept = last_save().is_some();
    write_mark(c, here, &Mark {
        start: system_start(),
        had: Some(Was::Version(head.to_string())),
        next: None,
        head_before: m.then.head_before.filter(|_| kept),
        stored_before: m.then.stored_before.filter(|_| kept),
        stored: vec![],
        word: None,
        ..m.then
    }.of(c, here))
}

/// [`pushed`], once HEAD has moved: that is done, whatever becomes of this.
fn head_moved(c: &Conf, here: &MadeDir, head: &str) {
    test_pause("SBCLOUD_TEST_PAUSE_HEAD_MOVED");
    if let Err(e) = pushed(c, here, head) {
        say_err(&format!("sb-cloud: warning: HEAD has the folder, but it couldn't be noted that it was pushed with --force, so the next push may need it once more: {e:#}"));
    }
}

/// A push of the marked folder `here` finds that HEAD, the version `head`, has all of it.
fn nothing_new(c: &Conf, here: &MadeDir, head: &str) -> Result<()> {
    if last_save().is_some() {
        // (whether it answers: see `note_publishing`)
        or_given_up(files_on_disk(here).context("the folder's own disk"))?;
    }
    if let Some(m) = going(&here.path).filter(|m| !m.force && places::any(&here.path)) {
        // (a disk in it that has all of HEAD's files is known from here on, as long as it stays mounted)
        let _ = write_mark(c, here, &Mark { had: m.then.had, ..m.now });
    }
    pushed(c, here, head).context("HEAD has all of the folder, but it couldn't be noted that it was pushed with --force")
}

/// The folder can't be gone by ([`Mark`]): `not-on-disk` in --json.
#[derive(Debug)]
struct Unsure {
    dir: PathBuf,
    prefix: Option<String>,
    why: Why,
}

#[derive(Debug, PartialEq)]
enum Why {
    /// A sync, or a pull into it
    Stands,
    /// The machine was started anew since
    Restarted,
    /// What it had isn't known
    Unknown,
    /// It isn't the folder that the mark is of, or that can't be told
    Another,
    /// Somebody else has pushed since: no merge with it
    Moved,
    /// This mark doesn't say which folder it is for
    Whichever(PathBuf),
}

/// `name` as one word of a shell's command line, in quotes only if it needs them: a message's command is copied and run, and a path with a
/// space, a quote or a `$(...)` would be something else there.
fn word(name: &std::ffi::OsStr) -> String {
    let bytes = name.as_encoded_bytes();
    if !bytes.is_empty() && bytes.iter().all(|b| b.is_ascii_alphanumeric() || b"/._-+,:@%".contains(b)) {
        return String::from_utf8_lossy(bytes).into_owned();
    }
    match name.to_str().filter(|n| !n.chars().any(char::is_control)) {
        Some(n) => format!("'{}'", n.replace('\'', r"'\''")),
        // (a line end, another control character, or bytes that aren't text: as bash, zsh and ksh take them)
        None => {
            let mut out = String::from("$'");
            for &b in bytes {
                match b {
                    b'\'' | b'\\' => out.extend(['\\', b as char]),
                    b' '..=b'~' => out.push(b as char),
                    b => out.push_str(&format!("\\{b:03o}")),
                }
            }
            out + "'"
        }
    }
}

/// The folder `dir` in a command that a message advises. (One that begins with a dash isn't an option)
fn dir_word(dir: &Path) -> String {
    let dash = dir.as_os_str().as_encoded_bytes().starts_with(b"-");
    word(if dash { Path::new(".").join(dir) } else { dir.to_path_buf() }.as_os_str())
}

/// The volume's path `path` in one, with its slash: without that, a path named `--delete` would be the option.
fn path_word(path: &str) -> String {
    word(format!("/{path}").as_ref())
}

/// The command `sb-cloud <verb> <name>`, for a message; `name` is one of the words above. Every command with a name in it that a message
/// advises is made by this one, [`dir_cmd`] or [`pull_cmd`] (a unit test looks for others). Its options come after it.
fn cmd(verb: &str, name: &str) -> String {
    format!("sb-cloud {verb} {name}")
}

fn dir_cmd(verb: &str, dir: &Path) -> String {
    cmd(verb, &dir_word(dir))
}

/// The command `sb-cloud pull [<path>] --to <to>`, for a message; `to` is a [`dir_word`], or what stands for one.
fn pull_cmd(path: Option<&str>, to: &str) -> String {
    let path = path.filter(|p| !p.is_empty()).map(|p| path_word(p) + " ").unwrap_or_default();
    format!("sb-cloud pull {path}--to {to}")
}

/// A place in `at` for a new folder, for a message: `name`, or `name-2` and so on. Nothing is there now, so a pull into it writes over nothing.
fn free(at: &Path, name: &str) -> PathBuf {
    let mut place = at.join(name);
    for n in 2.. {
        if std::fs::symlink_metadata(&place).is_err() {
            break;
        }
        place = at.join(format!("{name}-{n}"));
    }
    place
}

/// The same beside the folder `dir`.
fn beside(dir: &Path, name: &str) -> PathBuf {
    let dir = std::path::absolute(dir).unwrap_or_else(|_| dir.to_path_buf());
    free(dir.parent().unwrap_or(&dir), name)
}

/// The pull of `path` into such a place beside `dir`, for a message. Where nobody but root can make a folder there (beside a home, say), it says so.
fn pull_new(path: Option<&str>, dir: &Path, name: &str) -> String {
    let new = beside(dir, name);
    let at = new.parent().unwrap_or(&new);
    let or = if may_add(at) { String::new() } else { format!(", or another place where nothing is yet: you may not make a folder in {}", at.display()) };
    format!("`{}`{or}", pull_cmd(path, &dir_word(&new)))
}

#[cfg(unix)]
fn may_add(at: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: a NUL-terminated path, owned here.
    std::ffi::CString::new(at.as_os_str().as_bytes()).map_or(true, |c| unsafe { libc::access(c.as_ptr(), libc::W_OK | libc::X_OK) } == 0)
}

#[cfg(not(unix))]
fn may_add(_: &Path) -> bool {
    true
}

/// The way on from a marked folder, one of the volume's path `prefix`. (Beside it may be the same disk)
fn new_folder(prefix: Option<&str>) -> String {
    format!("Pull into a new folder, on a disk that is all right (`{}`, or another place where nothing is yet), and copy there the files you changed or added here, \
             after a look at each.", pull_cmd(prefix, &dir_word(&free(Path::new(""), "NEW"))))
}

/// The volume's path `p`, which a version has no folder at any more.
struct Lacks<'a> {
    p: &'a str,
    /// What isn't a folder there now: `p` itself, or a path that it is below. None: nothing is at `p`
    at: Option<String>,
    /// The nearest folder above that is there, "" for the volume's own
    top: String,
}

/// Whether version `sn` lacks the folder `p`.
fn lacks<'a, S: rustic_core::IndexedTree>(repo: &Repository<S>, sn: &SnapshotFile, p: &'a str) -> Result<Option<Lacks<'a>>> {
    let mut top = String::new();
    for (end, _) in p.match_indices('/').chain([(p.len(), "")]) {
        match node_at(repo, sn, &format!("{VOL}/{}", &p[..end]))? {
            Some(n) if n.is_dir() => top = p[..end].to_string(),
            n => return Ok(Some(Lacks { p, at: n.map(|_| p[..end].to_string()), top })),
        }
    }
    Ok(None)
}

/// The same of HEAD. (What a message says goes by it: when it can't be read, that isn't what stopped the command)
fn head_lacks<'a>(s: &Session, p: &'a str) -> Option<Lacks<'a>> {
    let head = s.head().ok()?.head.as_ref()?;
    (|| -> Result<_> { with_trees!(s, r => lacks(r, &snapshot(r, &head.snapshot)?, p)) })().ok().flatten()
}

impl Lacks<'_> {
    /// (the first word of a sentence)
    fn is(&self) -> String {
        match &self.at {
            None => format!("HEAD doesn't have /{} any more", self.p),
            Some(at) => format!("/{at} is not a directory in HEAD any more (someone replaced it)"),
        }
    }

    /// The way on for the files of the folder `dir`, which holds `p`: a pull of `p` can't work. `had`: a version that has it, if one is known.
    fn way_on(&self, dir: &Path, had: Option<&str>) -> String {
        let new = beside(dir, "NEW");
        let rest = self.p.strip_prefix(self.top.as_str()).unwrap_or(self.p).trim_start_matches('/');
        let place = new.join(rest);
        let first = match &self.at {
            Some(at) => format!(", move or remove {} there", word(new.join(at.strip_prefix(self.top.as_str()).unwrap_or(at).trim_start_matches('/')).as_os_str())),
            None => String::new(),
        };
        let pull = pull_cmd(Some(self.p), &dir_word(&beside(dir, "OLD")));
        let old = match had {
            Some(id) => format!("The version that this folder last matched has it: `{pull} --rev {}` pulls it into a new folder", short(id)),
            None => format!("An older version may have it: `sb-cloud log` lists them, and `{pull} --rev ID` pulls it from one into a new folder"),
        };
        format!("To bring this folder's files back into the volume: pull {} into a new folder ({}){first}, copy this folder's files to {}, and `{}`. {old}",
            if self.top.is_empty() { "the whole volume".into() } else { format!("/{}", self.top) }, pull_new(Some(&self.top), dir, "NEW"), word(place.as_os_str()), dir_cmd("push", &new))
    }
}

const FORCE: &str = "(A push with --force makes the folder's files HEAD as they are: for somebody who has looked at them)";

impl std::fmt::Display for Unsure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "an earlier command wrote into {}, and its disk didn't say that it has all of that: ", self.dir.display())?;
        if let Why::Whichever(p) = &self.why {
            write!(f, "the file that says so can't be used, {}, so any folder there is taken for that one", p.display())?;
        }
        f.write_str(match self.why {
            Why::Whichever(_) => "",
            Why::Stands => "files there can be old, empty or gone after the machine's next start, whatever they show now",
            Why::Restarted => "the machine was started anew since, or its disk mounted anew, or that can't be told, so files there can be old, empty or gone",
            Why::Another => "the folder that is there isn't known to be that one (another disk, a copy or an older state of it, one that an earlier sb-cloud wrote into, or its filesystem can't tell it from a copy), so which version it had isn't known",
            Why::Unknown => "what was noted about it can't be used, so which version the folder had isn't known",
            Why::Moved => "it isn't merged with what others have pushed since",
        })?;
        write!(f, ". Nothing was changed. {}", new_folder(self.prefix.as_deref()))?;
        match self.why {
            Why::Stands => Ok(()),
            Why::Whichever(_) => f.write_str(" (Or, if that folder is gone for good, delete that one file, and run this again)"),
            // (a path's folder that isn't the entry's is refused with it too: see `sparse_of`)
            Why::Another if self.prefix.is_some() => Ok(()),
            _ => write!(f, " {FORCE}"),
        }
    }
}

impl std::error::Error for Unsure {}

/// Refuses to go on with a folder that is marked.
fn trusted(c: &Conf, dir: &Path) -> Result<()> {
    mark_of(c, dir).map_or(Ok(()), |m| Err(marked(c, dir, m)))
}

fn marked(c: &Conf, dir: &Path, m: Mark) -> anyhow::Error {
    Unsure { dir: dir.to_path_buf(), prefix: m.prefix, why: if m.is.is_some() { Why::Stands } else { Why::Whichever(mark_path(c, dir)) } }.into()
}

/// Refuses to make the folder `dir` where a mark doesn't say which folder it is for, being damaged, say: any one at that place counts as it, so this
/// one could never be recorded, once it is there with all its files. The mark stays: the folder may come back, with its disk.
fn none_marks_any(c: &Conf, dir: &Path) -> Result<()> {
    let p = mark_path(c, dir);
    if dir.exists() || read_noted::<Mark>(&p).is_ok_and(|m| m.is_none_or(|m| m.is.is_some())) {
        return Ok(());
    }
    Err(Unsure { dir: dir.to_path_buf(), prefix: None, why: Why::Whichever(p) }.into())
}

/// The disk of the folder didn't say that it has the files ([`files_on_disk`]): `not-on-disk` in --json, but for want of room.
#[derive(Debug)]
struct NotOnDisk(PathBuf);

impl std::fmt::Display for NotOnDisk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "it couldn't be made sure that the files of {} are on the disk", self.0.display())
    }
}

/// A filesystem that lies in a folder: a descriptor open for reading, which syncfs(2) wants, or none if it can't be opened.
struct Disk {
    #[cfg(target_os = "linux")]
    at: PathBuf,
    #[cfg(target_os = "linux")]
    of: Option<std::fs::File>,
    /// It could be written to then
    #[cfg(target_os = "linux")]
    writable: bool,
}

#[cfg(target_os = "linux")]
impl Disk {
    fn new(at: PathBuf, of: Option<std::fs::File>) -> Self {
        use std::os::fd::AsRawFd;
        let writable = of.as_ref().is_some_and(|f| !read_only(f.as_raw_fd()));
        Disk { at, of, writable }
    }
}

/// Whether the filesystem of `fd` is read-only. (Calls the system only: see [`disk_has`])
#[cfg(target_os = "linux")]
fn read_only(fd: std::os::fd::RawFd) -> bool {
    // SAFETY: a structure of numbers, and a descriptor that is open.
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        libc::fstatvfs(fd, &mut s) == 0 && s.f_flag & libc::ST_RDONLY != 0
    }
}

/// Has the filesystem of `fd` written out: 0, or the system's number of what stood in the way. One that has become read-only since it was
/// opened (`writable`) has given up writing after an error, and answers that all is well. `all`: every other filesystem too, of which
/// nothing is said. (Only calls to the system, no memory: this runs in a process that is a copy of one with threads, too)
#[cfg(target_os = "linux")]
fn disk_has(fd: std::os::fd::RawFd, writable: bool, all: bool) -> i32 {
    if all {
        // SAFETY: no arguments.
        unsafe { libc::sync() };
    }
    // SAFETY: a descriptor that is open.
    if unsafe { libc::syncfs(fd) } != 0 {
        // SAFETY: this thread's own number.
        match unsafe { *libc::__errno_location() } {
            // SAFETY: no arguments.
            libc::ENOSYS | libc::EOPNOTSUPP => unsafe { libc::sync() },
            e => return e,
        }
    }
    if writable && read_only(fd) { libc::EROFS } else { 0 }
}

/// Tests only (hooks build): SBCLOUD_TEST_HANG_SYNCFS: a disk that doesn't answer for a minute, or with SECONDS:ERRNO for so long, and then with that error (0: none).
#[cfg(all(target_os = "linux", feature = "test-index-hooks"))]
fn test_hang_syncfs() -> Option<(u32, i32)> {
    let how = std::env::var("SBCLOUD_TEST_HANG_SYNCFS").ok()?;
    Some(how.split_once(':').and_then(|(s, e)| Some((s.parse().ok()?, e.parse().ok()?))).unwrap_or((60, 0)))
}

/// [`disk_has`], and after `wait` an error, whatever it still does: in a process of its own, since a call to a disk that hangs can't be
/// ended. That one holds nothing but `fd`: no output that somebody reads to its end, and no lock.
#[cfg(target_os = "linux")]
fn disk_has_within(fd: std::os::fd::RawFd, writable: bool, all: bool, wait: std::time::Duration) -> std::io::Result<()> {
    let until = std::time::Instant::now() + wait;
    #[cfg(feature = "test-index-hooks")]
    let hang = test_hang_syncfs();
    // (whoever started this command may have had it ignore its children's end: then nobody could ask how this one ended)
    // SAFETY: no handler, but what the system does by itself.
    unsafe { libc::signal(libc::SIGCHLD, libc::SIG_DFL) };
    // SAFETY: the child only calls the system, on memory that is there, and never returns.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(std::io::Error::last_os_error());
    }
    if child == 0 {
        // SAFETY: as above.
        unsafe {
            if libc::syscall(libc::SYS_close_range, fd + 1, libc::c_uint::MAX, 0) != 0 || fd > 0 && libc::syscall(libc::SYS_close_range, 0, fd - 1, 0) != 0 {
                for other in (0..libc::sysconf(libc::_SC_OPEN_MAX).clamp(1024, 1 << 20) as i32).filter(|n| *n != fd) {
                    libc::close(other);
                }
            }
            #[cfg(feature = "test-index-hooks")]
            if let Some((seconds, answer)) = hang {
                let mut all: libc::sigset_t = std::mem::zeroed();
                libc::sigfillset(&mut all);
                libc::sigprocmask(libc::SIG_BLOCK, &all, std::ptr::null_mut());
                libc::sleep(seconds);
                if answer > 0 {
                    libc::_exit(answer);
                }
            }
            libc::_exit(disk_has(fd, writable, all));
        }
    }
    loop {
        let mut status = 0;
        // SAFETY: a number to write to, and a child of this process.
        match unsafe { libc::waitpid(child, &mut status, libc::WNOHANG) } {
            0 if std::time::Instant::now() < until => std::thread::sleep(std::time::Duration::from_millis(5)),
            0 => {
                UNWRITTEN.lock().unwrap_or_else(|e| e.into_inner()).hung = true;
                // SAFETY: a child of this process. (It isn't waited for: it may not end before the disk answers)
                unsafe { libc::kill(child, libc::SIGKILL) };
                return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, format!("no answer in time{}", last_save().map(|l| format!(" (--disk-wait {})", l.wait.as_secs())).unwrap_or_default())));
            }
            n if n == child && libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 => return Ok(()),
            n if n == child && libc::WIFEXITED(status) => return Err(std::io::Error::from_raw_os_error(libc::WEXITSTATUS(status))),
            n if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {}
            _ => return Err(std::io::Error::other("the process that asked it ended without an answer")),
        }
    }
}

/// Opens the filesystems of `here` for [`files_on_disk`]: before the command writes anything there, and before it reads what it pushes.
/// Without its own nothing is begun.
#[cfg(target_os = "linux")]
fn open_disks(here: &MadeDir) -> Result<()> {
    use std::os::{fd::AsRawFd, unix::{ffi::OsStrExt, fs::MetadataExt}};
    let held = here.held.as_ref().ok_or_else(|| anyhow!("{} isn't held open", here.path.display()))?;
    let dev = held.metadata().at("can't look at", &here.path)?.dev();
    let open = |at: std::os::fd::RawFd, path: &std::ffi::CStr| -> std::io::Result<std::fs::File> {
        // SAFETY: a descriptor that is open, or none, and a NUL-terminated path.
        let fd = unsafe { libc::openat(at, path.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        let f = std::fs::File::from(own_opened_fd(fd).ok_or_else(std::io::Error::last_os_error)?);
        if f.metadata()?.dev() == dev { Ok(f) } else { Err(std::io::Error::other("it is on another filesystem")) }
    };
    // (a folder that its owner may not enter, or not read: by the descriptor itself, which needs no way in; or the directory that it is in,
    //  if that is on the same filesystem. A pull gives it the rights back before it writes there)
    let above = here.path.parent().and_then(|dir| std::ffi::CString::new(dir.as_os_str().as_bytes()).ok()).unwrap_or_default();
    let itself = std::ffi::CString::new(format!("/proc/self/fd/{}", held.as_raw_fd()))?;
    let own = open(held.as_raw_fd(), c".").or_else(|e| open(libc::AT_FDCWD, &itself).or_else(|_| open(libc::AT_FDCWD, &above)).map_err(|_| e))
        .at_with(&here.path, || format!("{} can't be opened for reading, so it couldn't be made sure later that its files are on the disk; nothing was changed", here.path.display()))?;
    let mut disks = vec![Disk::new(here.path.clone(), Some(own))];
    disks.extend(disks_below(&here.path).into_iter().map(|at| Disk::new(at.clone(), places::opened_disk(&here.path, &at))));
    let _ = here.disks.set(disks);
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn open_disks(here: &MadeDir) -> Result<()> {
    let _ = here.disks.set(vec![]);
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_disk(at: &Path) -> Option<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    // (a folder, or a file with a mount of its own: a device's or a pipe's open can do more than open it)
    std::fs::symlink_metadata(at).ok().filter(|m| m.is_dir() || m.is_file())?;
    std::fs::OpenOptions::new().read(true).custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY).open(at).ok()
}

/// The places in the folder `dir` where another filesystem is mounted. Without /proc, an empty path, which can't be opened: all are waited for.
#[cfg(target_os = "linux")]
fn disks_below(dir: &Path) -> Vec<PathBuf> {
    use std::os::unix::ffi::OsStringExt;
    let Ok(mounts) = std::fs::read("/proc/self/mountinfo") else { return vec![PathBuf::new()] };
    let mut found = vec![];
    for line in mounts.split(|b| *b == b'\n') {
        // (the fifth field, where a blank, a tab, a newline and a backslash are written as \ooo)
        let Some(at) = line.split(|b| *b == b' ').nth(4) else { continue };
        let (mut path, mut rest) = (vec![], at);
        while let Some((b, tail)) = rest.split_first() {
            let code = tail.get(..3).and_then(|t| std::str::from_utf8(t).ok()).and_then(|t| u8::from_str_radix(t, 8).ok()).filter(|_| *b == b'\\');
            path.push(code.unwrap_or(*b));
            rest = if code.is_some() { &tail[3..] } else { tail };
        }
        let path = PathBuf::from(std::ffi::OsString::from_vec(path));
        if path != dir && path.starts_with(dir) && !found.contains(&path) {
            found.push(path);
        }
    }
    found
}

/// The filesystems in the folder whose errors [`files_on_disk`] couldn't be told of, since they can't be opened.
static UNSEEN: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// Says which, in the text for stderr that this gives: `disk_errors_unseen` in --json.
fn put_unseen(out: &mut Out) -> Option<String> {
    let unseen = UNSEEN.lock().unwrap_or_else(|e| e.into_inner());
    let first = unseen.first()?;
    let more = if unseen.len() > 1 { format!(" and {} more", unseen.len() - 1) } else { String::new() };
    out.put("disk_errors_unseen", unseen.len());
    Some(format!("sb-cloud: warning: another filesystem lies in the folder that can't be opened here ({}{more}): this waited until it was \
        written out, but an error of its disk couldn't be seen", plain_path(&first.to_string_lossy())))
}

/// How long the folder's disk is waited for with --disk-wait `wait`, when `left` of that is left: a fifth is kept, 10 s at most.
#[cfg(any(target_os = "linux", test))]
fn for_the_folder(left: std::time::Duration, wait: std::time::Duration) -> std::time::Duration {
    left.saturating_sub((wait / 5).min(std::time::Duration::from_secs(10)))
}

#[cfg(target_os = "linux")]
fn filesystems_on_disk(here: &MadeDir) -> Result<()> {
    use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
    let disks = here.disks.get();
    #[cfg(feature = "test-index-hooks")]
    assert!(disks.is_some(), "the filesystems of {} weren't opened before the first write", here.path.display());
    let disks = disks.ok_or_else(|| anyhow!("its filesystems weren't opened"))?;
    let (mut done, mut unopened) = (std::collections::BTreeSet::new(), Vec::new());
    // (one limit for all that waits for a disk: what was used before is gone. And something of it is kept for what follows, the note or the
    //  mark, and the question for HEAD)
    let until = last_save().map(|l| std::time::Instant::now() + for_the_folder(limit::left().unwrap_or(l.wait), l.wait));
    let ask = |fd: std::os::fd::RawFd, writable: bool, all: bool| match until {
        Some(until) => disk_has_within(fd, writable, all, until.saturating_duration_since(std::time::Instant::now())),
        None => match disk_has(fd, writable, all) {
            0 => Ok(()),
            e => Err(std::io::Error::from_raw_os_error(e)),
        },
    };
    let mut sync = |d: &Disk| -> Result<()> {
        let Some(of) = &d.of else {
            unopened.push(d.at.clone());
            return Ok(());
        };
        if done.insert(of.metadata()?.dev()) {
            ask(of.as_raw_fd(), d.writable, false).at("the filesystem at", &d.at)?;
        }
        Ok(())
    };
    for d in disks {
        sync(d)?;
    }
    // (and what was mounted there since)
    for at in disks_below(&here.path).into_iter().filter(|at| !disks.iter().any(|d| d.at == *at)) {
        sync(&Disk::new(at.clone(), open_disk(&at)))?;
    }
    // (one that may not be opened, say, whose files are hardly this command's: all filesystems are waited for then, without a word of
    //  what failed)
    if let (false, Some(own)) = (unopened.is_empty(), disks.first()) {
        if let Some(of) = &own.of {
            ask(of.as_raw_fd(), own.writable, true).at("the filesystem at", &own.at)?;
        }
        *UNSEEN.lock().unwrap_or_else(|e| e.into_inner()) = unopened;
    }
    Ok(())
}
#[cfg(not(target_os = "linux"))]
fn filesystems_on_disk(_: &MadeDir) -> Result<()> {
    // SAFETY: no arguments. (macOS begins to write, and doesn't wait for the end)
    #[cfg(unix)]
    unsafe { libc::sync() };
    Ok(())
}

/// Another folder is at the path of the one that was held ([`set_state_of`]).
#[derive(Debug)]
struct Other;

impl std::fmt::Display for Other {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("another folder is in its place")
    }
}

impl std::error::Error for Other {}

/// The entry of the folder `dir` in the state file as it is there, whatever wrote it.
fn raw_state(c: &Conf, dir: &Path) -> Result<Option<serde_json::Value>> {
    Ok(raw_states(c)?.remove(&dir.to_string_lossy().to_string()))
}

/// The entries as they are in the state file, all of them known to be good ([`load_state_checked`]): what changes one leaves
/// the others as they were written.
fn raw_states(c: &Conf) -> Result<BTreeMap<String, serde_json::Value>> {
    load_state_checked(c)?;
    match std::fs::read(state_path(c)) {
        Ok(b) => Ok(serde_json::from_slice(&b)?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
        Err(e) => Err(told_at(&state_path(c), format!("{e}"), &e)),
    }
}

/// Put the entry of `dir` back as [`raw_state`] gave it (None: no entry), here only: nothing about the folder has changed, so
/// its record in the volume, and an entry in an older format, stay as they are.
fn put_state_back(c: &Conf, dir: &Path, entry: Option<serde_json::Value>) -> Result<()> {
    if let Some(e) = test_fail("SBCLOUD_TEST_FAIL_UNDO") {
        return Err(e);
    }
    put_entry(c, dir, entry)
}

fn put_entry(c: &Conf, dir: &Path, entry: Option<serde_json::Value>) -> Result<()> {
    let p = state_path(c);
    let _lock = state_lock(&p)?;
    let mut st = raw_states(c)?;
    let key = dir.to_string_lossy().to_string();
    let was = match entry {
        Some(entry) => st.insert(key, entry.clone()).as_ref() == Some(&entry),
        None => st.remove(&key).is_none(),
    };
    if !was {
        write_states(&p, &st)?;
    }
    SETTLED.lock().unwrap_or_else(|e| e.into_inner()).remove(&*dir.to_string_lossy());
    Ok(())
}

/// Forget the folder `dir` (its entry in the state file), as if it had never been pulled or synced here.
fn drop_state(c: &Conf, dir: &Path) -> Result<()> {
    put_entry(c, dir, None)
}

// ---------- helpers ----------

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// The host id this CLI records (HEAD's `host`, the `bases/` records, the Trash, conflict names): `SBCLOUD_HOST` when
/// set (a stable id such as a VM's, checked at startup by [`host_from_env`]), else the machine's hostname (#1041).
fn host() -> String {
    match host_from_env() {
        Ok(Some(h)) => h,
        // (an invalid SBCLOUD_HOST never gets here: main refuses it before any command runs)
        _ => hostname::get().map(|h| h.to_string_lossy().to_string()).unwrap_or_else(|_| "?".into()),
    }
}

/// `SBCLOUD_HOST`, checked: 1 to 64 characters of letters, digits, `.`, `_` and `-`, not starting with `.` (it becomes part
/// of file names: `NAME.conflict-HOST-TIME`). Unset: `None`. Set but invalid (empty or not UTF-8 included): an error,
/// never a fallback to the hostname.
fn host_from_env() -> Result<Option<String>, String> {
    let Some(v) = std::env::var_os("SBCLOUD_HOST") else { return Ok(None) };
    let v = v.into_string().map_err(|_| "SBCLOUD_HOST isn't valid UTF-8".to_string())?;
    let ok = (1..=64).contains(&v.len())
        && !v.starts_with('.')
        && v.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-');
    if !ok {
        return Err("SBCLOUD_HOST must be 1 to 64 characters of letters, digits, '.', '_' and '-', not starting with '.'".into());
    }
    Ok(Some(v))
}

fn human(n: u64) -> String {
    let mut x = n as f64;
    for u in ["B", "KiB", "MiB", "GiB", "TiB"] {
        if x < 1024.0 || u == "TiB" {
            return if u == "B" { format!("{n} B") } else { format!("{x:.1} {u}") };
        }
        x /= 1024.0;
    }
    unreachable!()
}

fn short(id: &str) -> &str {
    id.char_indices().nth(8).map_or(id, |(n, _)| &id[..n])
}

struct Out {
    json: bool,
    obj: serde_json::Map<String, serde_json::Value>,
    /// With --json: the object was opened by `stream` (its first key written out already), so `done` only adds the
    /// other keys and closes it.
    opened: bool,
}

/// Every line the binary writes to stderr goes through here, scrubbed of every registered secret (redact.rs). The scrub
/// gate (scripts/scrub-gate.mjs, against the inventory cloud/output-sites.json) fails on any other stderr or stdout
/// writer.
pub(crate) fn say_err(line: &str) {
    // (one that can't be written, to a full disk or a closed pipe, is lost: the command goes on, and its exit code says how it ended)
    let _ = writeln!(std::io::stderr(), "{}", redact::scrub(line)); // scrub-gate: say-err
}

/// What a panic prints, before the scrubber: its message and where (the hook that prints it, scrubbed, is the first
/// thing `main` installs).
pub(crate) fn panic_text(info: &std::panic::PanicHookInfo<'_>) -> String {
    format!("sb-cloud: internal error: {info}")
}

/// Own a descriptor this code just opened (open or openat). Never 0, 1 or 2: those are stdin's, stdout's and stderr's
/// numbers, which an open returns only when the process started with one of them closed. Such a descriptor is closed
/// again and refused (None), so no file write here can ever go through a standard stream's number.
fn own_opened_fd(fd: libc::c_int) -> Option<std::os::fd::OwnedFd> {
    use std::os::fd::FromRawFd;
    // SAFETY: a descriptor above 2 that the caller just opened, owned from here on.
    let owned = (fd > 2).then(|| unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) }); // scrub-gate: fd-owned
    if owned.is_none() && fd >= 0 {
        // SAFETY: closes a descriptor the caller opened and nothing else owns.
        unsafe { libc::close(fd) };
    }
    owned
}

/// The panic line when the scrubber can't be had (a panic while it was held): no message, so nothing unscrubbed.
const PANIC_WITHHELD: &str = "sb-cloud: internal error (its message is withheld: the scrubber was busy)";

/// The first line that couldn't be written to stdout ([`say_out`]): the command goes on, and ends without success.
static UNSAID: std::sync::Mutex<Option<std::io::Error>> = std::sync::Mutex::new(None);

/// Every plain line the binary writes to stdout goes through here, scrubbed as `say_err` is.
pub(crate) fn say_out(line: &str) {
    let said = writeln!(std::io::stdout(), "{}", redact::scrub(line)); // scrub-gate: say-out
    if let Err(e) = said {
        UNSAID.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(e);
    }
}

impl Out {
    fn say(&mut self, line: impl AsRef<str>) {
        if !self.json {
            say_out(line.as_ref());
        }
    }
    fn put(&mut self, k: &str, v: impl Serialize) {
        self.obj.insert(k.into(), serde_json::to_value(v).unwrap());
    }
    /// What is known of a folder's record only at the end: that it should be marked and isn't ([`say_unmarked`]), or has no base ([`Unbased`]).
    fn put_last(&mut self) {
        match &*UNBASED.lock().unwrap_or_else(|e| e.into_inner()) {
            Some(Unbased::Noted) => self.put("record_pending", true),
            Some(Unbased::Lost(class, why)) => self.put("no_base", serde_json::json!({"error": class, "why": why})),
            None => {}
        }
        if UNMARKED.load(std::sync::atomic::Ordering::Relaxed) {
            self.put("not_marked", true);
        }
        if OLD_TAG.load(std::sync::atomic::Ordering::Relaxed) {
            self.put("tag_not_renewed", true);
        }
    }
    /// Write a list of any length without holding it: each item as it comes, `line` for the plain output and
    /// `json` as the array `key` for --json (the object's first key; the rest follow in `done`). Nothing per item
    /// is kept (the 10 TB requirement: `ls -r` of 10 million paths). If the items fail partway, the output is closed
    /// and marked incomplete (the JSON array closed and `"incomplete": true`; a last plain line saying so) and the
    /// error returned, so the command exits non-zero with its JSON still one valid object.
    fn stream<I>(&mut self, key: &str, items: impl Iterator<Item = Result<I>>, line: impl Fn(&I) -> String, json: impl Fn(&I) -> serde_json::Value) -> Result<u64> {
        let mut scrubbed_out = std::io::BufWriter::new(std::io::stdout().lock()); // scrub-gate: list-stream
        self.stream_to(&mut scrubbed_out, key, items, line, json)
    }
    fn stream_to<I>(&mut self, scrubbed_out: &mut impl std::io::Write, key: &str, items: impl Iterator<Item = Result<I>>, line: impl Fn(&I) -> String, json: impl Fn(&I) -> serde_json::Value) -> Result<u64> { // scrub-gate: list-writer
        let mut n = 0u64;
        if self.json {
            write!(scrubbed_out, "{{{}:[", redact::scrub_json(&serde_json::Value::String(key.into())))?;
            self.opened = true;
        }
        let mut failed = None;
        for item in items {
            let item = match item {
                Ok(i) => i,
                Err(e) => {
                    failed = Some(e);
                    break;
                }
            };
            if self.json {
                if n > 0 {
                    scrubbed_out.write_all(b",")?;
                }
                scrubbed_out.write_all(redact::scrub_json(&json(&item)).as_bytes())?;
            } else {
                writeln!(scrubbed_out, "{}", redact::scrub(&line(&item)))?;
            }
            n += 1;
        }
        if self.json {
            scrubbed_out.write_all(b"]")?;
        }
        if let Some(e) = &failed {
            if self.json {
                self.put("incomplete", true);
            } else {
                writeln!(scrubbed_out, "{}", redact::scrub(&format!("(incomplete: the listing failed after {n} entries: {e})")))?;
            }
        }
        scrubbed_out.flush()?;
        match failed {
            Some(e) => Err(e),
            None => Ok(n),
        }
    }
    /// Write the rest of the output and flush it; a failure here (a full disk, a closed pipe) is the caller's error.
    fn done(self) -> std::io::Result<()> {
        let mut scrubbed_out = std::io::stdout().lock(); // scrub-gate: result-stream
        self.done_to(&mut scrubbed_out)?;
        scrubbed_out.flush()
    }
    fn done_to(self, scrubbed_out: &mut impl std::io::Write) -> std::io::Result<()> { // scrub-gate: result-writer
        if self.json {
            // (every key and string value through the credentials' redaction, #1009; numbers kept as numbers)
            if self.opened {
                for (k, v) in &self.obj {
                    write!(scrubbed_out, ",{}:{}", redact::scrub_json(&serde_json::Value::String(k.clone())), redact::scrub_json(v))?;
                }
                writeln!(scrubbed_out, "}}")?;
            } else {
                writeln!(scrubbed_out, "{}", redact::scrub_json(&serde_json::Value::Object(self.obj)))?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod out_tests {
    use super::*;

    #[test]
    fn a_long_head_has_more_time() {
        // (a version id with no body, a HEAD of a new volume, and one that lists 100,000 index files of 67 bytes each)
        assert_eq!([0, 300, 6_700_000].map(|n| head_answer(n).as_secs()), [30, 30, 700]);
    }

    /// Answers of an S3 server on this machine, request by request: a status, the size its body has, and what it sends of
    /// it at a time, each piece after so many seconds. The requests as (when, method and path).
    type Asked = std::sync::Arc<std::sync::Mutex<Vec<(u64, String)>>>;
    async fn server(answers: Vec<(u16, usize, usize, u64)>) -> (Conf, Asked) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let creds = [("access_key_id", "unit-access-id"), ("secret_access_key", "unit-secret-key"), ("s3_endpoint", &format!("http://{}", l.local_addr().unwrap()))]
            .into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        let c = Conf { name: "unit-http".into(), vid: None, bucket: "unit".into(), creds, renewed: None, password: String::new() };
        let (asked, start) = (Asked::default(), tokio::time::Instant::now());
        let log = asked.clone();
        tokio::spawn(async move {
            for (status, size, piece, wait) in answers {
                let (mut s, _) = l.accept().await.unwrap();
                let log = log.clone();
                tokio::spawn(async move {
                    let mut got = vec![];
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        if s.read_buf(&mut got).await.unwrap() == 0 { return }
                    }
                    let line = String::from_utf8_lossy(&got).split(" HTTP").next().unwrap().to_string();
                    log.lock().unwrap().push((start.elapsed().as_millis() as u64, line));
                    let head = format!("HTTP/1.1 {status} x\r\netag: \"e\"\r\ncontent-length: {size}\r\nconnection: close\r\n\r\n");
                    let _ = s.write_all(head.as_bytes()).await;
                    let mut left = size;
                    while left > 0 {
                        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
                        let n = left.min(piece);
                        if s.write_all(&vec![b'x'; n]).await.is_err() { return }
                        left -= n;
                    }
                });
            }
        });
        (c, asked)
    }

    /// Runs `f` with a clock that goes on by itself whenever nothing else is to be done.
    fn on_a_fast_clock<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap().block_on(f)
    }

    #[test]
    fn a_long_head_is_read_in_one_try() {
        // (6.7 MB at 10 kB/s: through the HTTP client and its own limits, which end a request that brings nothing after 10 min)
        const SIZE: usize = 6_700_000;
        on_a_fast_clock(async {
            let (c, asked) = server(vec![(200, SIZE, 100_000, 10)]).await;
            let (op, start) = (c.op().unwrap(), tokio::time::Instant::now());
            let got = reread(SIZE as u64, || async { op.read_with("HEAD").if_match("\"e\"").await }).await.unwrap();
            assert_eq!((got.len(), asked.lock().unwrap().len()), (SIZE, 1));
            assert!((660..700).contains(&start.elapsed().as_secs()), "{:?}", start.elapsed());
        });
        on_a_fast_clock(async {
            let (c, _) = server(vec![(200, 10, 10, 20_000)]).await;
            let start = tokio::time::Instant::now();
            c.op().unwrap().read("TRASH").await.unwrap_err();
            assert!((595..=605).contains(&start.elapsed().as_secs()), "an answer that stopped: {:?}", start.elapsed());
        });
        on_a_fast_clock(async {
            let (c, _) = server(vec![(200, SIZE, 1, 500)]).await;
            let start = tokio::time::Instant::now();
            c.op().unwrap().read("TRASH").await.unwrap_err();
            assert_eq!(start.elapsed().as_secs(), HEAD_LONGEST.as_secs(), "a byte at a time has an end too");
        });
        assert_eq!(head_answer(u64::MAX), HEAD_LONGEST);
    }

    /// This client, our S3 backend's and the backup binary's have the same rules: built by the same calls but for the times, and the two that
    /// are in this program refuse the same.
    #[test]
    fn the_http_client_has_the_rules_of_the_backup_binarys() {
        let rules = |src: &str| {
            let at = src.find("\n        .redirect(").expect("the client is built like that");
            let calls: String = src[at..].split(".build()").next().unwrap().split_whitespace().collect();
            calls.replace(".timeout(TIMEOUT)", "").replace(".timeout(HEAD_LONGEST)", "")
                .replace(".read_timeout(std::time::Duration::from_secs(600))", "")
        };
        let ours = rules(&include_str!("main.rs")[include_str!("main.rs").find("\nfn http_client(").unwrap()..]);
        for (which, s3) in [("cloud/src/s3.rs", include_str!("s3.rs")), ("backup/src/s3.rs", include_str!("../../backup/src/s3.rs"))] {
            assert_eq!(ours, rules(&s3[s3.find("\npub fn http_client(").unwrap()..]), "{which}");
        }
        assert_eq!(ours, ".redirect(reqwest::redirect::Policy::none()).https_only(!plain_http)");
        on_a_fast_clock(async {
            // (a redirect is the answer, not followed; plain http is refused before anything is sent)
            for (which, client) in [("main.rs", http_client as fn(bool) -> Result<reqwest::Client>), ("s3.rs", |p| s3::http_client(p).map_err(|e| anyhow!("{e}")))] {
                let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let url = format!("http://{}/x", l.local_addr().unwrap());
                let to = url.clone();
                let served = tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};
                    let mut n = 0;
                    while let Ok((mut s, _)) = l.accept().await {
                        n += 1;
                        let _ = s.read(&mut [0; 4096]).await;
                        let _ = s.write_all(format!("HTTP/1.1 302 x\r\nlocation: {to}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n").as_bytes()).await;
                        if n == 2 { break }
                    }
                    n
                });
                assert_eq!(client(true).unwrap().get(&url).send().await.unwrap().status(), 302, "{which}");
                client(false).unwrap().get(&url).send().await.expect_err(which);
                assert_eq!(client(true).unwrap().get(&url).send().await.unwrap().status(), 302, "{which}");
                assert_eq!(served.await.unwrap(), 2, "{which}: only the two that it may send");
            }
        });
    }

    #[test]
    fn which_answers_to_a_read_of_head_are_asked_for_again() {
        for status in [429, 500, 502, 503, 504, 403, 404, 412] {
            let again = status == 429 || status >= 500;
            on_a_fast_clock(async {
                let (c, asked) = server(vec![(status, 0, 0, 0); 9]).await;
                let op = c.op().unwrap();
                let e = reread(0, || async { op.read_with("HEAD").if_match("\"e\"").await }).await.unwrap_err();
                let asked = asked.lock().unwrap();
                assert!(asked.iter().all(|a| a.1 == "GET /unit/vols/unit-http/HEAD"), "{asked:?}");
                let at: Vec<u64> = asked.iter().map(|a| a.0).collect();
                // (after 200, 500 and 1000 ms; the clock goes in steps of one)
                let want: &[u64] = if again { &[0, 200, 700, 1700] } else { &[0] };
                assert!(at.len() == want.len() && at.iter().zip(want).all(|(a, w)| (*w..w + 10).contains(a)), "{status}: {at:?}");
                assert_eq!(format!("{e}").contains("tries: 4"), again, "{status}: {e}");
            });
        }
        // (one that comes in the end is as good as the first)
        on_a_fast_clock(async {
            let (c, asked) = server(vec![(503, 0, 0, 0), (429, 0, 0, 0), (200, 3, 3, 0)]).await;
            let op = c.op().unwrap();
            assert_eq!(reread(3, || async { op.read("HEAD").await }).await.unwrap().to_vec(), b"xxx");
            assert_eq!(asked.lock().unwrap().len(), 3);
        });
    }

    fn items(fail_after: Option<usize>) -> impl Iterator<Item = Result<u32>> {
        (0..5u32).map(move |i| match fail_after {
            Some(k) if i as usize >= k => Err(anyhow!("tree pack unreadable")),
            _ => Ok(i),
        })
    }

    /// (as main does: the error goes into the JSON object, then done)
    fn run(json: bool, fail_after: Option<usize>) -> (String, bool) {
        let mut out = Out { json, obj: Default::default(), opened: false };
        let mut w = Vec::new();
        let r = out.stream_to(&mut w, "items", items(fail_after), |i| format!("f{i}"), |i| serde_json::json!({"path": format!("f{i}")}));
        let failed = r.is_err();
        if let Err(e) = r {
            out.put("error", e.to_string());
        }
        out.done_to(&mut w).unwrap();
        (String::from_utf8(w).unwrap(), failed)
    }

    #[test]
    fn a_listing_that_fails_partway_is_still_one_json_object_marked_incomplete() {
        let (s, failed) = run(true, Some(2));
        assert!(failed);
        let v: serde_json::Value = serde_json::from_str(&s).expect("valid JSON");
        assert_eq!(v["items"].as_array().unwrap().len(), 2);
        assert_eq!(v["incomplete"], true);
        assert!(v["error"].as_str().unwrap().contains("unreadable"));
        // (failing before the first item too)
        let (s, _) = run(true, Some(0));
        let v: serde_json::Value = serde_json::from_str(&s).expect("valid JSON");
        assert_eq!(v["items"].as_array().unwrap().len(), 0);
        assert_eq!(v["incomplete"], true);
    }

    #[test]
    fn a_plain_listing_that_fails_partway_says_so_on_its_last_line() {
        let (s, failed) = run(false, Some(3));
        assert!(failed);
        let lines: Vec<&str> = s.lines().collect();
        assert_eq!(&lines[..3], ["f0", "f1", "f2"]);
        assert!(lines[3].starts_with("(incomplete: the listing failed after 3 entries"), "{s}");
    }

    #[test]
    fn a_listing_failure_never_shows_a_registered_credential() {
        crate::redact::register("FAKETOKENLISTING9");
        for json in [false, true] {
            let mut out = Out { json, obj: Default::default(), opened: false };
            let mut w = Vec::new();
            let items = (0..3u32).map(|i| if i < 1 { Ok(i) } else { Err(anyhow!("ExpiredToken: x-amz-security-token: FAKETOKENLISTING9")) });
            let r = out.stream_to(&mut w, "items", items, |i| format!("f{i}"), |i| serde_json::json!({"path": format!("f{i}")}));
            if let Err(e) = r {
                out.put("error", e.to_string());
            }
            out.done_to(&mut w).unwrap();
            let s = String::from_utf8(w).unwrap();
            assert!(!s.contains("FAKETOKENLISTING9") && s.contains("ExpiredToken"), "{s}");
        }
    }

    #[test]
    fn a_complete_listing_is_unchanged() {
        let (s, failed) = run(true, None);
        assert!(!failed);
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["items"].as_array().unwrap().len(), 5);
        assert!(v.get("incomplete").is_none());
        let (s, _) = run(false, None);
        assert_eq!(s, "f0\nf1\nf2\nf3\nf4\n");
    }
}

/// The command stopped with something left to do (exit 3): why, for programs (`stale_reason` in --json), and what to
/// say. As an error (a sync's push, exit 1), its text is what is said.
#[derive(Debug)]
struct Stale(StaleReason, String);
/// A sync that stops with both sides changed (exit 4), with the reason when it isn't a file changed on both.
struct Both(Option<StaleReason>, String);

impl std::fmt::Display for Stale {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str(&self.1) }
}
impl std::error::Error for Stale {}

/// Why a command stopped as stale. A program must take a value it doesn't know as `moved`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum StaleReason {
    /// HEAD isn't the version the command began from, or the one the folder last matched.
    Moved,
    /// The command, or what it reuses, is older than a prune's grace allows: run it again as it is.
    Age,
    /// Anything else, which only the text says: what the command wrote, loaded or reuses isn't stored any more or can't
    /// be shown to be, or the folder changed while a merge was made.
    Other,
}

/// `stale`, as exit 3 reports it.
fn stale_exit(Stale(why, m): Stale, out: &mut Out) -> i32 {
    say_err(&format!("sb-cloud: {m}"));
    stale_put(why, out);
    3
}

fn stale_put(why: StaleReason, out: &mut Out) {
    out.put("error", "stale");
    out.put("stale_reason", why);
}

impl From<Stale> for String {
    fn from(Stale(_, m): Stale) -> String { m }
}

impl From<Both> for String {
    fn from(Both(_, m): Both) -> String { m }
}

/// A backup of `dir` (stored at VOL), with `parent` as its parent; dry when `plan`.
/// Comparison with the parent (and git's "racy git" rule):
/// - size and mtime, plus ctime and inode, as restic does;
/// - files a pull restored match without their (new) ctime and inode (`restored_before`, recorded at the pull);
/// - racy files are always read and hashed again: those whose recorded mtime is at or after the parent's own scan
///   start, since a write in the same timestamp tick as that scan can keep the size and mtime;
/// - `hash`: every file is read and hashed again (the parent is still recorded).
fn backup(s: &Session, dir: &Path, parent: Option<&str>, plan: bool, hash: bool) -> Result<SnapshotFile> {
    with_ids!(s, r => backup_in(s, r, dir, parent, plan, hash))
}

/// A backup of `dir` stored at volume path `root` (a sub-path folder's `/volume/<prefix>`, #899 part 2).
fn backup_at(s: &Session, dir: &Path, root: &str, parent: Option<&str>, plan: bool, hash: bool) -> Result<SnapshotFile> {
    with_ids!(s, r => backup_at_in(s, r, dir, root, parent, plan, hash, false))
}

/// How many packs the repository's index files name (not counting those marked for deletion, which no backup reuses)
/// that aren't in storage at the size the index gives: gone, or the wrong size (#1172 Codex). The size is the listing's
/// content_length, as the store reports it: the check relies on a listing that gives each object's real length.
fn unusable_index_packs<S: rustic_core::Open>(s: &Session, repo: &Repository<S>) -> Result<usize> {
    let dir = format!("{}data/", if s.c.vid.is_some() { "" } else { "repo/" });
    let listed: BTreeMap<String, u64> = rt().block_on(async {
        s.op.list_with(&dir).recursive(true).await.map_err(|e| said!(e, "listing packs: {}", e.kind()))
    })?
    .into_iter()
    .filter(|e| !e.path().ends_with('/'))
    .filter_map(|e| e.path().rsplit('/').next().map(|n| (n.to_string(), e.metadata().content_length())))
    .collect();
    let mut bad = 0;
    for f in repo.stream_files::<rustic_core::repofile::IndexFile>().map_err(|e| said!(e, "reading the index: {e}"))? {
        let (_, ix) = f.map_err(|e| said!(e, "reading the index: {e}"))?;
        for p in &ix.packs {
            if listed.get(&p.id.to_hex().to_string()) != Some(&u64::from(p.pack_size())) {
                bad += 1;
            }
        }
    }
    Ok(bad)
}

/// The per-file answer for a backup of folder `dir` (see `backup_in`): `None` without a usable local index (no
/// fast pull recorded here, or it can't be opened), and then nothing is trusted this way.
#[cfg(unix)]
fn restored_by_index(s: &Session, dir: &Path, root: &str) -> Option<rustic_core::RestoredFn> {
    let root = PathBuf::from(root);
    let state_dir = state_path(s.c).parent().map(Path::to_path_buf).unwrap_or_default();
    let ix = index::Index::open(&index::path_for(&state_dir, &s.c.name, dir)).ok()?;
    let ix = std::sync::Mutex::new(ix);
    #[cfg_attr(not(feature = "test-index-hooks"), allow(unused_variables))]
    let folder = dir.to_path_buf();
    Some(std::sync::Arc::new(move |path: &Path, local: &rustic_core::repofile::Node, parent: &rustic_core::repofile::Node| {
        // (the backup names a file by its directory, as stored (under the folder's root: VOL, or VOL/<prefix> for a
        //  sub-path folder), and the node by its name; the index keys files by their path relative to the folder)
        // (a symlink's target is compared as part of its node type, with its size and mtime, whatever this answers:
        //  only its new inode and ctime are left out, which carry nothing a pull could have changed)
        if local.is_symlink() {
            return true;
        }
        let Ok(rel_dir) = path.strip_prefix(&root) else { return false };
        let rel = rel_dir.join(local.name());
        test_hook("in-backup-trust", &folder, Some(&rel));
        let Ok(ix) = ix.lock() else { return false };
        // (a failed lookup, like a missing record, vouches for nothing: the file is read)
        ix.get(&rel).ok().flatten().is_some_and(|r| r.vouches(&index::Rec::of_nodes(local, parent)))
    }))
}
#[cfg(not(unix))]
fn restored_by_index(_: &Session, _: &Path, _: &str) -> Option<rustic_core::RestoredFn> {
    None
}

/// Whether folder `dir` has any local-index state (the database or its WAL files, readable or not): a folder a
/// fast pull has written, whose saved `restored_before` (from a CLI before #786) must not be trusted (#804).
fn has_fast_pull_state(s: &Session, dir: &Path) -> bool {
    let state_dir = state_path(s.c).parent().map(Path::to_path_buf).unwrap_or_default();
    let db = index::path_for(&state_dir, &s.c.name, dir);
    ["", "-wal", "-shm"].iter().any(|ext| {
        let mut p = db.clone().into_os_string();
        p.push(ext);
        std::fs::symlink_metadata(PathBuf::from(p)).is_ok()
    })
}

fn backup_in<S: rustic_core::IndexedIds>(s: &Session, repo: &Repository<S>, dir: &Path, parent: Option<&str>, plan: bool, hash: bool) -> Result<SnapshotFile> {
    backup_at_in(s, repo, dir, VOL, parent, plan, hash, false)
}

/// A push's backup: as [`backup_in`], but a snapshot whose tree equals the parent's (HEAD's) isn't written (#1050). The
/// returned snapshot then has no id ([`unchanged`]), and the push commits nothing.
fn backup_in_unless_unchanged<S: rustic_core::IndexedIds>(s: &Session, repo: &Repository<S>, dir: &Path, parent: Option<&str>, hash: bool) -> Result<SnapshotFile> {
    backup_at_in(s, repo, dir, VOL, parent, false, hash, true)
}

/// Whether a backup made with `skip_if_unchanged` found the tree equal to its parent's and wrote no snapshot.
fn unchanged(snap: &SnapshotFile) -> bool {
    snap.id == rustic_core::repofile::SnapshotId::default()
}

/// `backup_in`, with the folder stored at volume path `root` (`VOL`, or `VOL/<prefix>` for a sub-path folder): the
/// parent's tree at that path is the comparison. A sub-path folder keeps no local index, so nothing is trusted by
/// record there: every file that looks changed is read.
/// A folder that is gone by the end of its walk is refused, and so is (--fail-on-empty) an empty one where a real backup
/// would delete files: its disk went away meanwhile (#1271).
#[allow(clippy::too_many_arguments)]
fn backup_at_in<S: rustic_core::IndexedIds>(s: &Session, repo: &Repository<S>, dir: &Path, root: &str, parent: Option<&str>, plan: bool, hash: bool, skip_unchanged: bool) -> Result<SnapshotFile> {
    // (a clock probe this CLI made and a crash left behind is never backed up as one of the person's files, nor counted
    //  as a change (#884): removed first, by its recorded name only, on every backup path, dry or resumed)
    #[cfg(unix)]
    clean_probes(&state_path(s.c).parent().map(Path::to_path_buf).unwrap_or_default());
    let mut opts = BackupOptions::default();
    opts.as_path = Some(PathBuf::from(root));
    opts.dry_run = plan;
    // (the parent comparison without ctime and inode: a folder restored from HEAD is unchanged (prototype finding 4))
    // (files a fast pull proved are trusted per file, by their local index records (#780): a file whose record
    //  vouches for it as the backup reads it (same inode, ctime, size and mtime, the parent node's content, and both
    //  times older than the record's proof by the racy window) still holds what the pull wrote, so its new ctime and
    //  inode aren't compared with the parent's. Any other file is compared in full. No folder-wide time is used then)
    // (a sub-path folder's pull records the index too, relative to the folder: it vouches against the subtree the
    //  folder last matched (#899 part 2))
    let matched = |f: FolderState| if root == VOL { !is_partial(&f) && f.base == parent.unwrap_or_default() } else { f.prefix_base.as_deref() == parent };
    let restored = parent.filter(|_| folder_state(s.c, dir).is_some_and(matched)).and_then(|_| restored_by_index(s, dir, root));
    let mut parent_id = None;
    match parent {
        Some(p) => {
            opts.parent_opts.parents = vec![p.to_string()];
            // (an older client stored a snapshot in any case)
            opts.parent_opts.skip_if_unchanged = skip_unchanged && !plan && !old_client();
            let psnap = snapshot(repo, p)?;
            parent_id = Some(psnap.id);
            opts.parent_opts.racy_since = if hash {
                // (the earliest time, not the Unix epoch: a file can carry an mtime before 1970)
                Some(jiff::Timestamp::MIN)
            } else {
                // (2 s before the scan began: file timestamps come from a coarse kernel clock, up to a tick behind)
                // (or before a later push's that found the folder equal to this snapshot: it read those files again)
                let again = folder_state(s.c, dir).filter(|f| root == VOL && f.base == p)
                    .and_then(|f| f.unchanged_at?.parse::<jiff::Timestamp>().ok());
                psnap.summary.as_ref().map(|m| m.backup_start.timestamp().max(again.unwrap_or(jiff::Timestamp::MIN))
                    - jiff::SignedDuration::from_secs(2))
            };
            if let Some(f) = folder_state(s.c, dir) {
                // (a stamp only where pulls keep no local index (not unix), only from a state this CLI wrote (#804),
                //  and never for a folder with local-index state: on unix every pull records the index (#783))
                if !cfg!(unix) && f.base == p && restored.is_none() && f.state_version >= STATE_VERSION && !has_fast_pull_state(s, dir) {
                    // (no local index: the folder-wide stamp of a pull without --fast-pull, issue #783.
                    //  The fork trusts size+mtime, without ctime and inode, for files whose ctime is more than
                    //  RESTORED_BEFORE_MARGIN (2 s) before TIME. The pull recorded its end 50 ms after its last write
                    //  (pull_done); the cutoff is 25 ms before that end, so every file the restore wrote is trusted and
                    //  any change after the pull returned (a ctime at or after the end, less at most one coarse
                    //  timer tick) is compared as usual. TIME is in the future until 2 s have passed: waited for.
                    //  On a filesystem that stores ctimes in whole seconds (FAT, some network filesystems), a change in
                    //  the same second as the pull's end can get a ctime before the cutoff and be trusted as restored:
                    //  there, `--hash` (or a second's wait before editing) is the safe way)
                    if let Some(t) = f.restored_before.and_then(|t| t.parse::<jiff::Timestamp>().ok()) {
                        let time = t - jiff::SignedDuration::from_millis(25) + rustic_core::RESTORED_BEFORE_MARGIN;
                        let now = jiff::Timestamp::now();
                        if time > now {
                            std::thread::sleep(time.duration_since(now).unsigned_abs());
                        }
                        opts.parent_opts.restored_before = Some(time);
                    }
                }
            }
        }
        None => opts.parent_opts.force = true,
    }
    source_root(dir)?;
    let at = inside(dir).at("can't read", dir)?;
    let source = PathList::from_string(source_root(&at)?).map_err(|e| said!(e, "{e}"))?;
    // (which would make the folder's own path of it again)
    #[cfg(not(target_os = "linux"))]
    let source = source.sanitize().map_err(|e| anyhow!("{e}"))?;
    // (a sub-path folder's backup holds only its part of the volume and is never a version: marked so)
    // (and so does one of a folder with other disks than it had: see `places`)
    let part = root != VOL || places::PART.load(std::sync::atomic::Ordering::Relaxed);
    let mut tags = if part { "sbcloud,part" } else { "sbcloud" }.to_string();
    if let Some(word) = going(dir).and_then(|m| m.then.word) {
        tags = format!("{tags},{word}");
    }
    let snap = SnapshotOptions::default().host(Some("sbcloud".to_string())).add_tags(&tags).map_err(|e| anyhow!("{e}"))?
        .to_snapshot().map_err(|e| said!(e, "{e}"))?;
    trace(if plan { "backup: dry run" } else { "backup" });
    // (a file or folder that couldn't be read would be missing from the snapshot, and so deleted for everyone: the
    //  backup is strict (#1082). rustic_core then still reads everything else and reports every file it couldn't read
    //  through the progress hook (collected, with a fixed class each), but refuses before it saves the snapshot file:
    //  a failed push leaves no snapshot, so no orphan. The packs and index it uploaded before refusing stay in the
    //  repository, named by no snapshot; that's safe, and `prune` collects them once past its grace window.
    //  Strict also makes an extended attribute that can't be read a failure rather than a silent loss. A tree of the
    //  parent that can't be read isn't one: see the end)
    opts.strict = !old_client();
    // (push --skip-larger-than (and its default ceiling): the files over the limit, found by a metadata-only walk
    //  first, recorded in the snapshot's description, and kept at HEAD's version (#1082))
    let mut snap = snap;
    let skips = match skip_limit() {
        Some(limit) => plan_skips(repo, dir, &at, root, parent, limit)?,
        None => None,
    };
    if let Some(k) = &skips {
        snap.description = Some(k.description());
    }
    let watch = match parent {
        Some(p) if !plan && fail_on_empty() => deletes_files(s, repo, p, root)?,
        _ => false,
    };
    #[cfg(feature = "test-index-hooks")]
    if !plan {
        test_pause("SBCLOUD_TEST_PAUSE_BEFORE_BACKUP");
    }
    // (HEAD's record of the files it left out is part of what it says: a push whose record differs commits, though the
    //  tree is the same (a file now over the limit is kept at HEAD's version, or wasn't in HEAD at all))
    if let (true, Some(p)) = (opts.parent_opts.skip_if_unchanged, parent) {
        opts.parent_opts.skip_if_unchanged = snapshot(repo, p)?.description == snap.description;
    }
    // (a folder that is empty now has no file for the index to vouch for: the wrapper, whose snapshot has the volume's root.
    //  Without this each push of an empty pulled folder left a snapshot without /volume on create-only storage, #1051 Codex.
    //  Only a shortcut: a folder emptied from here on is still found by the walk, below)
    let restored = restored.filter(|_| root != VOL || !is_empty(&at));
    test_hook("after-skip-plan", dir, None);
    unit_hook("before-archive", dir);
    // (the backup through the wrapper (see KeepSkipped): the skipped files kept or left out, and, for a whole folder,
    //  the volume's root yielded first. The fork's walker doesn't yield the folder itself, so a walk that finds nothing
    //  (an empty folder, one whose files are all skipped, or one emptied while the backup starts) would otherwise hold
    //  no /volume at all, a HEAD no command can read (#1093). No per-file trust from the local index on this path (the
    //  fork's archive takes none): files a pull wrote may be read again)
    let paths = source.paths();
    let walk_checked = std::cell::Cell::new(false);
    let wrapped = |snap: SnapshotFile, keep: &Skips| -> Result<rustic_core::RusticResult<SnapshotFile>> {
        walk_checked.set(true);
        let local = rustic_core::LocalSource::new(opts.ignore_save_opts, &opts.excludes, &opts.ignore_filter_opts, &paths)
            .map_err(|e| said!(e, "backup: {}", named_in(&e.to_string())))?;
        // (the same node the fork makes for the volume's root when an entry below needs it)
        let root_node = (root == VOL).then(|| rustic_core::repofile::Node::new_node(std::ffi::OsStr::new(&VOL[1..]),
            rustic_core::repofile::NodeType::Dir, rustic_core::repofile::Metadata { mode: Some(0o755), ..Default::default() }));
        let src = KeepSkipped { inner: local, dir: dir.to_path_buf(), root: paths[0].clone(), root_node, watch, plan, skip: std::sync::Arc::new(keep.by_source_path(&paths[0])) };
        Ok(repo.archive(&opts, &src, snap, &paths))
    };
    progress::collect_start(dir, root);
    take_unread_parent();
    refusal::refused_read();
    // (and with a folder in it that has a tag, which only the wrapper leaves out: see `is_tag`)
    // (with another disk in it too: that one's top folder has a tag)
    // (and with --fail-on-empty while one is away: only the wrapper counts its place)
    let restored = restored.filter(|_| (if skip_limit().is_some() { !TAGS_BELOW.load(std::sync::atomic::Ordering::Relaxed) } else { !tags_below(&at) }) && !places::any(dir));
    let asked = places::walk(dir, &paths[0]);
    let restored = restored.filter(|_| !asked);
    let r = match (&skips, restored) {
        (Some(k), _) => wrapped(snap, k)?,
        // (without the local index's trust: the wrapper, so a whole folder's volume root is always there, and the end of
        //  the walk is checked before the snapshot is saved. It is the same backup otherwise)
        (None, None) => wrapped(snap, &Skips::default())?,
        (None, Some(f)) => {
            let again = snap.clone();
            match repo.backup_with_restored(&opts, &source, snap, f) {
                // (what the walk actually found decides, not a look at the folder before it: a whole folder whose
                //  walk found nothing has no /volume (its only tree is the root's). That snapshot is this push's own,
                //  named by nothing; the backup is made again through the wrapper. It is left where it is, never
                //  deleted here: a VM's credentials can only create, and the repository refuses a delete outside
                //  forget, prune and squash. Like a push that lost the race for HEAD, it is an orphan, which forget
                //  drops once it is past the grace)
                Ok(r) if root == VOL && r.summary.as_ref().is_some_and(|m| m.total_dirs_processed < 2) => {
                    trace(&format!("backup: the walk found nothing; snapshot {} has no /volume and is left for forget", short(&r.id.to_hex().to_string())));
                    wrapped(again, &Skips::default())?
                }
                r => r,
            }
        }
    };
    let failed = progress::collect_take();
    trace("backup: done");
    // (the wrapper looks at the end of the walk, before the snapshot is saved: when that passed and every file was read,
    //  the snapshot is whole, whatever became of the folder since. Else: here, and the snapshot of the path with the
    //  local index is removed where storage allows, or left as that of a push that lost the race for HEAD is)
    if r.is_err() || !walk_checked.get() {
        walk_ended(plan);
        if let Some(lost) = lost(dir, watch) {
            if let (Ok(r), false) = (&r, plan) {
                let _ = repo.delete_snapshots(&[r.id]);
            }
            return Err(lost.into());
        }
    }
    if failed.total > 0 {
        return Err(FileReport { kind: ReportKind::Unreadable, report: failed, dir: dir.into() }.into());
    }
    let mut r = r.map_err(|e| said!(e, "backup: {}", named_in(&e.to_string())))?;
    // (the library takes every file under a tree of the parent that it can't load for a new one. A backup is right all the same: it
    //  reads them again. A dry one's answer, what is new or gone, would be wrong)
    if plan && !logger_on(log::LevelFilter::Off) {
        bail!("the folder can't be compared: the library's warnings don't arrive");
    }
    if let (true, Some(p), Some(e)) = (plan, parent, take_unread_parent()) {
        return Err(said!(refusal::refused_read(), "couldn't read all of snapshot {} to compare the folder with it: {e}", short(p)));
    }
    // (and when it can't read the parent's snapshot file, it goes on with no parent: a version stored like that would have no history)
    if let (Some(p), true) = (parent, r.parent != parent_id && !old_client()) {
        bail!("couldn't read snapshot {} to compare the folder with it; nothing was committed", short(p));
    }
    if let (true, Some(p)) = (plan, parent) {
        places::count(s, repo, dir, root, p, &mut r, hash)?;
    }
    *LAST_SKIPS.lock().unwrap_or_else(|e| e.into_inner()) = skips;
    // (strict refuses any error before it saves; kept as a second check)
    let errors = r.summary.as_ref().map_or(0, |m| m.error_count);
    if errors > 0 {
        bail!("{errors} file(s) or folder(s) could not be read; nothing was committed. Fix their permissions, or move them \
               out of the folder");
    }
    Ok(r)
}

/// Hooks build only: SBCLOUD_TEST_OLD_CLIENT=1 acts as a client from before the checks on failed pushes' snapshots
/// (#1094), before strict backups (#1082) and before the check of a version's parent (#1311), so the rows can make the snapshots and histories such clients leave.
#[cfg(feature = "test-index-hooks")]
fn old_client() -> bool {
    std::env::var("SBCLOUD_TEST_OLD_CLIENT").is_ok_and(|v| v == "1")
}
#[cfg(not(feature = "test-index-hooks"))]
fn old_client() -> bool {
    false
}

/// A snapshot from an older client's push that failed: some files couldn't be read, so they are missing from it, and the push refused
/// to commit it (see `backup_at_in`). A client from before strict
/// backups (#1082) stored the snapshot all the same, so such snapshots exist beside the committed ones; nothing may take one for a version of the folder.
pub(crate) fn incomplete(s: &SnapshotFile) -> bool {
    s.summary.as_ref().is_some_and(|m| m.error_count > 0)
}

/// Refuses `snap` when it is [`incomplete`]: restoring it, or building on it, would drop the files its push couldn't
/// read (a pull with --delete deletes them). When it is HEAD's own snapshot (an older repair-head could commit one),
/// that is a HEAD problem (exit 5): repair-head lists the complete snapshots, for a person to choose.
fn refuse_incomplete(s: &Session, snap: &SnapshotFile) -> Result<()> {
    if !incomplete(snap) {
        return Ok(());
    }
    if old_client() {
        return Ok(());
    }
    let id = snap.id.to_hex().to_string();
    let why = "from a push that failed (files it couldn't read are missing from it)";
    if s.head().ok().and_then(|h| h.head.as_ref()).is_some_and(|h| h.snapshot == id) {
        return Err(HeadProblem(format!("HEAD names snapshot {}, which is {why}", short(&id))).into());
    }
    bail!("snapshot {} is {why}; it was never committed", short(&id))
}

/// [`refuse_incomplete`] for HEAD's snapshot, then for a folder's base (a sub-path folder's sentinel aside): a folder
/// that last matched a failed push's snapshot (pulled from it) may lack the files it couldn't read. A snapshot that is
/// gone or damaged is left to the command's own handling of it; one that can't be fetched is an error.
fn refuse_incomplete_ids(s: &Session, head: Option<&str>, base: Option<&str>) -> Result<()> {
    if let Some(snap) = head.map(|h| snapshot_if_readable(s, h)).transpose()?.flatten() {
        refuse_incomplete(s, &snap)?;
    }
    if let Some(b) = base.filter(|b| *b != NO_BASE && Some(*b) != head) {
        if let Some(snap) = snapshot_if_readable(s, b)? {
            if refuse_incomplete(s, &snap).is_err() {
                bail!("this folder last matched snapshot {}, from a push that failed (files it couldn't read are missing \
                       from it), so the folder may lack them too. Pull HEAD into a new folder and move your changes there",
                      short(b));
            }
        }
    }
    Ok(())
}

/// Snapshot `id`; none when its file is gone, or damaged: its content no longer hashes to its name. One that is there and
/// whole but can't be read is an error, never "none": a check that a passing network failure turns off is no check.
fn snapshot_if_readable(s: &Session, id: &str) -> Result<Option<SnapshotFile>> {
    let couldnt = |by: &dyn refusal::Cause, e: String| refusal::told(format!("couldn't read snapshot {} to check it: {e}; nothing was changed", short(id)), by);
    // (hooks build only: SBCLOUD_TEST_SNAPSHOT_READ_FAIL=STEP:ID makes the first read of that snapshot fail, then STEP,
    //  which is `fetch` or `again`)
    #[cfg(feature = "test-index-hooks")]
    let fails = |step: &str| std::env::var("SBCLOUD_TEST_SNAPSHOT_READ_FAIL").ok()
        .and_then(|v| v.split_once(':').map(|(s, i)| i == id && (step == "first" || step == s))).unwrap_or(false);
    #[cfg(not(feature = "test-index-hooks"))]
    let fails = |_: &str| false;
    // (a repository that doesn't open, with a wrong password say, is its own error)
    s.at_least(Level::Ids)?;
    let first = || -> Result<SnapshotFile> {
        if fails("first") {
            bail!("the first read failed (test hook)");
        }
        with_ids!(s, r => snapshot(r, id))
    };
    // (past the local cache, whose copy may be the damaged one)
    let again = || -> Result<SnapshotFile> {
        if fails("again") {
            bail!("the second read failed (test hook)");
        }
        snapshot(&s.c.open_uncached()?, id)
    };
    if let Ok(snap) = first() {
        return Ok(Some(snap));
    }
    let file = format!("{}snapshots/{id}", repair::repo_dir(s.c));
    let fetched = if fails("fetch") {
        Err(opendal::Error::new(opendal::ErrorKind::PermissionDenied, "test hook"))
    } else {
        rt().block_on(async { s.op.read(&file).await })
    };
    match fetched {
        // (only a full id names a file)
        Err(e) if e.kind() == opendal::ErrorKind::NotFound && id.len() == 64 => Ok(None),
        Err(e) => Err(couldnt(&e, e.kind().to_string())),
        Ok(data) if !named_by_content(id, &data.to_vec()) => Ok(None),
        // (the file is whole, so the first read failed for another reason: once more, and now its error counts)
        Ok(_) => again().map(Some).map_err(|e| couldnt(&e, format!("{e:#}"))),
    }
}

/// Whether `data` is what a repository file named `id` was written with: the name is its SHA-256.
fn named_by_content(id: &str, data: &[u8]) -> bool {
    use sha2::Digest;
    sha2::Sha256::digest(data).iter().map(|b| format!("{b:02x}")).collect::<String>() == id
}

/// The folder a backup reads, as the source's path: refused unless it is a directory (a file given as the folder would
/// be backed up as the volume's only entry, with no /volume), and unless its path is valid UTF-8. The fork takes the
/// source as a string: a path that isn't UTF-8 would be read lossily, as another folder (one whose name has U+FFFD
/// where this one's has the byte), while the size limit's walk reads this one (#1093). The messages name no path.
fn source_root(dir: &Path) -> Result<&str> {
    match std::fs::metadata(dir) {
        Ok(m) if m.is_dir() => {}
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(told_at(dir, format!("the folder to back up can't be looked at ({e}); nothing was committed"), &e)),
        _ => bail!("the folder to back up isn't a folder (a file, or gone); nothing was committed"),
    }
    dir.to_str().ok_or_else(|| anyhow!("the folder's path isn't valid UTF-8, which isn't supported; nothing was committed. \
        Rename it (or the folder holding it)"))
}

/// A destination folder's path for a restore, as the fork takes it (a string): refused unless it is valid UTF-8, which
/// a lossy conversion would turn into another folder's path (#1093). Before anything is changed.
fn dest_root(dir: &Path) -> Result<&str> {
    dir.to_str().ok_or_else(|| anyhow!("the destination's path isn't valid UTF-8, which isn't supported; nothing was \
        changed. Rename it (or the folder holding it)"))
}

// (unit tests only: a callback at a named point (`before-archive`: a backup's walk is next), on the calling thread)
#[cfg(test)]
type UnitHook = Box<dyn Fn(&str, &Path)>;
#[cfg(test)]
thread_local! {
    static UNIT_HOOK: std::cell::RefCell<Option<UnitHook>> = const { std::cell::RefCell::new(None) };
}
#[cfg(test)]
fn unit_hook(point: &str, dir: &Path) {
    UNIT_HOOK.with(|h| if let Some(f) = h.borrow().as_ref() { f(point, dir) });
}
#[cfg(not(test))]
fn unit_hook(_: &str, _: &Path) {}

// ---------- push --skip-larger-than: skipped files keep HEAD's version (#1082) ----------

/// The default ceiling for `push`, 1 TB (10^12 bytes, as CoCalc's backups use): the fork reads files hole-aware on
/// Linux (SEEK_DATA), so a large sparse file costs its data plus chunk references; the ceiling only caps that. Elsewhere
/// there is no default.
const DEFAULT_SKIP_LIMIT: u64 = 1_000_000_000_000;
/// The limit this command's backups apply (`push` only; u64::MAX = none, so `--skip-larger-than 0` skips every
/// nonempty file).
static SKIP_LIMIT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(u64::MAX);
/// `push --fail-on-skip`: a file over the limit fails the push instead.
static FAIL_ON_SKIP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// `push` and `sync --fail-on-empty`: an empty folder doesn't replace a version that has files.
static FAIL_ON_EMPTY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// `push --force --delete-from-head=N`: how many files may go from HEAD, see [`forced`].
static DELETE_FROM_HEAD: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
/// The skips of the last backup that saved a snapshot (or a plan): what `push` reports.
static LAST_SKIPS: std::sync::Mutex<Option<Skips>> = std::sync::Mutex::new(None);
/// The snapshot description's marker for the skipped-files record (one line: the marker, a space, JSON).
const SKIP_MARKER: &str = "SBCLOUD_SKIPPED_FILES ";
/// The files a skipped-files record lists (with the counts of all).
const SKIP_RECORD_CAP: usize = progress::REPORT_CAP;
/// In the error a file archived from HEAD's version gets when the backup would read it after all (racy, or --hash).
/// The markers are for people reading the error: the class (`too-large` here) is recorded by path where the push
/// refuses the file (`progress::note_refused`), never read back from the message.
pub const KEPT_UNREADABLE: &str = "[sbcloud-skipped-too-large]";
/// In the error a kept file gets when it is gone with its folder by the time the backup walks it: class `vanished`.
pub const KEPT_VANISHED: &str = "[sbcloud-skipped-vanished]";
/// In the error a kept file gets when the backup finds a folder, a link or anything else but a regular file at its path:
/// class `not-a-file`.
pub const KEPT_REPLACED: &str = "[sbcloud-skipped-replaced]";

fn skip_limit() -> Option<u64> {
    Some(SKIP_LIMIT.load(std::sync::atomic::Ordering::Relaxed)).filter(|&l| l < u64::MAX)
}

/// One skipped file: its path relative to the folder, its size, and HEAD's node at that path (a regular file), whose
/// version the snapshot keeps; `None`: HEAD has none, and the file is left out (absent, reported).
#[derive(Clone, Debug)]
struct Skipped {
    /// The path relative to the folder, as shown (lossy for a name that isn't UTF-8).
    rel: String,
    /// The same path, exact: what the backup's source and HEAD's tree are matched by.
    path: PathBuf,
    size: u64,
    head: Option<rustic_core::repofile::Node>,
}

/// A backup's skipped files (all of them: the record and the report cap what they show).
#[derive(Clone, Debug, Default)]
struct Skips {
    limit: u64,
    files: Vec<Skipped>,
}

/// The skipped-files record in a snapshot's description: `{max_file_bytes, count, kept_count, files: [{path, size,
/// kept}]}`, the first SKIP_RECORD_CAP files. Paths are relative to the volume's root; values, never keys.
#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SkipRecord {
    max_file_bytes: u64,
    count: u64,
    kept_count: u64,
    files: Vec<SkipRecordFile>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SkipRecordFile {
    path: String,
    size: u64,
    kept: bool,
}

impl Skips {
    fn record(&self) -> SkipRecord {
        SkipRecord {
            max_file_bytes: self.limit,
            count: self.files.len() as u64,
            kept_count: self.files.iter().filter(|f| f.head.is_some()).count() as u64,
            files: self.files.iter().take(SKIP_RECORD_CAP).map(|f| SkipRecordFile { path: f.rel.clone(), size: f.size, kept: f.head.is_some() }).collect(),
        }
    }
    fn description(&self) -> String {
        format!("{SKIP_MARKER}{}", serde_json::to_string(&self.record()).unwrap_or_default())
    }
    /// The skipped files by the path the backup's source names them (under `source_root`, the folder as rustic reads it).
    fn by_source_path(&self, source_root: &Path) -> BTreeMap<PathBuf, Option<rustic_core::repofile::Node>> {
        self.files.iter().map(|f| (source_root.join(&f.path), f.head.clone())).collect()
    }
    /// As a report: each file `too-large` (the first REPORT_CAP), with whether HEAD's version was kept.
    fn report(&self) -> (Vec<serde_json::Value>, u64) {
        let list = self.files.iter().take(progress::REPORT_CAP)
            .map(|f| serde_json::json!({ "path": redact::scrub(&f.rel), "class": progress::Class::TooLarge, "kept": f.head.is_some() })).collect();
        (list, self.files.len() as u64)
    }
}

/// A snapshot's skipped-files record, from its description: `None` when it has none. A description that starts with
/// the marker but doesn't parse is an error, never "nothing skipped".
fn skip_record(snap: &SnapshotFile) -> Result<Option<SkipRecord>> {
    let Some(d) = snap.description.as_deref() else { return Ok(None) };
    let Some(json) = d.strip_prefix(SKIP_MARKER) else { return Ok(None) };
    let r: SkipRecord = serde_json::from_str(json.trim_end()).map_err(|_| anyhow!("snapshot {}'s skipped-files record is malformed", short(&snap.id.to_hex())))?;
    // (consistent counts only: the list is the first min(count, cap) files, and its kept and left-out files fit
    //  within the counts; anything else could hide a stale file)
    let listed_kept = r.files.iter().filter(|f| f.kept).count() as u64;
    let listed_out = r.files.len() as u64 - listed_kept;
    if r.files.len() as u64 != r.count.min(SKIP_RECORD_CAP as u64) || r.kept_count > r.count || listed_kept > r.kept_count
        || listed_out > r.count - r.kept_count {
        bail!("snapshot {}'s skipped-files record is malformed", short(&snap.id.to_hex()));
    }
    Ok(Some(r))
}

/// The files a backup of `dir` (read at `at`, stored at `root`) skips under `limit`, each with HEAD's (the parent's) version where it
/// has a regular file there. `None` if there are none. Refused, nothing uploaded: with --fail-on-skip, or for a sub-path
/// folder (its subtree is grafted into HEAD; keeping HEAD's versions there isn't done).
fn plan_skips<S: rustic_core::IndexedTree>(repo: &Repository<S>, dir: &Path, at: &Path, root: &str, parent: Option<&str>, limit: u64) -> Result<Option<Skips>> {
    let big = larger_than(at, limit);
    if big.files.is_empty() {
        return Ok(None);
    }
    if FAIL_ON_SKIP.load(std::sync::atomic::Ordering::Relaxed) || root != VOL {
        let mut r = progress::Report::default();
        for f in &big.files {
            r.add(progress::Entry { path: Some(f.0.to_string_lossy().into_owned()), class: progress::Class::TooLarge });
        }
        return Err(FileReport { kind: ReportKind::Skipped, report: r.sorted(), dir: dir.into() }.into());
    }
    let psnap = parent.map(|p| snapshot(repo, p)).transpose()?;
    let mut files = Vec::with_capacity(big.files.len());
    for (path, size) in big.files {
        // (a lookup that fails for any reason but "not there" fails the push: treating a transient read error as
        //  "not in HEAD" would leave HEAD's version out of the new snapshot, a silent deletion, #1093)
        let head = match psnap.as_ref() {
            Some(ps) => head_file_node(repo, ps, &path)?,
            None => None,
        };
        files.push(Skipped { rel: path.to_string_lossy().into_owned(), path, size, head });
    }
    Ok(Some(Skips { limit, files }))
}

/// HEAD's node for the regular file at volume path `rel`: `Ok(None)` only when it is not there (a component is missing,
/// or not a directory, or the node is not a file); any error reading a tree is returned, never taken for "not there".
fn head_file_node<S: rustic_core::IndexedTree>(repo: &Repository<S>, snap: &SnapshotFile, rel: &Path) -> Result<Option<rustic_core::repofile::Node>> {
    #[cfg(feature = "test-index-hooks")]
    if std::env::var("SBCLOUD_TEST_HOOK_HEAD_LOOKUP_FAIL").is_ok_and(|v| v == "1") {
        bail!("couldn't read HEAD's tree (test hook)");
    }
    // (by OS name, component by component: a name that isn't UTF-8 is matched exactly)
    let path = Path::new(&VOL[1..]).join(rel);
    let mut subtree = Some(snap.tree);
    let mut node = None;
    for c in path.components() {
        let std::path::Component::Normal(name) = c else { continue };
        let Some(id) = subtree else { return Ok(None) };
        let tree = repo.get_tree(&id).map_err(|e| said!(e, "couldn't read HEAD's tree to keep a skipped file: {e}"))?;
        let Some(n) = tree.nodes.into_iter().find(|n| n.name() == name) else { return Ok(None) };
        subtree = n.subtree;
        node = Some(n);
    }
    Ok(node.filter(|n| n.is_file()))
}

/// The backup's source with the skipped files taken out: one HEAD has is given HEAD's own node (its metadata), so the
/// parent comparison matches it and the snapshot keeps HEAD's content without reading the file; one HEAD lacks is left
/// out. A file the backup would read after all (racy, or --hash, which trust no match) fails with KEPT_UNREADABLE, so
/// the push fails with that file reported `too-large`: never the new bytes, never silently absent.
/// Only the files the walk before listed are touched: a file that grew past the limit since is backed up whole.
/// A kept file that is gone by the time the backup walks its folder (removed or renamed after the walk before, #1093)
/// still gets HEAD's node, put in its place in the walk's order (the walk is depth-first with each folder's entries in
/// path order, which is `Path`'s order, so the place is known), as long as its folder is still there. If its folder is
/// gone too, it can't be placed cleanly: the entry is an error (class `vanished`), so the strict backup refuses before it
/// saves a snapshot, and no orphan is left. Either way the snapshot never drops a file it reports kept.
struct KeepSkipped {
    inner: rustic_core::LocalSource,
    /// The folder's own path, for [`lost`].
    dir: PathBuf,
    /// The folder as the source names it (its entries' paths start with it).
    root: PathBuf,
    /// The volume root's node, yielded first (a whole folder only).
    root_node: Option<rustic_core::repofile::Node>,
    /// See [`lost`].
    watch: bool,
    /// Tests only: the pause at the end of the walk
    plan: bool,
    skip: std::sync::Arc<BTreeMap<PathBuf, Option<rustic_core::repofile::Node>>>,
}

enum SkipOpen<O> {
    Read(O),
    Refuse(String),
}

impl<O: rustic_core::ReadSourceOpen> rustic_core::ReadSourceOpen for SkipOpen<O> {
    type Reader = O::Reader;
    fn open(self) -> rustic_core::RusticResult<Self::Reader> {
        match self {
            SkipOpen::Read(o) => o.open(),
            SkipOpen::Refuse(p) => Err(refuse_kept(p)),
        }
    }
    fn open_with_holes(self) -> rustic_core::RusticResult<rustic_core::SourceReader<Self::Reader>> {
        match self {
            SkipOpen::Read(o) => {
                let opened = o.open_with_holes();
                #[cfg(feature = "test-index-hooks")]
                test_pause("SBCLOUD_TEST_PAUSE_AFTER_OPEN");
                opened
            }
            SkipOpen::Refuse(p) => Err(refuse_kept(p)),
        }
    }
}

fn refuse_kept(path: String) -> Box<rustic_core::RusticError> {
    progress::note_refused(&path, progress::Class::TooLarge);
    rustic_core::RusticError::new(rustic_core::ErrorKind::InputOutput,
        format!("{KEPT_UNREADABLE} larger than --skip-larger-than, and HEAD's version can't be kept without reading it"))
        .attach_context("path", path)
}

fn kept_vanished(path: &Path) -> Box<rustic_core::RusticError> {
    progress::note_refused(&path.to_string_lossy(), progress::Class::Vanished);
    rustic_core::RusticError::new(rustic_core::ErrorKind::InputOutput,
        format!("{KEPT_VANISHED} a skipped file was removed with its folder during the push; HEAD's version can't be kept"))
        .attach_context("path", path.to_string_lossy().into_owned())
}

fn kept_replaced(path: &Path) -> Box<rustic_core::RusticError> {
    progress::note_refused(&path.to_string_lossy(), progress::Class::NotAFile);
    rustic_core::RusticError::new(rustic_core::ErrorKind::InputOutput,
        format!("{KEPT_REPLACED} a skipped file was replaced by a folder or a link during the push; HEAD's version can't be kept"))
        .attach_context("path", path.to_string_lossy().into_owned())
}

type SkipItem<O> = rustic_core::RusticResult<rustic_core::ReadSourceEntry<SkipOpen<O>>>;

struct SkipIter<O, I> {
    inner: I,
    /// Asked once the walk has ended: why it can't be trusted, if so ([`lost`]).
    lost: Box<dyn Fn() -> Option<NoFiles> + Send>,
    skip: std::sync::Arc<BTreeMap<PathBuf, Option<rustic_core::repofile::Node>>>,
    /// The kept files not yet met in the walk, in path order.
    pending: std::collections::VecDeque<(PathBuf, rustic_core::repofile::Node)>,
    /// The deepest folder the walk has open: the last entry yielded when that is a folder, else the folder holding it
    /// (the folder itself at the start). A kept file can be put in its place only inside it or one of its parents.
    open: PathBuf,
    /// A kept path that is a folder now: it and everything below it are left out (the push fails anyway).
    dropping: Option<PathBuf>,
    /// Items ready to yield, in order.
    out: std::collections::VecDeque<SkipItem<O>>,
    done: bool,
}

impl<O, I> SkipIter<O, I> {
    fn new(inner: I, root: PathBuf, root_node: Option<rustic_core::repofile::Node>, lost: Box<dyn Fn() -> Option<NoFiles> + Send>, skip: std::sync::Arc<BTreeMap<PathBuf, Option<rustic_core::repofile::Node>>>) -> Self {
        let pending = skip.iter().filter_map(|(p, h)| Some((p.clone(), h.clone()?))).collect();
        let mut out = std::collections::VecDeque::new();
        if let Some(n) = root_node {
            out.push_back(Ok(rustic_core::ReadSourceEntry { path: root.clone(), node: n, open: None }));
        }
        SkipIter { inner, lost, skip, pending, open: root, dropping: None, out, done: false }
    }
    /// Every kept file before `until` (all, at the end) that the walk didn't yield: HEAD's node in its place when its
    /// folder is open in the walk, else an error (its folder is gone, or no longer a folder: a path that only starts
    /// with it, such as a link of the same name, isn't one).
    fn place_missing(&mut self, until: Option<&Path>) {
        while let Some((p, _)) = self.pending.front() {
            if until.is_some_and(|u| p.as_path() >= u) {
                break;
            }
            let (p, head) = self.pending.pop_front().expect("a front entry");
            match p.parent().filter(|d| self.open.starts_with(d)) {
                Some(d) => {
                    let refuse = SkipOpen::Refuse(p.to_string_lossy().into_owned());
                    self.open = d.to_path_buf();
                    self.out.push_back(Ok(rustic_core::ReadSourceEntry { path: p, node: head, open: Some(refuse) }));
                }
                None => self.out.push_back(Err(kept_vanished(&p))),
            }
        }
    }
}

impl<O, I: Iterator<Item = rustic_core::RusticResult<rustic_core::ReadSourceEntry<O>>>> Iterator for SkipIter<O, I> {
    type Item = SkipItem<O>;
    fn next(&mut self) -> Option<Self::Item> {
        loop {
            if let Some(x) = self.out.pop_front() {
                return Some(x);
            }
            if self.done {
                return None;
            }
            let e = match self.inner.next() {
                None => {
                    self.done = true;
                    self.place_missing(None);
                    // (an error, so the strict backup refuses before it saves a snapshot without the files)
                    if let Some(l) = (self.lost)() {
                        self.out.push_back(Err(rustic_core::RusticError::new(rustic_core::ErrorKind::InputOutput, l.to_string())));
                    }
                    continue;
                }
                Some(Err(e)) => return Some(Err(e)),
                Some(Ok(mut e)) => {
                    if e.node.is_dir() {
                        places::walked(&e.path);
                    }
                    let had = e.node.meta.extended_attributes.len();
                    e.node.meta.extended_attributes.retain(|a| !is_tag(&a.name));
                    // (each new tag changes that time: the next push would find a new version, and give it another one)
                    if e.node.meta.extended_attributes.len() != had {
                        e.node.meta.ctime = None;
                    }
                    e
                }
            };
            if let Some(d) = &self.dropping {
                if e.path.starts_with(d) {
                    continue;
                }
                self.dropping = None;
            }
            // (kept files that sort before this entry and weren't met: placed first)
            self.place_missing(Some(&e.path));
            // (this entry is a kept path itself: met)
            if self.pending.front().is_some_and(|(p, _)| *p == e.path) {
                self.pending.pop_front();
            }
            let kept = matches!(self.skip.get(&e.path), Some(Some(_)));
            // (a kept file that is now a folder, a link or anything else but a regular file: HEAD's version can't
            //  stand in for it, and the new entry must not be committed as if HEAD's were kept. An error, so the strict
            //  backup refuses before it saves; a folder's entries are left out with it)
            if kept && !e.node.is_file() {
                if e.node.is_dir() {
                    self.dropping = Some(e.path.clone());
                }
                self.out.push_back(Err(kept_replaced(&e.path)));
                continue;
            }
            self.open = if e.node.is_dir() { e.path.clone() } else { e.path.parent().map(Path::to_path_buf).unwrap_or_default() };
            let item = match self.skip.get(&e.path).filter(|_| e.node.is_file()) {
                None => Some(rustic_core::ReadSourceEntry { path: e.path, node: e.node, open: e.open.map(SkipOpen::Read) }),
                // (HEAD's node: its name is this entry's, its metadata HEAD's, so the comparison matches it)
                Some(Some(head)) => {
                    let p = e.path.to_string_lossy().into_owned();
                    Some(rustic_core::ReadSourceEntry { path: e.path, node: head.clone(), open: Some(SkipOpen::Refuse(p)) })
                }
                // (HEAD has no version: left out, and reported)
                Some(None) => None,
            };
            if let Some(i) = item {
                self.out.push_back(Ok(i));
            }
        }
    }
}

impl KeepSkipped {
    fn lost(&self) -> Box<dyn Fn() -> Option<NoFiles> + Send> {
        let (dir, watch, plan) = (self.dir.clone(), self.watch, self.plan);
        Box::new(move || {
            walk_ended(plan);
            lost(&dir, watch)
        })
    }
}

impl rustic_core::ReadSource for KeepSkipped {
    type Open = SkipOpen<<rustic_core::LocalSource as rustic_core::ReadSource>::Open>;
    type Iter = SkipIter<<rustic_core::LocalSource as rustic_core::ReadSource>::Open, <rustic_core::LocalSource as rustic_core::ReadSource>::Iter>;
    fn size(&self) -> rustic_core::RusticResult<Option<u64>> {
        self.inner.size()
    }
    fn entries(&self) -> Self::Iter {
        SkipIter::new(self.inner.entries(), self.root.clone(), self.root_node.clone(), self.lost(), self.skip.clone())
    }
    fn strict_entries(&self) -> Self::Iter {
        SkipIter::new(self.inner.strict_entries(), self.root.clone(), self.root_node.clone(), self.lost(), self.skip.clone())
    }
}

/// `push`'s report of the files its backup skipped: `--json` `skipped` ({path, class: too-large, kept}, the first
/// REPORT_CAP) and `skipped_total`, or a plain summary. Nothing when there were none.
/// A path for a plain-text summary: control characters escaped (a path, or one from a snapshot description any writer
/// can set, must not move the cursor or forge lines on a terminal). `--json` output is escaped by JSON itself.
fn plain_path(p: &str) -> String {
    p.chars().map(|c| if c.is_control() { c.escape_default().to_string() } else { c.to_string() }).collect()
}

fn report_skips(out: &mut Out) {
    let Some(k) = LAST_SKIPS.lock().unwrap_or_else(|e| e.into_inner()).take() else { return };
    let (list, total) = k.report();
    out.put("skipped", list);
    out.put("skipped_total", total);
    let names: Vec<String> = k.files.iter().take(SUMMARY_CAP)
        .map(|f| format!("{} ({})", plain_path(&f.rel), if f.head.is_some() { "too-large, HEAD's version kept" } else { "too-large, not in HEAD: left out" })).collect();
    let more = total.saturating_sub(names.len() as u64);
    out.say(format!("{total} file(s) larger than {} were not read: {}{}", human(k.limit), names.join(", "),
        if more > 0 { format!(", and {more} more") } else { String::new() }));
}

/// `pull`'s report of the files restored at an older version: those the restored snapshot's skipped-files record says
/// kept HEAD's version, under the pulled path `rel` (volume-relative; "" for all), as `--json` `stale` ({path, class:
/// too-large}, the first REPORT_CAP) and `stale_total`, or a plain summary. Nothing when there are none.
fn report_stale(snap: &SnapshotFile, rel: &str, out: &mut Out) -> Result<()> {
    let Some(r) = skip_record(snap)? else { return Ok(()) };
    let under = |p: &str| rel.is_empty() || p == rel || p.strip_prefix(rel).is_some_and(|t| t.starts_with('/'));
    let listed: Vec<&SkipRecordFile> = r.files.iter().filter(|f| f.kept && under(&f.path)).collect();
    // (the record lists the first files only: a whole pull counts them all; a sub-path pull, those listed, marked
    //  incomplete when the record leaves out kept files, which may be under the path, even when none listed is)
    let unlisted_kept = r.kept_count.saturating_sub(r.files.iter().filter(|f| f.kept).count() as u64);
    let incomplete = !rel.is_empty() && unlisted_kept > 0;
    let total = if rel.is_empty() { r.kept_count } else { listed.len() as u64 };
    if total > 0 {
        let list: Vec<serde_json::Value> = listed.iter().take(progress::REPORT_CAP)
            .map(|f| serde_json::json!({ "path": redact::scrub(&f.path), "class": progress::Class::TooLarge })).collect();
        out.put("stale", list);
        out.put("stale_total", total);
        let names: Vec<String> = listed.iter().take(SUMMARY_CAP).map(|f| format!("{} (too-large)", plain_path(&f.path))).collect();
        let more = total.saturating_sub(names.len() as u64);
        out.say(format!("{total} file(s) restored at an older version (larger than the push's --skip-larger-than): {}{}",
            names.join(", "), if more > 0 { format!(", and {more} more") } else { String::new() }));
    }
    if incomplete {
        out.put("stale_incomplete", true);
        out.say(format!("(the snapshot's record of skipped files lists only the first {}: {unlisted_kept} more kept at an \
            older version may be under this path)", r.files.len()));
    }
    Ok(())
}

// ---------- the per-file push report (#1082) ----------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReportKind {
    /// Files a backup couldn't read (`unreadable`).
    Unreadable,
    /// Files over `push --skip-larger-than` (`skipped`).
    Skipped,
}

/// A push, sync or status refused because some files couldn't be backed up, with each file's path and class. Its
/// message (stderr, and `--json` `error`) names no file: the paths are the person's data, so they go only to stdout,
/// as the `--json` list `unreadable` or `skipped` (each `{path, class}`, a path never a key; the first
/// `progress::REPORT_CAP`), with `unreadable_total` or `skipped_total`; or as a short plain summary.
#[derive(Debug)]
struct FileReport {
    kind: ReportKind,
    report: progress::Report,
    /// The folder that the paths are in.
    dir: PathBuf,
}

/// The paths the plain summary names; the rest are counted.
const SUMMARY_CAP: usize = 10;

impl std::fmt::Display for FileReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind {
            // (no path, not even the folder's: the message goes to stderr and to stored error records)
            ReportKind::Unreadable => write!(f, "{} file(s) or folder(s) could not be read; nothing was committed. Fix their \
                permissions, or move them out of the folder", self.report.total),
            ReportKind::Skipped => write!(f, "{} file(s) are larger than --skip-larger-than; nothing was committed. Move \
                them out of the folder, or raise the limit", self.report.total),
        }
    }
}

impl std::error::Error for FileReport {}

impl FileReport {
    /// The first that this user may not read, if there is one: that alone stops the command.
    fn refused(&self) -> Option<PathBuf> {
        let e = self.report.entries.iter().find(|e| matches!((self.kind, e.class), (ReportKind::Unreadable, progress::Class::Permission)))?;
        Some(e.path.as_deref().filter(|p| *p != ".").map_or_else(|| self.dir.clone(), |p| self.dir.join(p)))
    }
    fn keys(&self) -> (&'static str, &'static str) {
        match self.kind {
            ReportKind::Unreadable => ("unreadable", "unreadable_total"),
            ReportKind::Skipped => ("skipped", "skipped_total"),
        }
    }
    /// The entries as output: each path scrubbed of the credentials as a value (before it is serialized, so no JSON
    /// escaping can hide a copy from the scrub of the whole output).
    fn entries(&self) -> Vec<serde_json::Value> {
        self.report.entries.iter().map(|e| serde_json::json!({ "path": e.path.as_deref().map(redact::scrub), "class": e.class })).collect()
    }
    /// The plain summary: the first SUMMARY_CAP paths with their classes, and how many more.
    fn summary(&self) -> String {
        let what = match self.kind { ReportKind::Unreadable => "could not be read", ReportKind::Skipped => "are too large" };
        let names: Vec<String> = self.report.entries.iter().take(SUMMARY_CAP)
            .map(|e| format!("{} ({})", e.path.as_deref().map(plain_path).unwrap_or_else(|| "(no path given)".into()), e.class.as_str())).collect();
        let more = self.report.total.saturating_sub(names.len() as u64);
        let tail = if more > 0 { format!(", and {more} more") } else { String::new() };
        redact::scrub(&format!("{} file(s) {what}: {}{tail}", self.report.total, names.join(", ")))
    }
    /// Into the output: the list and total (`--json`), and the summary for the plain one, on stdout.
    fn put(&self, out: &mut Out) -> String {
        let (list, total) = self.keys();
        out.put(list, self.entries());
        out.put(total, self.report.total);
        self.summary()
    }
}

/// `--skip-larger-than`'s SIZE: bytes, or a number with K, M, G or T (powers of 1024; a trailing B or iB is allowed).
fn parse_size(s: &str) -> std::result::Result<u64, String> {
    let t = s.trim();
    let u = t.to_ascii_uppercase();
    let u = u.strip_suffix("IB").or_else(|| u.strip_suffix('B')).unwrap_or(&u);
    let (num, shift) = match u.chars().last() {
        Some('K') => (&u[..u.len() - 1], 10),
        Some('M') => (&u[..u.len() - 1], 20),
        Some('G') => (&u[..u.len() - 1], 30),
        Some('T') => (&u[..u.len() - 1], 40),
        _ => (u, 0),
    };
    let n: u64 = num.parse().map_err(|_| format!("{t:?} isn't a size: bytes, or a number with K, M, G or T (e.g. 500M)"))?;
    n.checked_mul(1u64 << shift).ok_or_else(|| format!("{t:?} is too large"))
}

/// The regular files under `dir` larger than `max` bytes (apparent size, st_size, by lstat: strictly greater, as
/// rustic's --exclude-larger-than), as (path relative to `dir`, size), in path order. A metadata-only walk: no file is
/// opened, no symlink followed. A folder that can't be listed is passed over here: the backup reports it unreadable.
struct Big {
    files: Vec<(PathBuf, u64)>,
}

fn larger_than(dir: &Path, max: u64) -> Big {
    let (mut files, mut tags) = (vec![], false);
    let mut stack = vec![PathBuf::new()];
    while let Some(rel) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(dir.join(&rel)) else { continue };
        for e in rd.filter_map(|e| e.ok()) {
            let Ok(md) = e.metadata() else { continue };
            let p = rel.join(e.file_name());
            if md.is_dir() {
                tags = tags || !tags_of(&dir.join(&p)).is_empty();
                stack.push(p);
            } else if md.is_file() && md.len() > max {
                files.push((p, md.len()));
            }
        }
    }
    files.sort();
    TAGS_BELOW.store(tags, std::sync::atomic::Ordering::Relaxed);
    Big { files }
}

/// The same without that walk, as when there is no limit: a sync's backup.
fn tags_below(dir: &Path) -> bool {
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else { continue };
        for e in rd.filter_map(|e| e.ok()).filter(|e| e.file_type().is_ok_and(|t| t.is_dir())) {
            if !tags_of(&e.path()).is_empty() {
                return true;
            }
            stack.push(e.path());
        }
    }
    false
}

/// Whether the walk before the backup ([`larger_than`]) found a folder with a tag ([`is_tag`]) in the one that is read: one that is synced by itself, or a copy.
static TAGS_BELOW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// One snapshot by its full id: read directly (and from rustic's cache), never by listing snapshots/.
/// Whether a snapshot's root tree is outside `repo`'s index (loaded from HEAD's list): Ok(true) for the fork's
/// "not found in index", Ok(false) when it reads; any other error (a pack that can't be read, the network)
/// propagates, never taken for either answer.
fn root_outside_index<S: rustic_core::IndexedTree>(repo: &Repository<S>, sn: &SnapshotFile) -> Result<bool> {
    match repo.get_tree(&sn.tree) {
        Ok(_) => Ok(false),
        Err(e) if e.to_string().contains("not found in index") => Ok(true),
        Err(e) => Err(said!(e, "reading the base's root tree: {e}")),
    }
}

/// Whether the folder's base `base` can't be used: its snapshot file is gone (NotFound), or its root isn't in the
/// index this command loaded from HEAD's list (HEAD was moved back past it, by a repair that rejected it or by
/// hand). Any other read error propagates: a base is never taken for usable, or for gone, on an error.
fn base_unusable<S: rustic_core::IndexedTree>(s: &Session, repo: &Repository<S>, base: &str) -> Result<bool> {
    if !repair::snapshot_exists(s, base)? {
        return Ok(true);
    }
    root_outside_index(repo, &snapshot(repo, base)?)
}

/// [`base_unusable`] in this command's repository; an error opening it propagates too.
fn base_outside_head(s: &Session, base: &str) -> Result<bool> {
    with_ids!(s, r => base_unusable(s, r, base))
}

/// The refusal of a pull, sync or merge into `dir`, whose base `base` can't be used (gone, or outside HEAD's list):
/// without a base, local edits can't be told from stale copies, nor HEAD's deletions from local additions, so nothing
/// is restored, merged or deleted. Exit 1, error "base-not-in-head", nothing written.
/// `prefix`: the volume's path that the folder holds, if it isn't one of the whole volume.
/// `lacks`: HEAD has no folder there any more.
fn base_not_in_head(dir: &Path, prefix: Option<&str>, lacks: Option<&Lacks>, base: &str, head: &str) -> anyhow::Error {
    // (a path's folder is compared with its base by a push with --force too)
    let force = if prefix.is_some() { String::new() } else {
        format!(" Only if this folder is known to be the copy to keep: `{} --force` publishes it as it is, DISCARDING HEAD's changes that aren't \
            in it (those stay only in older snapshots, until retention removes them)", dir_cmd("push", dir))
    };
    let next = match lacks {
        Some(l) => format!("{}. {}", l.is(), l.way_on(dir, None)),
        None => format!("Next, losing nothing: move {d} aside, `{}` (an empty folder), copy back what you want to keep and `{}`.{force}",
            pull_cmd(prefix, &dir_word(dir)), dir_cmd("sync", dir), d = dir.display()),
    };
    prune::stop_err("base-not-in-head", format!("{d} last matched {b}, which can't be read through HEAD's index list \
        (HEAD {h} was moved back past it, which usually means someone else changed the volume, or that snapshot is \
        gone): without that base a local edit \
        can't be told from a stale copy, so nothing was restored, merged or deleted, and nothing written. \
        {next}", d = dir.display(), b = short(base), h = short(head)))
}

fn snapshot<S: rustic_core::Open>(repo: &Repository<S>, id: &str) -> Result<SnapshotFile> {
    repo.get_snapshots(&[id]).map_err(|e| said!(e, "{e}"))?.pop().ok_or_else(|| anyhow!("snapshot {id} not found"))
}

fn plan_line(s: &SnapshotFile) -> String {
    match &s.summary {
        Some(m) => format!(
            "files: {} new, {} changed, {} unmodified{}; {} scanned; {} to upload ({} packed)",
            m.files_new, m.files_changed, m.files_unmodified,
            if m.files_rehashed > 0 { format!(" ({} re-hashed)", m.files_rehashed) } else { String::new() },
            human(m.total_bytes_processed), human(m.data_added), human(m.data_added_packed)
        ),
        None => "(no summary)".into(),
    }
}

fn changes(s: &SnapshotFile) -> u64 {
    s.summary.as_ref().map(|m| m.files_new + m.files_changed).unwrap_or(1)
}

// ---------- commands ----------

/// The most a new volume's pack target grows to, data and tree alike (without a limit, rustic's targets grow with the
/// square root of the repository's size, and data packs pass 95 MiB at about 4 TB). Each pack is one PUT, and a proxy in
/// front of the storage may cap a request's body (a Cloudflare Worker: 100 MB on its Free and Pro plans) and its time: a pack
/// has to get through a slow line within minutes, and one that didn't is sent again from its start.
///
/// It is a target, not a bound: the packer adds a whole blob, then ends the pack if it has reached the target (or
/// holds 10,000 blobs, or is 5 minutes old, which only make packs smaller). A data blob is a chunk, 8 MiB at most, so a
/// data pack stays under about 17 MiB (8 + 8, and its header). A tree blob is a whole directory (its entries with
/// their extended attributes, compressed), which nothing splits, so a tree pack holding a huge directory can be larger
/// than any limit: 1,024 files, each with 3,840 random bytes of attributes and 28 links whose names sort far apart,
/// make 111 MB.
///
/// Set once, in the config a new repository is created with; an existing repository's config is never rewritten.
const PACK_SIZE_LIMIT: u64 = 8 * 1024 * 1024;

/// The config options every new volume is created with (see [`PACK_SIZE_LIMIT`]).
fn new_volume_config() -> ConfigOptions {
    ConfigOptions::default()
        .set_datapack_size_limit(bytesize::ByteSize::b(PACK_SIZE_LIMIT))
        .set_treepack_size_limit(bytesize::ByteSize::b(PACK_SIZE_LIMIT))
}

/// Create a new volume's repository (every one is made here, so every one has [`new_volume_config`]).
fn create_volume<S>(repo: Repository<S>, creds: &Credentials) -> rustic_core::RusticResult<Repository<rustic_core::OpenStatus>> {
    repo.init(creds, &KeyOptions::default(), &new_volume_config())
}

/// A NEW volume's password is at least this many bytes (UTF-8, String::len; the same unit as the threshold at which a
/// password is registered with the scrubber): a shorter one is weak even under scrypt. A volume that already exists
/// opens with whatever password it has.
const MIN_NEW_PASSWORD: usize = 8;

/// Whether `password` may create a new volume. (hooks build only: SBCLOUD_TEST_SHORT_PASSWORD lets a test create one
/// with a short password, to show that such an existing volume still opens; compiled out of a release build)
fn new_volume_password_ok(password: &str) -> Result<()> {
    if password.len() >= MIN_NEW_PASSWORD {
        return Ok(());
    }
    #[cfg(feature = "test-index-hooks")]
    if std::env::var_os("SBCLOUD_TEST_SHORT_PASSWORD").is_some() {
        return Ok(());
    }
    bail!("init: a new volume's password must be at least {MIN_NEW_PASSWORD} bytes (8 ASCII characters; SBCLOUD_PASSWORD or SBCLOUD_PASSWORD_FILE); nothing was created")
}

/// What init does, decided once from one read of whether the volume's config exists (`found`) and the password.
#[derive(Debug, PartialEq)]
enum InitAction {
    /// The volume exists: report it; no create call at all, so a config that vanishes after the read can't lead to a
    /// volume created here (with any password).
    ReportExisting,
    /// The volume doesn't exist and the password meets the new-volume minimum: create it.
    Create,
}

/// The decision: a lookup that failed creates nothing (its error is init's); an existing volume is only reported; an
/// absent one is checked against the minimum before anything is created.
fn init_action(found: Result<bool>, password: &str) -> Result<InitAction> {
    if found? {
        return Ok(InitAction::ReportExisting);
    }
    new_volume_password_ok(password)?;
    Ok(InitAction::Create)
}

/// After a create that failed: the volume is "already there" only if the store, read again after the failure, holds
/// its config (another init created it meanwhile); otherwise the create's own error is init's. The error's text is
/// never read: it can quote anything a backend said (rustic_core doesn't expose its error's kind).
fn failed_create(found_now: Result<bool>, error: anyhow::Error) -> Result<()> {
    if matches!(found_now, Ok(true)) {
        Ok(())
    } else {
        Err(error)
    }
}

fn init(s: &Session, out: &mut Out) -> Result<()> {
    writable()?;
    let repo = s.c.repo()?;
    let found = repo.config_id().map(|c| c.is_some()).map_err(|e| said!(e, "init: {e}"));
    // (hooks build only: a test removes the volume's config here, between the check and any create)
    #[cfg(feature = "test-index-hooks")]
    test_pause("SBCLOUD_TEST_PAUSE_AFTER_INIT_CHECK");
    match init_action(found, &s.c.password)? {
        InitAction::ReportExisting => out.say(format!("volume {:?}: repository already there", s.c.name)),
        InitAction::Create => {
            // (hooks build only: SBCLOUD_TEST_INIT_FAIL=<text> makes the create fail with that text, so a test can show
            //  that no wording of an error makes init report a volume that isn't there)
            #[cfg(feature = "test-index-hooks")]
            let forced = std::env::var("SBCLOUD_TEST_INIT_FAIL").ok();
            #[cfg(not(feature = "test-index-hooks"))]
            let forced: Option<String> = None;
            let created = match forced {
                Some(text) => Err(anyhow!("{text}")),
                None => create_volume(repo, &s.c.creds()).map(|_| ()).map_err(|e| said!(e, "init: {e}")),
            };
            match created {
                Ok(()) => out.say(format!("volume {:?}: repository created at r2://{}{}/repo", s.c.name, s.c.bucket, s.c.prefix())),
                Err(e) => {
                    // (another init may have created it first, between our read and this create: read the store again)
                    let found_now = s.c.repo().and_then(|r| r.config_id().map(|c| c.is_some()).map_err(|e| said!(e, "init: {e}")));
                    failed_create(found_now, e)?;
                    out.say(format!("volume {:?}: repository already there", s.c.name));
                }
            }
        }
    }
    let h = s.head()?;
    out.say(match &h.head {
        Some(h) => format!("HEAD: {} (generation {})", short(&h.snapshot), h.generation),
        None => "HEAD: none yet (the first push creates it)".into(),
    });
    out.put("head", &h.head);
    Ok(())
}

/// The repository for a backup after a push whose HEAD didn't move left `marker`: with what that push uploaded adopted.
///
/// Its packs that no index file names get one here (an add-only repair); the index files it wrote, which no HEAD names,
/// are loaded as this command's own. Naming one in a new HEAD is safe whatever became of it since, even if a HEAD named
/// it and a prune retired it: `without_old_orphans` keeps only files whose packs are all stored and younger than
/// [`ORPHAN_REUSE_MAX_AGE`], an index file is younger than its packs, a prune deletes neither below its grace, and
/// `publish_refusal` bounds how much later HEAD may move.
fn resume(s: &Session, marker: &Path, out: &mut Out) -> Result<Repository<rustic_core::IndexedFullStatus>> {
    out.say("an earlier push or sync of this folder didn't finish: indexing the packs it uploaded, then reusing them");
    // (repair_index writes index entries for packs on R2 that no index names: the adopted blobs must be in a
    //  saved index, or a snapshot would reference blobs readers can't find. An in-memory adoption isn't enough)
    let open = s.c.open()?;
    // (only add: a new index file for the packs no index names; no existing index file is rewritten or removed, #1044)
    open.repair_index(&rustic_core::RepairIndexOptions::default().only_add(true), false).map_err(|e| said!(e, "repair index: {e}"))?;
    // (it indexed every such pack of the volume, another folder's unfinished push's included)
    marker::record_in_others(marker, &prune::written_index());
    // (a command that resumed is never retried after a lost HEAD, #1184: its loads count as unknown there, and
    //  `resume_loaded_set` below keeps them for the publish checks)
    loaded_index_unknown();
    // (HEAD's list, the repair's own index file, and the recorded ones below: never a listing. A recorded file may since
    //  have been named by a HEAD and retired by a prune; what `without_old_orphans` asks makes loading it safe)
    // (head_index_ids adds the repair's own files: so far this command wrote nothing else)
    let mut ids = s.c.head_index_ids()?;
    // (and the index files the unfinished pushes wrote, as their marker records them: the repair above passed over the
    //  packs they name, so without them those packs would be uploaded again. Only ones still stored)
    let stored = open.list_index_ids().map_err(|e| said!(e, "list index: {e}"))?;
    let recorded: Vec<String> = marker::recorded(marker).into_iter().filter(|r| stored.contains(r) && !ids.contains(r)).collect();
    ids.extend(recorded.iter().cloned());
    let (ids, (files, packs)) = s.c.without_old_orphans(ids)?;
    adopt_index(recorded.into_iter().filter(|r| ids.contains(r)));
    out.say(format!("reusing {packs} uploaded pack(s)"));
    out.put("resumed", &serde_json::json!({ "index_files": files, "packs": packs }));
    // (the repair's files left out of the load are never loaded again, nor published: their packs may be ones a
    //  paused prune is about to delete, and HEAD would name what is gone)
    reject_index(prune::written_index().into_iter().filter(|w| !ids.contains(w)));
    // (an add-only repair leaves entries for packs that are gone or the wrong size as they are, and the backup
    //  below would deduplicate against them: a snapshot that can't be restored. Any such entry, in the index files
    //  this push loads (only those: another push's orphan is none of its business), refuses the push, nothing
    //  committed and every index file kept, #1172 Codex)
    prune::set_index_allow(Some(ids.iter().cloned().collect()));
    let bad = unusable_index_packs(s, &open);
    prune::set_index_allow(None);
    let bad = bad?;
    if bad > 0 {
        bail!("the volume's index names {bad} pack(s) that are missing or have another size; committing now could \
               reuse what they held and store a snapshot that can't be restored. Nothing was committed; the volume \
               needs an index repair that can rewrite index files");
    }
    let fresh = open.to_indexed_from_ids(&ids).map_err(|e| said!(e, "{e}"))?;
    resume_loaded_set(ids.into_iter().collect());
    Ok(fresh)
}

/// The marker of `dir`'s unfinished pushes (see `marker`). Each folder has its own, and only a command holding the
/// folder's lock (on Unix) reads or removes it; another folder's only adds to it (`marker::record_in_others`).
fn push_marker(c: &Conf, dir: &Path) -> PathBuf {
    let shared = c.key_cache();
    let own = shared.with_extension(format!("{}.pushing", folder_id(dir)));
    // (an older version kept one marker, empty, for all the volume's folders: the first to push takes it over)
    if !own.exists() {
        let _ = std::fs::rename(shared.with_extension("pushing"), &own);
    }
    own
}

/// The backup a push or a merge commits, reusing what unfinished ones of the folder uploaded, and the marker that says
/// so to the next one until the caller, once HEAD has moved, removes it. The caller holds the folder's lock.
/// `skip_unchanged`: a folder that is as `parent` has it stores no snapshot (see `backup_in_unless_unchanged`).
fn backup_resuming(s: &Session, dir: &Path, parent: Option<&str>, hash: bool, skip_unchanged: bool, out: &mut Out) -> Result<(SnapshotFile, PathBuf)> {
    let marker = push_marker(s.c, dir);
    marker::record_in(&marker);
    if marker.exists() {
        let fresh = resume(s, &marker, out)?;
        let snap = if skip_unchanged { backup_in_unless_unchanged(s, &fresh, dir, parent, hash) } else { backup_in(s, &fresh, dir, parent, false, hash) };
        return Ok((snap?, marker));
    }
    // (refusals that come before any upload leave no marker: the folder isn't one, or a file is over the size limit
    //  with --fail-on-skip; the next push then needs no index repair)
    source_root(dir)?;
    if let Some(d) = marker.parent() { let _ = private_dir(d); }
    marker::create(&marker);
    let snap = if skip_unchanged { with_ids!(s, r => backup_in_unless_unchanged(s, r, dir, parent, hash)) } else { backup(s, dir, parent, false, hash) };
    match snap {
        Ok(snap) => Ok((snap, marker)),
        Err(e) => {
            if e.downcast_ref::<FileReport>().is_some_and(|r| r.kind == ReportKind::Skipped) {
                let _ = std::fs::remove_file(&marker);
            }
            Err(e)
        }
    }
}

/// --last-save is refused for a folder of a path.
fn whole_for_last_save(dir: &Path, prefix: &str) -> Result<()> {
    if last_save().is_some() {
        bail!("{} holds only part of the volume (/{prefix}): --last-save is for a whole one", dir.display());
    }
    Ok(())
}

fn push(s: &Session, dir: &Path, seen: Option<&MadeDir>, plan: bool, force: bool, hash: bool, out: &mut Out) -> Result<Result<(), Stale>> {
    places::twice(|| push_once(s, dir, seen, plan, force, hash, out))
}

fn push_once(s: &Session, dir: &Path, seen: Option<&MadeDir>, plan: bool, force: bool, hash: bool, out: &mut Out) -> Result<Result<(), Stale>> {
    writable()?;
    let dir = std::fs::canonicalize(dir).at("no folder", dir)?;
    let _held = if plan { None } else { or_given_up(lock_folder(s.c, &dir))? };
    let marked = go_by_mark(s, &dir, force, false)?;
    if !marked {
        settle(s, &dir, !plan, force, true)?;
        // (see there, for --plan)
        trusted(s.c, &dir)?;
        // (the marked one was there when HEAD was read: what that allows is for that one, see `know_own`)
        if OWN.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
            return Err(put_there(&dir, ", or another push of the one that was there has just ended"));
        }
    }
    // (a path's empty one has no version either: with --delete-from-head it is compared with HEAD's)
    test_pause("SBCLOUD_TEST_PAUSE_VACANT");
    if let Some(prefix) = folder_state(s.c, &dir).filter(|_| force && inside(&dir).is_ok_and(|at| vacant(&at))).filter(|f| f.not == Some(NotBy::Another)).and_then(|f| f.prefix) {
        whole_for_last_save(&dir, &prefix)?;
        forced(s, &dir, Some(&prefix), false, None, out)?;
        if let Some(head) = s.head()?.head.as_ref().filter(|_| out.obj.contains_key("removes_files")) {
            return sparse_push(s, &dir, seen, &prefix, &head.snapshot, plan, true, hash, out);
        }
    }
    if part_vacant(s, &dir, out)? {
        return Ok(Ok(()));
    }
    if let Some((prefix, pb)) = sparse_of(s, &dir)? {
        whole_for_last_save(&dir, &prefix)?;
        return sparse_push(s, &dir, seen, &prefix, &pb, plan, force, hash, out);
    }
    whole_folder(s.c, &dir)?;
    let here = hold_seen(s.c, &dir, "", seen)?;
    if !plan && (!marked || last_save().is_some()) {
        open_disks(&here)?;
    }
    stopped(s.c, &here, "", plan_of(s.c, &here.path, plan), push_held(s, &here, plan, force, hash, out))
}

fn push_held(s: &Session, here: &MadeDir, plan: bool, force: bool, hash: bool, out: &mut Out) -> Result<Result<(), Stale>> {
    let dir = here.path.as_path();
    let h = s.head()?;
    let hs = h.head.as_ref().map(|h| h.snapshot.clone());
    let base = base_of(s.c, dir);
    let marked = going(dir).is_some();
    let then = if marked { new_folder(None) } else { "Run sync.".into() };
    // (nothing is pushed on top of a failed push's snapshot, nor from a folder that last matched one (pulled from it):
    //  such a folder lacks the files that push couldn't read, and a push of it would commit them as deleted. --force
    //  too. Before anything is read or stored, #1094 Codex and SEC)
    refuse_incomplete_ids(s, hs.as_deref(), base.as_deref())?;
    if !force && other_vacant(s, dir, None, out)? {
        return Ok(Ok(()));
    }
    if force {
        forced(s, dir, None, false, None, out)?;
    }
    if hs.is_some() && base != hs && !force {
        let hh = h.head.as_ref().unwrap();
        if marked {
            return Ok(Err(Stale(StaleReason::Moved, format!(
                "someone pushed first: HEAD is {} (generation {}, from {}), but {} last matched {}, and it can't be synced or merged any more: an earlier \
                 command wrote into it, and its disk didn't say that it has all of that. Nothing was changed. {then} {FORCE}",
                short(&hh.snapshot), hh.generation, hh.host, dir.display(), base.as_deref().map(short).unwrap_or("nothing")))));
        }
        if folder_state(s.c, dir).is_some_and(|f| f.not == Some(NotBy::Another)) && !vacant(dir) {
            return Ok(Err(Stale(StaleReason::Moved, format!(
                "{0} isn't the folder that was last synced there, so what it last matched isn't known: HEAD is {1} (generation {2}, from {3}). Nothing was pushed.\n  \
                 If that folder's disk isn't mounted, mount it and run the same command again. To go on with the folder that is there now, `{4}` merges it \
                 with HEAD, and removes nothing on either side; `{5} --force` replaces HEAD with it (theirs stay in history), and first says how many files would go from HEAD.",
                dir.display(), short(&hh.snapshot), hh.generation, hh.host, dir_cmd("sync", dir), dir_cmd("push", dir)))));
        }
        return Ok(Err(Stale(StaleReason::Moved, format!(
            "someone pushed first: HEAD is {} (generation {}, from {}), but {} last matched {}.{}\n  \
             run `{}` to take their changes, `{push} --keep-both` to merge, or `{push} --force` to replace HEAD\n  \
             (theirs stay in history).",
            short(&hh.snapshot), hh.generation, hh.host, dir.display(), base.as_deref().map(short).unwrap_or("nothing"),
            empty_now(dir), dir_cmd("sync", dir), push = dir_cmd("push", dir)))));
    }
    if check_place(s, dir, None, base.as_deref(), force, out)? {
        return Ok(Ok(()));
    }
    places::say(dir, if force { places::STAYS } else { places::KEPT }, out);
    let others = hs.is_some() && !places::bad(dir).is_empty();
    check_empty(s, dir, hs.as_deref(), VOL, None, out)?;
    // (--plan: a dry run only. A real push reads the folder once, not twice: its own summary is the report)
    if plan {
        mkdir_race_hook("to-plan", dir);
        let dry = backup(s, dir, hs.as_deref(), true, hash)?;
        check_empty(s, dir, hs.as_deref(), VOL, Some(&dry), out)?;
        out.say(format!("plan: {}", plan_line(&dry)));
        out.put("plan", &dry.summary);
        report_skips(out);
        return Ok(Ok(()));
    }
    // (the index files are read without a cache from here on)
    if last_save().is_some() {
        s.no_cache_from_here()?;
    }
    may_wait(dir, None, out);
    let _room = or_given_up(reserve_note(s.c, here))?;
    // (nothing is stored when all that the folder lacks is on a disk that isn't there: such a push comes again and again)
    if let (true, Some(head), None) = (others, hs.as_deref(), last_save()) {
        if let Some(dry) = places::quiet(s, dir, head, VOL, hash)? {
            if base != hs {
                places::unsure(dir);
            }
            return push_read(s, here, h, marked, force, &then, &dry, &dry, &push_marker(s.c, dir), out);
        }
    }
    // (what this stores isn't from before it, should it be killed)
    if let Some(m) = going(dir).filter(|m| m.now.stored_before != m.then.stored_before) {
        or_given_up(write_mark(s.c, here, &Mark { head_before: m.then.head_before, stored_before: m.then.stored_before, ..m.now }))?;
    }
    waits_no_more();
    places::PART.store(others, std::sync::atomic::Ordering::Relaxed);
    let read = backup_resuming(s, dir, hs.as_deref(), hash, true, out);
    places::PART.store(false, std::sync::atomic::Ordering::Relaxed);
    let done = read.and_then(|(snap, marker)| {
        let own = snap.clone();
        let snap = match hs.as_deref().filter(|_| others) {
            Some(head) => {
                test_pause("SBCLOUD_TEST_PAUSE_PART_READ");
                places::still(dir)?;
                let snap = storage_only(|| places::kept(s, dir, None, head, snap, force, true))?;
                if base != hs {
                    places::unsure(dir);
                }
                snap
            }
            None => snap,
        };
        push_read(s, here, h, marked, force, &then, &own, &snap, &marker, out)
    });
    // (on the way out the room is given back, and locks are)
    will_end(&done, dir, out);
    done
}

/// The rest of a push, once its files are read and stored, as `snap` ([`push_held`]). `read`: what the folder itself has of that ([`places::kept`]). With --last-save all that touches a disk of this machine, a read
/// or a listing too, is under the limit from here on ([`may_wait`]), and what only waits for the storage isn't.
#[allow(clippy::too_many_arguments)]
fn push_read(s: &Session, here: &MadeDir, h: &HeadRef, marked: bool, force: bool, then: &str, read: &SnapshotFile, snap: &SnapshotFile, marker: &Path, out: &mut Out) -> Result<Result<(), Stale>> {
    let dir = here.path.as_path();
    let hs = h.head.as_ref().map(|h| h.snapshot.clone());
    test_pause("SBCLOUD_TEST_PAUSE_AFTER_BACKUP");
    let id = snap.id.to_hex().to_string(); // (the full id: a prefix would make readers list snapshots/)
    may_wait(dir, hs.is_none().then_some(&*id), out);
    test_step("read");
    // (refused as empty first, which changes no state; said to be emptied only when it is still the folder that was read)
    if fail_on_empty() {
        check_empty(s, dir, hs.as_deref(), VOL, Some(read), out)?;
    }
    still_read(s.c, here, "")?;
    places::still(dir)?;
    // (what has gone from it while it was read, or was away then)
    if force {
        forced(s, dir, None, true, Some(snap), out)?;
    }
    check_empty(s, dir, hs.as_deref(), VOL, Some(read), out)?;
    // (nothing changed since HEAD: the backup wrote no snapshot, and HEAD stays as it is (#1050). The folder matches HEAD,
    //  so it is recorded as its base, as a pull would: with --force from another base, the folder now equals HEAD)
    if unchanged(snap) {
        if let (Some(hh), Some(hsnap)) = (h.head.as_ref(), hs.as_deref()) {
            // (nothing is committed, so no conditional write says whether HEAD moved meanwhile: HEAD is read again, and
            //  if another client committed since this push read it, the push is stale (exit 3), as a lost write is.
            //  Success would report a HEAD that is no longer HEAD, #1051 Codex)
            test_hook("push-unchanged", dir, None);
            if !storage_only(|| head_is(&s.op, h))? {
                return Ok(Err(Stale(StaleReason::Moved, format!(
                    "someone pushed first (while we checked for changes): {} matches HEAD {} as it was, but HEAD has moved \
                     since. {then}", dir.display(), short(hsnap)))));
            }
            // (the backup compared the folder with HEAD's snapshot as the local cache holds it: the snapshot itself
            //  must still be in the volume, or HEAD names one that is gone, a HEAD problem (exit 5), as every command
            //  reading it reports. Success here would hide it, #1051 Codex)
            if !storage_only(|| repair::snapshot_exists(s, hsnap))? {
                return Err(HeadProblem(format!("HEAD names snapshot {}, which isn't in the volume", short(hsnap))).into());
            }
            // (every push registers its folder's base, the unchanged one too: the record refreshes bases/<client>.json's
            //  time and writes it again if it is gone, so retention keeps an active folder's base, #1051 Codex)
            let unchanged_at = snap.summary.as_ref().map(|m| m.backup_start.timestamp().to_string());
            // (another folder in its place by now isn't recorded, and this says so, as after a push that commits, #1271)
            #[cfg(target_os = "linux")]
            if let Some(l) = last_save().filter(|_| limit::on()) {
                has_it(dir, hh, l, out, |o| {
                    o.put("unchanged", true);
                    o.put("summary", &snap.summary);
                    o.put("head", hh);
                });
            }
            let recorded = if marked { nothing_new(s.c, here, hsnap).map(|()| false) } else {
                files_on_disk_for(s.c, here, hsnap)
                    .and_then(|()| record_pushed(s.c, here, "", FolderState { base: hsnap.to_string(), unchanged_at, ..Default::default() }, out))
            };
            if or_given_up(recorded)?.is_none() || marked {
                say_not_recorded(dir, out);
            }
            // (what an unfinished push uploaded is of no use to this folder any more)
            if !disk_hangs() {
                let _ = std::fs::remove_file(marker);
            }
            report_skips(out);
            out.say(format!("{} matches HEAD {} (generation {}): nothing to push", dir.display(), short(hsnap), hh.generation));
            out.put("unchanged", true);
            out.put("summary", &snap.summary);
            out.put("head", hh);
            return Ok(Ok(()));
        }
    }
    // (only the storage is asked until all is ready for the note)
    waits_no_more();
    // (tests: the snapshot and its packs and index are stored, HEAD not yet moved; a prune may run here)
    test_pause("SBCLOUD_TEST_PAUSE_BEFORE_HEAD");
    let index = publish_index_list(h.head.as_ref(), &repo_index_ids(s)?);
    let new = Head { snapshot: id.clone(), generation: h.head.as_ref().map(|h| h.generation).unwrap_or(0) + 1, host: host(), time: now(), index, index_missing: false,
        last_save: last_save().map(|l| l.id.clone()) };
    may_wait(dir, hs.is_none().then_some(&*id), out);
    let noted = note_publishing(s.c, here, hs.as_deref(), &new, FolderState { base: id.clone(), ..Default::default() }).inspect_err(|_| {
        // (a stored version and no HEAD: a person may have to make it that)
        if hs.is_none() {
            say_err(&format!("sb-cloud: what was read is stored as the version {id}, but the volume has no HEAD yet"));
            out.put("stored", &id);
        }
    })?;
    may_move(dir, out);
    let published = publish_head(s, new, h, out);
    came_of_it(dir, &published, hs.is_none().then_some(&*id), then, out);
    let published = published?;
    match &published {
        Published::Head(new) => head_moved(s.c, here, &new.snapshot),
        _ => noted.undo(s.c, here),
    }
    // (as where the mark is written: the volume has a version, and still no HEAD)
    if let (None, Published::Refused(reason, _)) = (&hs, &published) {
        if *reason != StaleReason::Moved {
            out.put("stored", &id);
        }
    }
    // (only now: a push that stops before this, or loses HEAD, uploaded everything, and the next one must reuse it)
    if let (Published::Head(_), false) = (&published, disk_hangs()) {
        let _ = std::fs::remove_file(marker);
    }
    let new = match published {
        Published::Head(new) => new,
        Published::Lost => return Ok(Err(Stale(StaleReason::Moved, format!(
            "someone pushed first (while we uploaded): snapshot {} is stored but is not HEAD. {then}", short(&id))))),
        Published::Refused(reason, why) => return Ok(Err(Stale(reason, format!(
            "{why}: {}. {}", storage_only(|| not_head(s, &id)), if reason == StaleReason::Moved { then } else { "Push again." })))),
    };
    // (with --last-save, files that may not be on the disk: no record says that the folder has this version)
    let recorded = if matches!(noted, Noted::Marked(_) | Noted::Hangs) { None } else {
        let done = record_pushed(s.c, here, "", FolderState { base: id.clone(), ..Default::default() }, out);
        or_given_up(if matches!(noted, Noted::Yes(..)) { recorded_or_noted(here, done, out) } else { done.map(drop) })?
    };
    if recorded.is_none() {
        say_not_recorded(dir, out);
    }
    report_skips(out);
    out.say(format!("pushed: {}", plan_line(snap)));
    out.put("summary", &snap.summary);
    out.say(format!("pushed {}: HEAD {} -> {} (generation {})", dir.display(), hs.as_deref().map(short).unwrap_or("none"), short(&id), new.generation));
    out.put("head", &new);
    Ok(Ok(()))
}

// ---------- a folder that is gone or empty, where HEAD has files (#1271) ----------

/// What comes first when a folder is gone, or empty: its disk may only be away. (A pull, said without this for the other case, would be run after
/// the disk is back, over what was changed there)
const MOUNT: &str = "If its disk isn't mounted, mount it, run the same command again, and nothing else: a pull would put HEAD's files over what was changed there";

/// The same for a message about both sides' changes: an empty folder has them because its disk is away, say, and those on the disk aren't seen.
fn empty_now(dir: &Path) -> String {
    if is_empty(dir) { format!(" {} is empty now. {MOUNT}. Otherwise:", dir.display()) } else { String::new() }
}

/// A folder without files that doesn't replace a version with some: exit 1, `--json` `refused`.
#[derive(Debug)]
enum NoFiles {
    /// `sync` of a synced folder that is gone (`from`: a sub-path folder's place in the volume)
    Gone { dir: PathBuf, from: Option<String> },
    /// The same, of one that had no files then
    GoneEmpty { dir: PathBuf, from: Option<String> },
    /// The same, of one that records no version that it matched: what it had can't be told
    GoneNoBase { dir: PathBuf, from: Option<String> },
    /// The same with --delete-gone, of one with a push that was stopped before it was recorded ([`none_noted`])
    GoneNoted { dir: PathBuf, from: Option<String> },
    /// The same, of one whose last pull was cut off ([`put_aside`]): what it had written is on a disk that isn't mounted, or was removed
    GoneAside(PathBuf),
    /// One that is gone has `path` in it, and HEAD has no files
    GoneAbove { dir: PathBuf, path: PathBuf },
    /// One that is gone lies in `into`, and what would be written there has files for it ([`none_gone_beneath`])
    GoneBeneath { dir: PathBuf, into: PathBuf },
    /// A folder that was removed while a push read it
    Removed(PathBuf),
    /// An empty one, with --fail-on-empty
    Empty(PathBuf),
    /// The same, of one that records no version that it matched: what it had can't be told
    EmptyNoBase { dir: PathBuf, from: Option<String> },
    /// One without files that isn't the folder that was synced there ([`other_vacant`]). `file`: the path, when HEAD has a file or a link at it
    EmptyOther { dir: PathBuf, from: Option<String>, file: Option<String> },
    /// One that isn't known to be the folder that was synced there, with --force ([`forced`]): `files` in HEAD would go. `empty`: it has none itself.
    /// `known`: it is that one, and they are more than --delete-from-head agrees to
    /// `stays`: the places of other disks, where what is missing isn't counted and doesn't go
    Forced { dir: PathBuf, from: Option<String>, files: u64, names: String, again: bool, empty: bool, known: bool, stays: Option<String> },
    /// The same as [`NoFiles::Empty`], where an earlier push left a note that can't be used, for this reason: it may be of another folder
    EmptyNoted { dir: PathBuf, note: PathBuf, why: String },
    /// An empty one in the place of the one the command worked on, with --fail-on-empty
    Swapped(PathBuf),
    /// One that isn't empty now, or not any more, but of which nothing was stored, with --fail-on-empty
    NothingStored(PathBuf),
}

impl NoFiles {
    fn kind(&self) -> &'static str {
        match self {
            NoFiles::Gone { .. } | NoFiles::GoneEmpty { .. } | NoFiles::GoneNoBase { .. } | NoFiles::GoneNoted { .. } | NoFiles::GoneAside(_) | NoFiles::GoneAbove { .. } | NoFiles::GoneBeneath { .. } | NoFiles::Removed(_) => "folder-gone",
            NoFiles::Empty(_) | NoFiles::EmptyNoBase { .. } | NoFiles::EmptyOther { .. } | NoFiles::Forced { empty: true, .. } | NoFiles::EmptyNoted { .. } | NoFiles::Swapped(_) | NoFiles::NothingStored(_) => "empty-folder",
            NoFiles::Forced { empty: false, .. } => "deletes-from-head",
        }
    }
}

impl std::fmt::Display for NoFiles {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            NoFiles::Gone { dir, from } => {
                let (d, pull, sync) = (dir.display(), pull_cmd(from.as_deref(), &dir_word(dir)), dir_cmd("sync", dir));
                write!(f, "{d} was synced here before and is gone, and HEAD has files there: nothing was done. {MOUNT}. \
                    Only if the folder itself was removed: `{pull}` makes it anew with HEAD's files, or `{sync} --delete-gone` removes them from \
                    the volume")
            }
            NoFiles::GoneEmpty { dir, from } => {
                let (d, pull) = (dir.display(), pull_cmd(from.as_deref(), &dir_word(dir)));
                write!(f, "{d} was synced here before, without any files then, and is gone, and HEAD has files there: nothing was done. {MOUNT}. \
                    Only if the folder itself was removed: `{pull}` makes it anew with HEAD's files")
            }
            NoFiles::GoneAbove { dir, path } => write!(f, "{0}, which {1} is in, was synced here before and is gone: it isn't made on the way, and \
                nothing was done. If its disk isn't mounted, mount it and run the same command again. If you removed it, choose another place", dir.display(), path.display()),
            // (an empty one made there is another folder, one never synced: not where nothing tells them apart, see [`DirId`])
            NoFiles::GoneBeneath { dir, into } => write!(f, "{}, which is in {}, was synced here before and is gone, and this would make it anew on the way, with \
                files: nothing was done. If its disk isn't mounted, mount it and run the same command again. {}", dir.display(), into.display(),
                if cfg!(target_os = "linux") { format!("Only if you removed it: `mkdir -p {}`, and then the same command again; what is there then counts as a folder that was never synced", dir_word(dir)) }
                else { "If you removed it, choose another place".into() }),
            NoFiles::GoneNoBase { dir: d, from } => write!(f, "{0} was synced here before and is gone, and HEAD has files. The version it last \
                matched isn't known any more (it was removed from the volume's history, say), so neither is which files were its: \
                nothing was done. {MOUNT}. Only if the folder itself was removed: `{1}` makes it anew with HEAD's files; then what \
                isn't wanted can be deleted there, and the folder synced", d.display(), pull_cmd(from.as_deref(), &dir_word(d))),
            NoFiles::GoneNoted { dir: d, from } => write!(f, "{0} was synced here before and is gone, and an earlier push of it was stopped before it was recorded here, so \
                which files it had last isn't known for sure: --delete-gone doesn't remove them, and nothing was done. {MOUNT}. Only if the folder itself was \
                removed: `{1}` makes it anew with HEAD's files; then what isn't wanted can be deleted there, and the folder synced", d.display(), pull_cmd(from.as_deref(), &dir_word(d))),
            NoFiles::GoneAside(d) => write!(f, "the last pull into {0} didn't finish, and {0} is gone now, and HEAD has files: nothing was done. {MOUNT}. \
                Only if the folder itself was removed: `{1}` makes it anew with HEAD's files", d.display(), pull_cmd(None, &dir_word(d))),
            NoFiles::Removed(d) => write!(f, "{} was removed while it was read", d.display()),
            NoFiles::Empty(d) => write!(f, "{} is empty, and the version it would replace has files: nothing was committed \
                (--fail-on-empty). Is its disk mounted?", d.display()),
            NoFiles::NothingStored(d) => write!(f, "there was nothing to store in {} when it was read, and the version it would replace has files: nothing was committed \
                (--fail-on-empty). If its disk was away, run the same command again", d.display()),
            NoFiles::EmptyNoBase { dir, from } => {
                let (d, pull) = (dir.display(), pull_cmd(from.as_deref(), &dir_word(dir)));
                write!(f, "{d} was synced here before and is empty, and HEAD has files there. Which version it last matched isn't \
                    known for sure, so neither is which files were its: nothing was done (--fail-on-empty). {MOUNT}. \
                    Only if this is the folder itself, and its files are gone: `{pull}` gets HEAD's files back there")
            }
            NoFiles::EmptyOther { dir, file: Some(p), .. } => write!(f, "{} is empty, and it isn't the folder that was last synced there; HEAD has a file or a link at /{p}: \
                nothing was done. If its disk isn't mounted, mount it and run the same command again", dir.display()),
            NoFiles::EmptyOther { dir, from, file: None } => {
                let (d, pull) = (dir.display(), pull_cmd(from.as_deref(), &dir_word(dir)));
                write!(f, "{d} is empty, and it isn't the folder that was last synced there; HEAD has files for it: nothing was done. {MOUNT}. \
                    Only if you made this one anew, or want the files here: `{pull}` gets them")
            }
            NoFiles::Forced { dir, from, files, names, again, empty, known, stays } => {
                let (d, there, push) = (dir.display(), from.as_ref().map_or(String::new(), |p| format!(" under /{p}")), dir_cmd("push", dir));
                let now = if *again { " now, or didn't while it was read" } else { "" };
                let stays = stays.as_ref().map_or(String::new(), |at| format!(" (what is missing in {at}, where another disk was or is, isn't counted, and stays)"));
                if *known {
                    let over = if *again { "aren't those that --delete-from-head agreed to when this push began" } else { "are more than --delete-from-head agrees to" };
                    return write!(f, "HEAD has {files} file(s){there} that {d} doesn't have{now}{names}, which {over}: nothing was pushed. If a disk in it isn't mounted, \
                        mount it and run the same command again. Only if these are to go from HEAD: `{push} --force --delete-from-head={files}` makes HEAD{there} \
                        what is here now{stays}, and removes them (the versions before keep them)");
                }
                if *empty && stays.is_empty() {
                    return write!(f, "{d} is empty, and nothing shows that it is the folder that was last synced there; HEAD has {files} file(s){there}: nothing was pushed. \
                        If its disk isn't mounted, mount it and run the same command again. Only if HEAD is to have no files{there} any more: `{push} --force --delete-from-head={files}` \
                        removes all {files} from it (the versions before keep them)");
                }
                write!(f, "nothing shows that {d} is the folder that was last synced there, and HEAD has {files} file(s){there} that it doesn't have{now}{names}: nothing was pushed. \
                    If its disk isn't mounted, mount it and run the same command again. Only if these are to go from HEAD: `{push} --force --delete-from-head={files}` makes HEAD{there} \
                    what is here now{stays}, and removes them (the versions before keep them)")
            }
            NoFiles::EmptyNoted { dir, note, why } => write!(f, "{} is empty, and what an earlier push from there noted ({}) {why}, so whether this is \
                the folder that was pushed can't be told: nothing was done (--fail-on-empty). If its disk isn't mounted, mount it and run the same command again", dir.display(), note.display()),
            NoFiles::Swapped(d) => write!(f, "{0} was replaced meanwhile by an empty folder, which isn't recorded as synced \
                (--fail-on-empty). If its disk isn't mounted any more, mount it, then sync: until then, `{1}` without \
                --fail-on-empty can take all its files as deleted", d.display(), dir_cmd("sync", d)),
        }
    }
}

impl std::error::Error for NoFiles {}

/// `--json` of a command that failed: whether that was for a folder without its files, and what else stopped it.
fn put_stopped(e: &anyhow::Error, out: &mut Out) {
    if let Some(r) = e.downcast_ref::<NoFiles>() {
        out.put("refused", r.kind());
    }
    if let Some(r) = e.downcast_ref::<places::Stop>() {
        out.put("refused", r.kind());
    }
    if let Some(why) = stopped_by(e) {
        out.put("stopped_by", redact::scrub(&why));
    }
}

fn fail_on_empty() -> bool {
    FAIL_ON_EMPTY.load(std::sync::atomic::Ordering::Relaxed)
}

/// Whether `dir` has no entry at all. (One that can't be read isn't empty: the backup says what is wrong with it)
fn is_empty(dir: &Path) -> bool {
    std::fs::read_dir(dir).is_ok_and(|mut entries| entries.next().is_none())
}

/// Why a backup of `dir` whose walk has ended must not be kept: the folder is gone, or empty with `watch`.
fn lost(dir: &Path, watch: bool) -> Option<NoFiles> {
    if std::fs::symlink_metadata(dir).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound) {
        return Some(NoFiles::Removed(dir.to_path_buf()));
    }
    if watch && is_empty(dir) {
        return Some(NoFiles::Empty(dir.to_path_buf()));
    }
    (watch && places::only_places(dir, dir)).then(|| NoFiles::NothingStored(dir.to_path_buf()))
}

/// Whether an empty folder in place of what snapshot `over` has at volume path `root` deletes files: `over` has some
/// there, and HEAD (another snapshot when the folder is merged) still does.
fn deletes_files<S: rustic_core::IndexedTree>(s: &Session, repo: &Repository<S>, over: &str, root: &str) -> Result<bool> {
    let head = s.head()?.head.as_ref().map(|h| h.snapshot.as_str()).filter(|h| *h != over);
    Ok(has_entries(repo, over, root)? && head.map_or(Ok(true), |h| has_entries(repo, h, root))?)
}

/// Whether the backup `read` of a folder, to volume path `root`, has no entry at all. A dry one stores no tree to ask: both have counted the snapshot's
/// own tree and the folders of `root`, or (a path's folder where the walk found nothing) only the first. The empty place of a disk that isn't there isn't one.
fn nothing_in(read: &SnapshotFile, root: &str) -> bool {
    let above = 1 + root.split('/').filter(|p| !p.is_empty()).count() as u64 + places::met();
    read.summary.as_ref().is_some_and(|m| m.total_files_processed == 0 && m.total_dirs_processed <= above)
}

/// When `dir` is empty and replaces files of snapshot `over` at volume path `root`: says that they are deleted (once), or
/// refuses with --fail-on-empty, also when only that backup has nothing. Called before the folder is read, and after it with the backup `read`.
fn check_empty(s: &Session, dir: &Path, over: Option<&str>, root: &str, read: Option<&SnapshotFile>, out: &mut Out) -> Result<()> {
    let some_read = read.and_then(|r| r.summary.as_ref()).is_some_and(|m| m.total_files_processed > 0);
    let empty = !some_read && (is_empty(dir) || held_is(dir, is_empty));
    // (the files can be back by now, as when its disk was away while it was read: what counts then is what was stored of it)
    let none_stored = fail_on_empty() && (read.is_some_and(|r| nothing_in(r, root)) || !some_read && (places::only_places(dir, dir) || inside(dir).is_ok_and(|at| places::only_places(dir, &at))));
    let Some(over) = over.filter(|_| (empty || none_stored) && !out.obj.contains_key("emptied")) else { return Ok(()) };
    let deletes = if read.is_some() && last_save().is_some() {
        // (emptied while it was read: the versions are read without the cache, which can be on a disk that hangs)
        let ids = s.head()?.head.as_ref().map(|h| h.index.clone()).unwrap_or_default();
        storage_only(|| -> Result<bool> {
            let r = s.c.no_cache()?.to_indexed_ids_from_ids(&ids).map_err(|e| said!(e, "loading the index: {e}"))?;
            deletes_files(s, &r, over, root)
        })
    } else {
        with_trees!(s, r => deletes_files(s, r, over, root))
    };
    if deletes? {
        if fail_on_empty() {
            return Err(if empty { NoFiles::Empty(dir.to_path_buf()) } else { NoFiles::NothingStored(dir.to_path_buf()) }.into());
        }
        let files = match s.head()?.head.as_ref().filter(|_| last_save().is_none()) {
            Some(head) => {
                let n = missing(s, dir, head, root)?.len();
                // (all that HEAD has is on a disk that isn't there, and stays)
                if n == 0 && !places::bad(dir).is_empty() {
                    return Ok(());
                }
                out.put("removes_files", n);
                format!(", {n} in HEAD")
            }
            None => String::new(),
        };
        out.say(format!("{} is empty: every file it had is taken as deleted{files} (the versions before keep them)", dir.display()));
        out.put("emptied", true);
    }
    Ok(())
}

/// Whether `dir` has no entry, or none but the folder that a new filesystem has at its top: that one's own `lost+found`, itself empty, or not to be read.
fn vacant(dir: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(dir) else { return false };
    entries.into_iter().all(|e| e.is_ok_and(|e| e.file_name() == "lost+found" && e.file_type().is_ok_and(|t| t.is_dir())
        && std::fs::read_dir(e.path()).map_or_else(|e| e.kind() == std::io::ErrorKind::PermissionDenied, |mut d| d.next().is_none())))
}

/// Whether the [`vacant`] folder `dir` is another one than the one that was synced there ([`another`]). Its place looks like that of a disk that isn't
/// mounted: it would get all of HEAD's files, under the disk's, where the next mount hides them. So when HEAD has files this refuses it, as
/// [`gone`] does one that isn't there; true: HEAD has none, so there is nothing to do, and nothing is recorded.
fn other_vacant(s: &Session, dir: &Path, prefix: Option<&str>, out: &mut Out) -> Result<bool> {
    if !folder_state(s.c, dir).is_some_and(|f| f.not == Some(NotBy::Another)) || !vacant(dir) {
        return Ok(false);
    }
    nothing_to_do(s, dir, prefix, |dir, from| NoFiles::EmptyOther { dir, from, file: None }, out)
}

/// What HEAD's files are looked for in ([`lacking`]).
enum There {
    Folder(PathBuf),
    /// One of a version
    Tree(Option<rustic_core::TreeId>),
}

/// The files, links and empty folders that `head` has at volume path `root` and that aren't in `there`: nothing is there, or something of another kind.
/// (When one can't be looked at, that isn't known, but an error.) Beneath a folder that isn't there nothing is looked for: a link in its place
/// may lead to one that has the same names, and a push stores the link.
fn lacking<S: rustic_core::IndexedTree>(repo: &Repository<S>, head: &str, root: &str, there: Option<There>) -> Result<BTreeSet<PathBuf>> {
    use rustic_core::repofile::{Node, NodeType};
    let kind = |n: &Node| match n.node_type { NodeType::Dir => 'd', NodeType::File => 'f', NodeType::Symlink { .. } => 'l', _ => 'o' };
    let load = |t: Option<_>| Ok::<_, anyhow::Error>(match t {
        Some(t) => repo.get_tree(&t).map_err(|e| said!(e, "{e}"))?.nodes,
        None => vec![],
    });
    let Some(node) = node_at(repo, &snapshot(repo, head)?, root)? else { return Ok(BTreeSet::new()) };
    if !node.is_dir() {
        return Ok(BTreeSet::from([PathBuf::new()]));
    }
    let (mut out, mut stack) = (BTreeSet::new(), vec![(PathBuf::new(), node.subtree, there)]);
    while let Some((at, tree, there)) = stack.pop() {
        if matches!(&there, Some(There::Tree(t)) if *t == tree) {
            continue;
        }
        let nodes = load(tree)?;
        if nodes.is_empty() && there.is_none() && !at.as_os_str().is_empty() {
            out.insert(at.clone());
        }
        let theirs: std::collections::HashMap<_, _> = match &there {
            Some(There::Tree(t)) => load(*t)?.iter().map(|n| (n.name().to_os_string(), (kind(n), n.subtree))).collect(),
            _ => Default::default(),
        };
        for n in nodes {
            let name = n.name().to_os_string();
            let same = match &there {
                None => None,
                Some(There::Tree(_)) => theirs.get(&name).filter(|(k, _)| *k == kind(&n)).map(|(_, t)| There::Tree(*t)),
                Some(There::Folder(d)) => {
                    let here = d.join(&name);
                    match std::fs::symlink_metadata(&here).map(|m| m.file_type()) {
                        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => None,
                        is => {
                            let is = is.at("can't look at", &here)?;
                            let is = if is.is_dir() { 'd' } else if is.is_file() { 'f' } else if is.is_symlink() { 'l' } else { 'o' };
                            (is == kind(&n)).then_some(There::Folder(here))
                        }
                    }
                }
            };
            if n.is_dir() {
                stack.push((at.join(name), n.subtree, same));
            } else if same.is_none() {
                out.insert(at.join(name));
            }
        }
    }
    Ok(out)
}

/// [`lacking`] for the folder `dir`, without what stays in HEAD all the same: what is under the place of a disk that isn't there ([`places`]).
fn missing(s: &Session, dir: &Path, head: &Head, root: &str) -> Result<BTreeSet<PathBuf>> {
    let at = inside(dir).at("can't read", dir)?;
    let mut files = with_trees!(s, r => lacking(r, &head.snapshot, root, Some(There::Folder(at.to_path_buf())))?);
    let stays = places::bad(dir);
    files.retain(|p| !stays.iter().any(|b| p.starts_with(&b.0)));
    Ok(files)
}

/// [`lacking`] for the version `read`.
fn not_stored<S: rustic_core::IndexedTree>(repo: &Repository<S>, head: &str, root: &str, read: &SnapshotFile) -> Result<BTreeSet<PathBuf>> {
    // (an empty folder of a path isn't in it)
    let there = node_at(repo, read, root)?.map(|n| There::Tree(n.subtree));
    lacking(repo, head, root, there)
}

/// What [`forced`] has said that goes from HEAD.
static NAMED: std::sync::Mutex<BTreeSet<PathBuf>> = std::sync::Mutex::new(BTreeSet::new());

/// Up to five of them, for people.
fn some_of(files: &BTreeSet<PathBuf>) -> String {
    let more = files.len().saturating_sub(5);
    let shown: Vec<_> = files.iter().take(5).filter(|p| !p.as_os_str().is_empty()).map(|p| plain_path(&p.to_string_lossy())).collect();
    if shown.is_empty() { String::new() } else { format!(" ({}{})", shown.join(", "), if more > 0 { format!(" and {more} more") } else { String::new() }) }
}

/// For a push with --force of a folder that isn't known to be the one that was last synced there (another, or it has no record, or none with
/// a version, or it is marked): refuses it when it takes anything out of HEAD, and says how much, unless --delete-from-head agrees to as many. (With that option for
/// the one that was synced there too: a limit that is given holds.) It is most likely the
/// place of a disk that isn't mounted, empty or with what a program has written there since, and "mine counts" isn't "I have nothing". Asked
/// before the folder is read, and `again` after it, of the same HEAD: the option counts for those that were said then, and not for as many others.
/// `read`: what was stored of the folder, which is what HEAD would become. Something can have been away while it was read, and be back by now. (A push
/// that finds another HEAD there when it writes stops)
fn forced(s: &Session, dir: &Path, prefix: Option<&str>, again: bool, read: Option<&SnapshotFile>, out: &mut Out) -> Result<()> {
    let known = going(dir).is_none() && folder_state(s.c, dir).is_some_and(|f| !f.aside && f.not.is_none() && version_of(&f).is_some());
    let given = DELETE_FROM_HEAD.get().copied();
    if again {
        test_pause("SBCLOUD_TEST_PAUSE_LIMIT");
    }
    // (an empty one with --fail-on-empty: `check_empty` refuses it. Only before it is read: a file that was read counts there as not empty, so
    //  after that what is missing is counted here like any other)
    if known && (given.is_none() || fail_on_empty() && read.is_none() && held_is(dir, is_empty)) {
        return Ok(());
    }
    let Some(head) = &s.head()?.head else { return Ok(()) };
    let root = prefix.map_or_else(|| VOL.to_string(), |p| format!("{VOL}/{p}"));
    let mut files = missing(s, dir, head, &root)?;
    // (one that found nothing new has all that HEAD has)
    if let Some(read) = read.filter(|r| !unchanged(r)) {
        files.extend(if last_save().is_some() {
            // (as in `check_empty`: not from a cache here)
            storage_only(|| {
                let r = s.c.no_cache()?.to_indexed_ids_from_ids(&repo_index_ids(s)?).map_err(|e| said!(e, "loading the index: {e}"))?;
                not_stored(&r, &head.snapshot, &root, read)
            })?
        } else {
            not_stored(&s.c.indexed()?, &head.snapshot, &root, read)?
        });
    }
    let mut said = NAMED.lock().unwrap_or_else(|e| e.into_inner());
    // (--fail-on-empty counts more than the option)
    let may = given.filter(|_| known || !fail_on_empty() || !vacant(dir)).unwrap_or(0);
    if files.len() as u64 > may || again && !files.is_subset(&said) {
        return Err(NoFiles::Forced { dir: dir.to_path_buf(), from: prefix.map(String::from), files: files.len() as u64, names: some_of(&files), again, empty: vacant(dir), known, stays: places::named(dir) }.into());
    }
    if !files.is_empty() && !again {
        out.say(format!("HEAD {} (generation {}) has {} file(s) that {} doesn't have{}: they go from HEAD (the versions before keep them)",
            short(&head.snapshot), head.generation, files.len(), dir.display(), some_of(&files)));
        out.put("removes_files", files.len());
        *said = files;
    }
    Ok(())
}

/// The same for a folder of a path, before [`sparse_of`], for which it has no version.
fn part_vacant(s: &Session, dir: &Path, out: &mut Out) -> Result<bool> {
    let prefix = folder_state(s.c, dir).and_then(|f| f.prefix);
    Ok(prefix.is_some() && other_vacant(s, dir, prefix.as_deref(), out)?)
}

/// Whether HEAD has a file or a link at the volume's path `p`, where a folder was.
fn file_at(s: &Session, p: &str) -> bool {
    head_lacks(s, p).is_some_and(|l| l.at.as_deref() == Some(p))
}

/// For an empty folder that isn't filled: refuses with `why` when HEAD has files for it; else says that there is nothing to do.
fn nothing_to_do(s: &Session, dir: &Path, prefix: Option<&str>, why: impl FnOnce(PathBuf, Option<String>) -> NoFiles, out: &mut Out) -> Result<bool> {
    let Some(head) = &s.head()?.head else { return Ok(false) };
    // (a file there: a pull, which the other refusals name, would bring that)
    if prefix.is_some_and(|p| file_at(s, p)) {
        return Err(if fail_on_empty() { NoFiles::Empty(dir.to_path_buf()) } else { NoFiles::EmptyOther { dir: dir.to_path_buf(), from: None, file: prefix.map(String::from) } }.into());
    }
    let root = prefix.map_or_else(|| VOL.to_string(), |p| format!("{VOL}/{p}"));
    if with_trees!(s, r => has_entries(r, &head.snapshot, &root)?) {
        return Err(why(dir.to_path_buf(), prefix.map(String::from)).into());
    }
    out.say(format!("{} is empty, and HEAD {} (generation {}) has no files there: nothing to do", dir.display(), short(&head.snapshot), head.generation));
    out.put("head", head);
    out.put("unchanged", true);
    Ok(true)
}

/// With --fail-on-empty, whether the empty `dir` is the place of a folder that was synced here and records no version that it matched
/// (a push that couldn't be recorded took it out, say: [`lose_base`], or its first pull was cut off: [`put_aside`]), or of one that a push noted ([`Publishing`]) and that isn't this one.
/// It would be recorded in that one's place, filled now or later, and the disk, once it is mounted again, would have the state of what
/// was filled in there. So this refuses it, as [`gone`] does one that isn't there; true: HEAD has no files for it either, so there is
/// nothing to do, and nothing is recorded. A note that can't be read refuses in any case. `base`: the version it is recorded with, `prefix`: a sub-path folder's place in the volume.
///
/// `force`: a push with --force, for which [`forced`] has looked.
fn check_place(s: &Session, dir: &Path, prefix: Option<&str>, base: Option<&str>, force: bool, out: &mut Out) -> Result<bool> {
    if !force && other_vacant(s, dir, prefix, out)? {
        return Ok(true);
    }
    if !fail_on_empty() || !is_empty(dir) {
        return Ok(false);
    }
    // (one that can't be read may be of another folder: a push with --force goes on past it, see `settle`)
    let note = note_path(s.c, dir);
    let noted = match read_note(&note) {
        Ok(noted) => noted.is_some_and(|n| which(dir).ok() != Some(n.is)),
        Err(e) => return Err(NoFiles::EmptyNoted { dir: dir.to_path_buf(), note, why: e.to_string() }.into()),
    };
    // (an entry that a pull has set aside too: when it was cut off, the disk has some of the files, and what it lacks would count as deleted)
    if !noted && (base.is_some() || raw_state(s.c, dir)?.is_none()) {
        return Ok(false);
    }
    nothing_to_do(s, dir, prefix, |dir, from| NoFiles::EmptyNoBase { dir, from }, out)
}

/// The path `dir`, which isn't there, would have (a folder's state is recorded under its canonical path): that of its
/// nearest ancestor that exists, and the rest, where a link that leads nowhere is followed too, and `..` is the folder before.
fn path_to_be(dir: &Path) -> Result<PathBuf> {
    let mut path = std::path::absolute(dir).at("can't look at", dir)?;
    'link: for _ in 0..40 {
        let there = path.ancestors().find(|a| a.exists()).unwrap_or(Path::new("/"));
        let mut real = std::fs::canonicalize(there).at("can't look at", there)?;
        let mut rest = path.strip_prefix(there).unwrap_or(Path::new("")).components();
        while let Some(part) = rest.next() {
            // (as the system would: `file/../D` isn't D)
            if std::fs::symlink_metadata(&real).is_ok_and(|m| !m.is_dir()) {
                bail!("{}: {} is not a directory", dir.display(), real.display());
            }
            if part == std::path::Component::ParentDir {
                real.pop();
                continue;
            }
            real.push(part);
            if let Ok(to) = std::fs::read_link(&real) {
                real.pop();
                path = real.join(to).join(rest.as_path());
                continue 'link;
            }
        }
        return Ok(real);
    }
    bail!("{}: too many links", dir.display())
}

/// Why a sync doesn't make `path`, a folder that isn't there: it was synced here ([`recorded`]), and HEAD has files for it. Its disk may
/// only be away. Made anew and recorded, the new one would have the record of the one on the disk, and once that is back all that it
/// lacks would count as deleted, whatever it had when it was last synced, no files too. None: HEAD has none, or it was never synced here.
fn gone(s: &Session, path: &Path) -> Result<Option<NoFiles>> {
    if !recorded(s.c, path)? {
        return Ok(None);
    }
    let f = load_state_checked(s.c)?.remove(&*path.to_string_lossy());
    // (a sub-path's folder whose last pull didn't finish: that is said, not that its files are gone)
    sparse_of(s, path)?;
    let Some(head) = &s.head()?.head else { return Ok(None) };
    let root = f.as_ref().and_then(|f| f.prefix.as_ref()).map_or_else(|| VOL.to_string(), |p| format!("{VOL}/{p}"));
    if !with_trees!(s, r => has_entries(r, &head.snapshot, &root)?) {
        return Ok(None);
    }
    // (a file there, or a link, is nothing for a folder: a pull of it would put that in the folder's place)
    if with_trees!(s, r => subtree_at(r, &head.snapshot, &root)?).is_some_and(|(is_dir, ..)| !is_dir) {
        return Ok(None);
    }
    let dir = path.to_path_buf();
    Ok(Some(match f {
        None if is_aside(s.c, path) => NoFiles::GoneAside(dir),
        // (only a push has noted it, one that was stopped before its first record: see `Publishing`)
        None => NoFiles::GoneNoBase { dir, from: None },
        Some(f) if f.prefix.is_none() && f.base.is_empty() => NoFiles::GoneNoBase { dir, from: None },
        // (that version was removed since, or HEAD was moved back past it: --delete-gone couldn't be told what the folder had)
        Some(f) if base_gone(s, &f)? => NoFiles::GoneNoBase { dir, from: f.prefix },
        Some(f) if had_files(s, &f)? => NoFiles::Gone { dir, from: f.prefix },
        Some(f) => NoFiles::GoneEmpty { dir, from: f.prefix },
    }))
}

/// The folder that a sync with --delete-gone makes anew, to have what the one that is gone had taken as deleted: that empty one counts as it.
static MADE_GONE: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);

/// Refuses --delete-gone for a folder that a push has noted, one that was stopped before it was recorded: when HEAD has, or may have, had that push,
/// the folder's entry is older than what the folder had, and what others have put back since would count as deleted. `from`: a path's folder.
fn none_noted(s: &Session, dir: &Path, from: Option<String>) -> Result<()> {
    let gone = || NoFiles::GoneNoted { dir: dir.to_path_buf(), from: from.clone() }.into();
    match read_note(&note_path(s.c, dir)) {
        Ok(None) => Ok(()),
        Err(_) => Err(gone()),
        Ok(Some(n)) if n.was != raw_state(s.c, dir)? || was_head(s, &n.snapshot, n.generation)? == Some(false) => Ok(()),
        Ok(Some(_)) => Err(gone()),
    }
}

/// Whether anything here says that `dir` was synced, or that a pull or a push of it began: its entry, one that a pull has set aside
/// too, or what a push noted. (A mark is asked for by itself: [`none_marks_any`])
fn recorded(c: &Conf, dir: &Path) -> Result<bool> {
    // (one that can't be looked at counts as there)
    let noted = || !matches!(std::fs::symlink_metadata(note_path(c, dir)), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    Ok(load_state_checked(c)?.contains_key(&*dir.to_string_lossy()) || is_aside(c, dir) || noted())
}

/// Whether the version that a folder with state `f` last matched can't be used any more ([`base_unusable`]).
fn base_gone(s: &Session, f: &FolderState) -> Result<bool> {
    match if f.prefix.is_some() { f.prefix_base.as_deref() } else { Some(f.base.as_str()) }.filter(|b| !b.is_empty() && *b != NO_BASE) {
        Some(b) => base_outside_head(s, b),
        None => Ok(false),
    }
}

/// Whether the version that a folder with state `f` last matched has files for it (one that can't be read is taken to).
fn had_files(s: &Session, f: &FolderState) -> Result<bool> {
    let root = f.prefix.as_ref().map_or_else(|| VOL.to_string(), |p| format!("{VOL}/{p}"));
    let base = if f.prefix.is_some() { f.prefix_base.clone() } else { Some(f.base.clone()) };
    Ok(with_trees!(s, r => base.is_none_or(|b| has_entries(r, &b, &root).unwrap_or(true))))
}

/// What snapshot `sn` holds at `path` (below its root, as `/volume/a`): None only when it isn't there. A tree on the way that
/// can't be read is an error. (The library's `node_from_snapshot_and_path` has one error for both, so whoever does something else
/// for a path that isn't there asks here.)
fn node_at<S: rustic_core::IndexedTree>(repo: &Repository<S>, sn: &SnapshotFile, path: &str) -> Result<Option<rustic_core::repofile::Node>> {
    node_in(repo, sn.tree, path, &format!("the tree of snapshot {}", short(sn.id.to_hex().as_str())))
}

/// [`node_at`] of a tree, `what` for its errors.
fn node_in<S: rustic_core::IndexedTree>(repo: &Repository<S>, tree: rustic_core::TreeId, path: &str, what: &str) -> Result<Option<rustic_core::repofile::Node>> {
    let (mut tree, mut at) = (Some(tree), None);
    for name in path.split('/').filter(|n| !n.is_empty()) {
        // (what is on the way isn't a directory: nothing is below it)
        let Some(t) = tree else { return Ok(None) };
        let nodes = repo.get_tree(&t).map_err(|e| said!(e, "couldn't read {what}: {e}"))?.nodes;
        let Some(n) = nodes.into_iter().find(|n| &*n.name() == std::ffi::OsStr::new(name)) else { return Ok(None) };
        tree = n.subtree;
        at = Some(n);
    }
    Ok(at)
}

/// Whether snapshot `snap` has anything but folders.
fn has_files<S: rustic_core::IndexedTree>(repo: &Repository<S>, snap: &str) -> Result<bool> {
    let Some(node) = node_at(repo, &snapshot(repo, snap)?, VOL)? else { return Ok(false) };
    let mut o = LsOptions::default();
    o.recursive = true;
    for item in repo.ls(&node, &o).map_err(|e| said!(e, "{e}"))? {
        if !item.map_err(|e| said!(e, "{e}"))?.1.is_dir() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether snapshot `snap` has any entry at volume path `root`.
fn has_entries<S: rustic_core::IndexedTree>(repo: &Repository<S>, snap: &str, root: &str) -> Result<bool> {
    Ok(match node_at(repo, &snapshot(repo, snap)?, root)? {
        None => false,
        Some(n) if !n.is_dir() => true,
        Some(n) => match n.subtree {
            Some(t) => !repo.get_tree(&t).map_err(|e| said!(e, "couldn't read snapshot {}'s tree: {e}", short(snap)))?.nodes.is_empty(),
            None => false,
        },
    })
}

// ---------- sub-path folders: push and sync as one subtree (#899 part 2) ----------

/// A sub-path folder's prefix and the snapshot its subtree last matched, when `dir` is one whose pull finished (see
/// [`FolderState::prefix_base`]); None for any other folder. A sub-path folder whose pull didn't finish, or whose state
/// an older CLI rewrote (the sentinel base alone), is refused: nothing shows what it last matched.
fn sparse_of(s: &Session, dir: &Path) -> Result<Option<(String, String)>> {
    let entry = load_state_checked(s.c)?.remove(&*dir.to_string_lossy());
    let Some(f) = entry.clone().filter(is_partial) else {
        // (no entry says which version it has, but the folder itself that it is a path's: taken for the whole volume, --force would leave only its files in HEAD)
        if entry.as_ref().and_then(version_of).is_none() && inside(dir).is_ok_and(|at| !path_tags(s.c, &at).is_empty()) {
            bail!("{} was recorded as a folder of only a sub-path of the volume (its tag says so), and there is no record of it here now: not of which path, nor of what it last matched; nothing was done. It can't be \
                pushed or synced as the whole volume: that would drop everything outside that path from HEAD. Pull the path into a new folder (`{}`), compare the two, copy there \
                the files you changed or added here (one that differs in HEAD too: put both changes together by hand), delete there what you deleted here, and go on in the new one",
                dir.display(), pull_cmd(Some("PATH"), "NEW"));
        }
        return Ok(None);
    };
    // (the disk first, as in `NoFiles`: its changes can't be seen while it is away)
    let away = if !dir.exists() { Some("is gone") } else if is_empty(dir) { Some("is empty") } else { None };
    let disk = away.map_or(String::new(), |now| format!(". It {now} now. If its disk isn't mounted, mount it and run the same command again, and nothing else"));
    let again = |p: &str| match head_lacks(s, p) {
        Some(l) => format!("{}. {}", l.is(), l.way_on(dir, None)),
        None => format!("Pull into a new folder ({}), compare the two, copy there the files you changed or added here (one that differs in HEAD too: put \
                         both changes together by hand), and go on in the new one", pull_new(Some(p), dir, "NEW")),
    };
    match (f.prefix, f.prefix_base) {
        (Some(p), Some(b)) => Ok(Some((p, b))),
        (Some(p), None) if f.not == Some(NotBy::Another) && vacant(dir) => {
            let file = file_at(s, &p).then(|| p.clone());
            Err(NoFiles::EmptyOther { dir: dir.to_path_buf(), from: Some(p), file }.into())
        },
        (Some(p), None) if f.not == Some(NotBy::Another) && !f.untagged.as_ref().is_some_and(|u| u.never) => bail!(
            "{} isn't the folder that was last synced there with /{p} of the volume (another disk, a copy or an older state of it, or one that an earlier sb-cloud \
             recorded), so nothing shows what this one last matched; nothing was done. If that one's disk isn't mounted, mount it and run the same command again. \
             To go on with the folder that is there now: {}",
            dir.display(), again(&p)),
        (Some(p), None) if f.not == Some(NotBy::OldTag) => bail!(
            "the tag of {}, by which it is told from an older copy of itself, couldn't be renewed when it was last recorded, so this doesn't rely on what the folder \
             last matched; nothing was done. `{}` can: it stops if somebody has changed /{p} since, and renews the tag. Or: {}",
            dir.display(), dir_cmd("push", dir), again(&p)),
        (Some(p), None) if away.is_none() && f.untagged.as_ref().is_some_and(|u| u.never) => {
            let what = format!("{} holds only /{p} of the volume, and it has no tag by which a folder is told from another one that takes its place ({}): nothing can be pushed \
                or synced from there, and nothing was done", dir.display(), f.untagged.map(|u| u.why).unwrap_or_default());
            if let Some(l) = head_lacks(s, &p) {
                bail!("{what}. {}. {}. The new folder has to be on another filesystem", l.is(), l.way_on(dir, None).trim_end_matches('.'));
            }
            bail!("{what}. Pull into a new folder on another filesystem (`{}`), copy there the files you changed or added here (one that differs in HEAD too: put both changes \
                together by hand), delete there what you deleted here, and go on in the new one", pull_cmd(Some(&p), "NEW"))
        }
        (Some(p), None) => {
            let what = if let Some(u) = f.untagged {
                format!("{} holds only /{p} of the volume, and {} when it was last pulled, so nothing shows what it last matched. Put that right first", dir.display(), u.why)
            } else { format!("{} holds only /{p} of the volume, and its pull didn't finish (or a CLI before this one changed its state), so nothing \
                                shows what it last matched", dir.display()) };
            if let Some(l) = head_lacks(s, &p) {
                bail!("{what}{disk}. {}. Nothing was changed. {}", l.is(), l.way_on(dir, None));
            }
            if let Some(now) = away {
                bail!("{what}. It {now} now, and nothing was done. {MOUNT}. Only if the folder itself was removed, or emptied: `{}` gets HEAD's files",
                    pull_cmd(Some(&p), &dir_word(dir)));
            }
            bail!(
                "{what}. If nothing there has a change of yours that isn't pushed (edited, added or deleted), whenever you made it, pull it again: `{}`. \
                 That puts HEAD's files over those that differ and brings back the deleted ones, so if something has, or you aren't sure, pull into a new \
                 folder ({}), compare the two, copy there the files you changed or added here (one that differs in HEAD too: put both changes together \
                 by hand), delete there what you deleted here, and go on in the new one",
                pull_cmd(Some(&p), &dir_word(dir)), pull_new(Some(&p), dir, "NEW")
            )
        }
        (None, _) => bail!(
            "{} holds only a sub-path of the volume, and its pull didn't finish (or a CLI before this one changed its state), so nothing shows \
             which path that is, nor what it last matched{disk}. All its files belong under that one path, not at the volume's root. Pull the whole volume \
             into a new folder ({}), find the folder in it that this one was pulled from, compare the two, copy into that one (not into the new \
             folder's root) the files you changed or added here (one that differs in HEAD too: put both changes together by hand), and go on in the new one",
            dir.display(), pull_new(None, dir, "NEW")
        ),
    }
}

/// What snapshot `snap` holds at volume path `root`: None if nothing; else whether it is a directory, its tree, and
/// what a push records of the entry itself (`entry_key`: its mode, mtime and extended attributes, say), so that a
/// change to the prefix directory's own metadata counts as a change there too.
type AtRoot = Option<(bool, Option<rustic_core::TreeId>, serde_json::Value)>;
fn subtree_at<S: rustic_core::IndexedTree>(repo: &Repository<S>, snap: &str, root: &str) -> Result<AtRoot> {
    let sn = snapshot(repo, snap)?;
    // (the prefix directory itself compared on what a sub-path folder syncs of it: its user attributes, not ACLs or
    //  labels (#987))
    Ok(node_at(repo, &sn, root)?.map(|n| (n.is_dir(), n.subtree, folder_key(&n))))
}

/// Whether the folder's own mode, mtime or extended attributes differ from the directory node `n` it stands for.
fn folder_meta_differs(dir: &Path, n: &rustic_core::repofile::Node) -> Result<bool> {
    let at = inside(dir).at("can't look at", dir)?;
    let md = std::fs::metadata(&*at).at("can't look at", dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if n.meta.mode.map(recorded_mode_bits) != Some(md.permissions().mode() & 0o7777) {
            return Ok(true);
        }
    }
    if n.meta.mtime != md.modified().ok().and_then(|t| jiff::Timestamp::try_from(t).ok()) {
        return Ok(true);
    }
    let want: Vec<(String, Vec<u8>)> = node_xattrs(n).into_iter().filter(|(n, _)| is_user_xattr(n)).collect();
    Ok(want != local_xattrs(&at))
}

/// Whether an extended attribute is in the user namespace: the only one a sub-path folder's own attributes are synced
/// in. ACLs (`system.posix_acl_*`) and labels (`security.*`) of the folder are the system's: never copied, removed or
/// compared (#984).
fn is_user_xattr(name: &str) -> bool {
    name.starts_with("user.")
}

/// Whether an extended attribute is an access control list: it says who may do what, as the mode does.
#[cfg(target_os = "linux")]
fn is_access_list(name: &str) -> bool {
    name.starts_with("system.posix_acl_")
}

/// The other way round, for a node (the fork doesn't export the attribute type: built through its serde form, values in standard base64).
fn as_attributes(x: Vec<(String, Vec<u8>)>) -> serde_json::Value {
    x.into_iter().map(|(n, v)| serde_json::json!({"name": n, "value": base64(&v)})).collect()
}

/// A node's extended attributes as (name, value) pairs, sorted.
fn node_xattrs(n: &rustic_core::repofile::Node) -> Vec<(String, Vec<u8>)> {
    let mut x: Vec<(String, Vec<u8>)> = n.meta.extended_attributes.iter().filter(|a| !is_tag(&a.name)).map(|a| (a.name.clone(), a.value.clone().unwrap_or_default())).collect();
    x.sort();
    x
}

/// The attributes a push records for the folder itself: HEAD's, if any, outside the user namespace, and the folder's
/// own user attributes (`local`), sorted. HEAD's access ACL is kept with its mode-dependent entries taken from the
/// folder's mode (`mode`), as chmod does to an ACL, so the recorded ACL and mode agree: a restore by an older CLI
/// applied the ACL after the mode, and an ACL carrying the old mode's bits would undo a chmod (#986 Codex). An access
/// ACL that can't be read is left out (the mode alone then governs: never more access than the mode gives).
fn merged_folder_xattrs(head: Vec<(String, Vec<u8>)>, local: Vec<(String, Vec<u8>)>, mode: Option<u32>) -> Vec<(String, Vec<u8>)> {
    let head = head.into_iter().filter(|(n, _)| !is_user_xattr(n)).filter_map(|(n, v)| match (n.as_str(), mode) {
        ("system.posix_acl_access", Some(m)) => acl_with_mode(&v, m).map(|v| (n, v)),
        _ => Some((n, v)),
    });
    let mut x: Vec<(String, Vec<u8>)> = head.chain(local.into_iter().filter(|(n, _)| is_user_xattr(n))).collect();
    x.sort();
    x
}

/// A POSIX access ACL (the `system.posix_acl_access` value: version 2, then entries of tag, permissions and id) with
/// its mode-dependent entries set from `mode`, as chmod sets them: the owner's from the owner bits, the mask's (or,
/// without a mask, the owning group's) from the group bits, and the others' from the other bits. Named users and groups
/// are kept. None if it can't be read.
fn acl_with_mode(acl: &[u8], mode: u32) -> Option<Vec<u8>> {
    const USER_OBJ: u16 = 0x01;
    const GROUP_OBJ: u16 = 0x04;
    const MASK: u16 = 0x10;
    const OTHER: u16 = 0x20;
    const USER: u16 = 0x02;
    const GROUP: u16 = 0x08;
    if acl.len() < 4 || (acl.len() - 4) % 8 != 0 || u32::from_le_bytes(acl[..4].try_into().ok()?) != 2 {
        return None;
    }
    let entries: Vec<(u16, u32)> = acl[4..].chunks(8).map(|e| (u16::from_le_bytes([e[0], e[1]]), u32::from_le_bytes([e[4], e[5], e[6], e[7]]))).collect();
    // (valid as the kernel checks an access ACL (posix_acl_valid): entries in tag order, named ones by id without
    //  duplicates; exactly one owner, owning-group and other entry; at most one mask, and one whenever there are named
    //  users or groups (#988))
    let count = |t: u16| entries.iter().filter(|(x, _)| *x == t).count();
    let ordered = entries.windows(2).all(|w| w[0].0 < w[1].0 || (w[0].0 == w[1].0 && matches!(w[0].0, USER | GROUP) && w[0].1 < w[1].1));
    let known = entries.iter().all(|(t, _)| matches!(*t, USER_OBJ | USER | GROUP_OBJ | GROUP | MASK | OTHER));
    let named = count(USER) + count(GROUP) > 0;
    if !ordered || !known || count(USER_OBJ) != 1 || count(GROUP_OBJ) != 1 || count(OTHER) != 1 || count(MASK) > 1 || (named && count(MASK) != 1) {
        return None;
    }
    let tags: Vec<u16> = entries.iter().map(|(t, _)| *t).collect();
    let has_mask = tags.contains(&MASK);
    let mut out = acl.to_vec();
    for (i, tag) in tags.iter().enumerate() {
        let perm = match *tag {
            USER_OBJ => (mode >> 6) & 7,
            MASK => (mode >> 3) & 7,
            GROUP_OBJ if !has_mask => (mode >> 3) & 7,
            OTHER => mode & 7,
            _ => continue,
        } as u16;
        let at = 4 + i * 8 + 2;
        out[at..at + 2].copy_from_slice(&perm.to_le_bytes());
    }
    Some(out)
}

fn prefix_state(prefix: &str, snap: &str) -> FolderState {
    FolderState { base: NO_BASE.into(), prefix: Some(prefix.to_string()), prefix_base: Some(snap.to_string()), ..Default::default() }
}

/// HEAD's tree with `/volume/<prefix>` replaced by the backup `ours`'s subtree there. Where HEAD lacks a directory on
/// the way (someone removed it), the backup's node at the first missing name goes in whole (the backup's tree holds
/// the whole chain); a name on the way that HEAD holds as something other than a directory is refused. An empty
/// folder's backup holds no path at all (its root tree is empty): /<prefix> becomes an empty directory, that tree.
fn graft(c: &Conf, repo: &Repo, head: &str, prefix: &str, ours: &SnapshotFile, dir: &Path) -> Result<rustic_core::TreeId> {
    let hsnap = snapshot(repo, head)?;
    if node_at(repo, ours, VOL)?.is_none() {
        if let Some((p, _)) = prefix.rsplit_once('/') {
            if !node_at(repo, &hsnap, &format!("{VOL}/{p}"))?.is_some_and(|n| n.is_dir()) {
                bail!("/{p} is gone from HEAD (or isn't a directory there), and the folder is empty: there is nothing to put back; nothing was changed");
            }
        }
        let node = prefix_node(repo, &hsnap, prefix, ours, dir)?;
        let edit = rustic_core::PathEdit { path: PathBuf::from(format!("{}/{prefix}", &VOL[1..])), node: Some(node) };
        return repo.edit_tree_paths(hsnap.tree, &[edit]).map_err(|e| said!(e, "{e}"));
    }
    let names: Vec<&str> = prefix.split('/').collect();
    for i in 1..=names.len() {
        let at = names[..i].join("/");
        let path = format!("{VOL}/{at}");
        // (one that couldn't be read isn't one HEAD lacks)
        match node_at(repo, &hsnap, &path)? {
            Some(n) if i < names.len() && !n.is_dir() => {
                let l = Lacks { p: prefix, at: Some(at), top: names[..i - 1].join("/") };
                bail!("{}, so /{prefix} can't go there; nothing was changed. {}", l.is(), l.way_on(dir, None))
            }
            Some(_) if i < names.len() => continue,
            _ => {
                // (at the prefix itself, the folder's own node; higher up (a directory HEAD lacks), the backup's chain,
                //  with the folder's node at its end)
                if i == names.len() {
                    let edit = rustic_core::PathEdit { path: PathBuf::from(format!("{}/{at}", &VOL[1..])), node: Some(prefix_node(repo, &hsnap, prefix, ours, dir)?) };
                    return repo.edit_tree_paths(hsnap.tree, &[edit]).map_err(|e| said!(e, "{e}"));
                }
                let mut n = repo.node_from_snapshot_and_path(ours, &path).map_err(|e| said!(e, "our backup has no /{at}: {e}"))?;
                let edit = rustic_core::PathEdit { path: PathBuf::from(names[i..].join("/")), node: Some(prefix_node(repo, &hsnap, prefix, ours, dir)?) };
                n.subtree = Some(repo.edit_tree_paths(n.subtree.ok_or_else(|| anyhow!("/{at} in our backup isn't a directory"))?, &[edit]).map_err(|e| said!(e, "{e}"))?);
                // (the chain's new trees were just written: a fresh open reads them)
                let again = c.indexed()?;
                let edit = rustic_core::PathEdit { path: PathBuf::from(format!("{}/{at}", &VOL[1..])), node: Some(n) };
                return again.edit_tree_paths(hsnap.tree, &[edit]).map_err(|e| said!(e, "{e}"));
            }
        }
    }
    unreachable!("the last name always takes the edit")
}

/// The node a push of a sub-path folder puts at /<prefix>: the backup's subtree there (an empty tree for an empty folder,
/// whose backup holds no path), with the folder's own mode, mtime and extended attributes. (The backup's node at its
/// `as_path` doesn't carry the folder's metadata.) The rest of the metadata, which a pull doesn't restore (owners,
/// ctime, inode), is HEAD's when HEAD has a directory there.
fn prefix_node<S: rustic_core::IndexedTree>(repo: &Repository<S>, hsnap: &SnapshotFile, prefix: &str, ours: &SnapshotFile, dir: &Path) -> Result<rustic_core::repofile::Node> {
    let root = format!("{VOL}/{prefix}");
    let subtree = node_at(repo, ours, &root)?.and_then(|n| n.subtree).unwrap_or(ours.tree);
    let name = prefix.rsplit('/').next().unwrap_or(prefix);
    let mut node = rustic_core::repofile::Node::new_node(std::ffi::OsStr::new(name), rustic_core::repofile::NodeType::Dir, Default::default());
    if let Some(h) = node_at(repo, hsnap, &root)?.filter(|h| h.is_dir()) {
        node.meta = h.meta;
    }
    let at = inside(dir).at("can't look at", dir)?;
    let md = std::fs::metadata(&*at).at("can't look at", dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        node.meta.mode = Some(go_dir_mode(md.permissions().mode() & 0o7777));
    }
    node.meta.mtime = md.modified().ok().and_then(|t| jiff::Timestamp::try_from(t).ok());
    node.meta.extended_attributes = serde_json::from_value(as_attributes(merged_folder_xattrs(node_xattrs(&node), local_xattrs(&at), node.meta.mode)))?;
    node.subtree = Some(subtree);
    Ok(node)
}

/// Standard base64, padded.
fn base64(b: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(b.len().div_ceil(3) * 4);
    for c in b.chunks(3) {
        let n = (u32::from(c[0]) << 16) | (u32::from(*c.get(1).unwrap_or(&0)) << 8) | u32::from(*c.get(2).unwrap_or(&0));
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            out.push(if i <= c.len() { A[((n >> shift) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

/// The user-namespace extended attributes of `p` itself (not followed), sorted by name; none where they can't be read.
#[cfg(target_os = "linux")]
fn local_xattrs(p: &Path) -> Vec<(String, Vec<u8>)> {
    all_xattrs(p).into_iter().filter(|(n, _)| is_user_xattr(n)).collect()
}

/// The same with those of the system: access control lists, say. Without the tags of this machine's folders ([`is_tag`]).
#[cfg(target_os = "linux")]
fn all_xattrs(p: &Path) -> Vec<(String, Vec<u8>)> {
    xattrs_of(p, |n| !is_tag(n))
}

/// The tags of a folder ([`is_tag`]), of whatever entries.
#[cfg(target_os = "linux")]
fn tags_of(p: &Path) -> Vec<(String, Vec<u8>)> {
    xattrs_of(p, is_tag)
}
#[cfg(not(target_os = "linux"))]
fn tags_of(_: &Path) -> Vec<(String, Vec<u8>)> {
    vec![]
}

#[cfg(target_os = "linux")]
fn xattrs_of(p: &Path, wanted: impl Fn(&str) -> bool) -> Vec<(String, Vec<u8>)> {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return vec![] };
    // SAFETY: a NUL-terminated path; a null buffer of length 0 asks for the size.
    let n = unsafe { libc::llistxattr(c.as_ptr(), std::ptr::null_mut(), 0) };
    if n <= 0 {
        return vec![];
    }
    let mut names = vec![0u8; n as usize];
    // SAFETY: the buffer is `names.len()` bytes, owned here.
    let n = unsafe { libc::llistxattr(c.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
    if n <= 0 {
        return vec![];
    }
    let mut out = vec![];
    for name in names[..n as usize].split(|&b| b == 0).filter(|x| !x.is_empty() && wanted(&String::from_utf8_lossy(x))) {
        let Ok(cn) = std::ffi::CString::new(name) else { continue };
        // SAFETY: as above.
        let len = unsafe { libc::lgetxattr(c.as_ptr(), cn.as_ptr(), std::ptr::null_mut(), 0) };
        if len < 0 {
            continue;
        }
        let mut v = vec![0u8; len as usize];
        // SAFETY: the buffer is `v.len()` bytes, owned here.
        let got = unsafe { libc::lgetxattr(c.as_ptr(), cn.as_ptr(), v.as_mut_ptr().cast(), v.len()) };
        if got < 0 {
            continue;
        }
        v.truncate(got as usize);
        out.push((String::from_utf8_lossy(name).into_owned(), v));
    }
    out.sort();
    out
}
#[cfg(not(target_os = "linux"))]
fn local_xattrs(_: &Path) -> Vec<(String, Vec<u8>)> {
    vec![]
}

/// `entry_key` with only the user-namespace attributes: what a sub-path folder syncs of its own directory.
fn folder_key(n: &rustic_core::repofile::Node) -> serde_json::Value {
    let mut k = entry_key(n);
    if let Some(x) = k.get_mut("xattrs").and_then(|x| x.as_array_mut()) {
        x.retain(|e| e.get(0).and_then(|n| n.as_str()).is_some_and(is_user_xattr));
    }
    k
}

/// What a push records and a pull restores of one entry (see `same_entries`).
fn entry_key(n: &rustic_core::repofile::Node) -> serde_json::Value {
    let x = node_xattrs(n);
    serde_json::json!({
        "type": n.node_type, "content": n.content, "mode": n.meta.mode.map(unix_mode_bits), "mtime": n.meta.mtime,
        "xattrs": x, "size": if n.is_dir() { 0 } else { n.meta.size },
    })
}

/// Run `f`, a probe that makes and removes an entry in directory `dir`, and put `dir`'s mtime back as it was before:
/// a pull that changes nothing in a folder leaves its mtime alone (#987). Only where the mtime moved.
fn keeping_dir_mtime<T>(dir: &Path, f: impl FnOnce() -> T) -> T {
    let before = std::fs::metadata(dir).ok().and_then(|m| m.modified().ok());
    let r = f();
    #[cfg(unix)]
    if let Some(t) = before.filter(|b| std::fs::metadata(dir).ok().and_then(|m| m.modified().ok()).as_ref() != Some(b)) {
        use std::os::unix::ffi::OsStrExt;
        if let (Ok(t), Ok(c)) = (jiff::Timestamp::try_from(t), std::ffi::CString::new(dir.as_os_str().as_bytes())) {
            let times = [libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT }, utime_parts(t)];
            // SAFETY: a NUL-terminated path and two timespecs, all owned here.
            let _ = unsafe { libc::utimensat(libc::AT_FDCWD, c.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
        }
    }
    r
}

/// A timestamp as utimensat wants it: whole seconds rounded down, nanoseconds in 0..1e9 (a time before 1970 has a
/// negative fraction in jiff, which the kernel refuses, #984).
#[cfg(unix)]
fn utime_parts(t: jiff::Timestamp) -> libc::timespec {
    let (mut sec, mut nsec) = (t.as_second(), i64::from(t.subsec_nanosecond()));
    if nsec < 0 {
        sec -= 1;
        nsec += 1_000_000_000;
    }
    libc::timespec { tv_sec: sec as libc::time_t, tv_nsec: nsec as libc::c_long }
}

/// After a sub-path pull: the folder takes /<prefix>'s own mode, extended attributes and mtime (the restore sets those
/// of what's in it, not of the folder itself), so the folder matches the subtree it stands for.
///
/// Done on the folder's resolved path (a `--to` that is a symlink: the directory it leads to, as the restore did),
/// owner-writable while its extended attributes change (a read-only directory keeps its tags too), tags HEAD's node
/// lacks removed, the mtime set by path (no open, so a mode without owner read doesn't stop it), and the mode last.
fn restore_prefix_meta(target: &Path, node: &rustic_core::repofile::Node) -> Result<NotSet> {
    let mut not_set = NotSet::default();
    // (its mode, or an access control list: one entry)
    let mut mode_missing = false;
    let target = &std::fs::canonicalize(target).at("can't look at", target)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let now = std::fs::metadata(target).at("can't look at", target)?.permissions().mode() & 0o7777;
        if now & 0o700 != 0o700 {
            std::fs::set_permissions(target, std::fs::Permissions::from_mode(now | 0o700)).at("can't set the mode of", target)?;
        }
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        let p = std::ffi::CString::new(target.as_os_str().as_bytes())?;
        let (want, others): (Vec<_>, Vec<_>) = node_xattrs(node).into_iter().partition(|(n, _)| is_user_xattr(n));
        // (only the attributes that differ are set or removed: an unchanged folder keeps its ctime, #1001)
        let (have, system): (Vec<_>, Vec<_>) = all_xattrs(target).into_iter().partition(|(n, _)| is_user_xattr(n));
        // (what isn't the user's stays as it is here: said, not set. The access control lists are looked at below)
        let mut failed = others.iter().any(|a| !is_access_list(&a.0) && !system.contains(a));
        // (what the disk refuses ends the pull, as for an entry in the folder)
        let refused = |e: &std::io::Error| matches!(e.raw_os_error(), Some(libc::ENOSPC | libc::EDQUOT | libc::EIO | libc::EROFS));
        for (name, _) in have.iter().filter(|(n, _)| !want.iter().any(|(w, _)| w == n)) {
            let Ok(n) = std::ffi::CString::new(name.as_bytes()) else { continue };
            // SAFETY: NUL-terminated path and name.
            if unsafe { libc::lremovexattr(p.as_ptr(), n.as_ptr()) } != 0 {
                let e = std::io::Error::last_os_error();
                if refused(&e) {
                    return Err(e).with_context(|| format!("removing the extended attribute {name} of the folder itself"));
                }
                failed = true;
            }
        }
        for (name, v) in want.iter().filter(|w| !have.contains(w)) {
            let Ok(n) = std::ffi::CString::new(name.as_bytes()) else { continue };
            // SAFETY: NUL-terminated path and name, and a buffer of the given length, all owned here.
            if unsafe { libc::lsetxattr(p.as_ptr(), n.as_ptr(), v.as_ptr().cast(), v.len(), 0) } != 0 {
                let e = std::io::Error::last_os_error();
                if e.raw_os_error() == Some(libc::ENOSPC) && rustic_core::has_room(target, v.len()) {
                    return Err(AttributeTooLarge(format!("the extended attribute {name} of the folder itself is too large for the filesystem here, though \
                        there is room on it. Pull into a folder on another filesystem")).into());
                }
                if refused(&e) {
                    return Err(e).with_context(|| format!("setting the extended attribute {name} of the folder itself"));
                }
                failed = true;
            }
        }
        not_set.attributes += u64::from(failed);
    }
    #[cfg(unix)]
    if let Some(t) = node.meta.mtime.filter(|t| {
        // (only when it differs, #1001)
        std::fs::metadata(target).ok().and_then(|m| m.modified().ok()).and_then(|m| jiff::Timestamp::try_from(m).ok()) != Some(*t)
    }) {
        use std::os::unix::ffi::OsStrExt;
        let p = std::ffi::CString::new(target.as_os_str().as_bytes())?;
        let times = [
            libc::timespec { tv_sec: 0, tv_nsec: libc::UTIME_OMIT },
            utime_parts(t),
        ];
        // SAFETY: a NUL-terminated path and two timespecs, all owned here.
        if unsafe { libc::utimensat(libc::AT_FDCWD, p.as_ptr(), times.as_ptr(), libc::AT_SYMLINK_NOFOLLOW) } != 0 {
            let e = std::io::Error::last_os_error();
            // (not for this user, or not on this filesystem: counted, as for an entry in the folder)
            if !not_here(&e) {
                return Err(e).at("can't set the time of", target).map_err(Into::into);
            }
            not_set.times += 1;
        }
    }
    #[cfg(not(unix))]
    if let Some(t) = node.meta.mtime {
        let t = std::time::SystemTime::try_from(t).map_err(|e| anyhow!("{e}"))?;
        std::fs::File::open(target).and_then(|f| f.set_modified(t)).at("can't set the time of", target)?;
    }
    #[cfg(unix)]
    if let Some(mode) = node.meta.mode {
        use std::os::unix::fs::PermissionsExt;
        // (as root, no setuid or setgid bit: as for files, #910)
        // (only when it differs: an unchanged folder keeps its ctime)
        let want = recorded_mode_bits(mode);
        let is = || std::fs::metadata(target).map(|m| m.permissions().mode() & 0o7777).at("can't look at", target);
        if is()? != want {
            match std::fs::set_permissions(target, std::fs::Permissions::from_mode(want)) {
                Err(e) if !not_here(&e) => return Err(e).at("can't set the mode of", target).map_err(Into::into),
                // (some filesystems say yes and keep theirs)
                _ => mode_missing |= is()? != want,
            }
        }
    }
    // (they stay as they are here too, one that the version doesn't have as well: by it others may be allowed more. Looked at last, since
    //  the mode is part of the list)
    #[cfg(target_os = "linux")]
    {
        let lists = |of: Vec<(String, Vec<u8>)>| of.into_iter().filter(|(n, _)| is_access_list(n)).collect::<BTreeMap<_, _>>();
        mode_missing |= lists(node_xattrs(node)) != lists(all_xattrs(target));
    }
    not_set.modes += u64::from(mode_missing);
    Ok(not_set)
}

/// push of a sub-path folder: back it up as `/volume/<prefix>` against the subtree it last matched, graft that
/// subtree into HEAD's tree (nothing else in HEAD changes), and commit by CAS. Stale when HEAD's subtree isn't the one
/// the folder last matched (unless `force`); changes elsewhere in the volume never are.
fn sparse_push(s: &Session, dir: &Path, seen: Option<&MadeDir>, prefix: &str, pb: &str, plan: bool, force: bool, hash: bool, out: &mut Out) -> Result<Result<(), Stale>> {
    let here = hold_seen(s.c, dir, prefix, seen)?;
    if !plan && going(dir).is_none() {
        open_disks(&here)?;
    }
    stopped(s.c, &here, prefix, plan_of(s.c, &here.path, plan), sparse_push_held(s, &here, prefix, pb, plan, force, hash, out))
}

#[allow(clippy::too_many_arguments)]
fn sparse_push_held(s: &Session, here: &MadeDir, prefix: &str, pb: &str, plan: bool, force: bool, hash: bool, out: &mut Out) -> Result<Result<(), Stale>> {
    let dir = here.path.as_path();
    let root = format!("{VOL}/{prefix}");
    let h = s.head()?;
    let head = h.head.clone().ok_or_else(|| anyhow!("nothing pushed yet"))?;
    // (before the sub-path's backup stores anything, #1094 Codex)
    refuse_incomplete_ids(s, Some(&head.snapshot), Some(pb))?;
    let (theirs, mine) = with_trees!(s, r => (subtree_at(r, &head.snapshot, &root)?, subtree_at(r, pb, &root)?));
    let marked = going(dir).is_some();
    if theirs != mine && !force {
        if marked {
            return Ok(Err(Stale(StaleReason::Moved, format!(
                "someone changed /{prefix} since {} last matched it: HEAD is {} (generation {}, from {}), and its /{prefix} isn't the one in {}. The folder can't be \
                 synced any more: an earlier command wrote into it, and its disk didn't say that it has all of that. Nothing was changed. {} {FORCE}",
                dir.display(), short(&head.snapshot), head.generation, head.host, short(pb),
                head_lacks(s, prefix).map_or_else(|| new_folder(Some(prefix)), |l| format!("{}. {}", l.is(), l.way_on(dir, Some(pb))))))));
        }
        return Ok(Err(Stale(StaleReason::Moved, format!(
            "someone changed /{prefix} since {} last matched it: HEAD is {} (generation {}, from {}), and its /{prefix} \
             isn't the one in {}.\n  run `{}` to take their changes, or `{} --force` to \
             replace /{prefix} with yours (only /{prefix}; theirs stay in history).",
            dir.display(), short(&head.snapshot), head.generation, head.host, short(pb), dir_cmd("sync", dir), dir_cmd("push", dir)))));
    }
    if let Some((false, _, _)) = theirs {
        out.say(format!("/{prefix} is not a directory in HEAD {} (someone replaced it): {} replaces it with the folder; \
                         the old /{prefix} stays in history", short(&head.snapshot), if plan { "a push would" } else { "this push" }));
        out.put("replaces_non_directory", true);
    }
    if force {
        let again = out.obj.contains_key("removes_files");
        forced(s, dir, Some(prefix), again, None, out)?;
    }
    if check_place(s, dir, Some(prefix), Some(pb), force, out)? {
        return Ok(Ok(()));
    }
    places::say(dir, if force { places::STAYS } else { places::KEPT }, out);
    let others = theirs.is_some() && !places::bad(dir).is_empty();
    check_empty(s, dir, Some(&head.snapshot), &root, None, out)?;
    if plan {
        mkdir_race_hook("to-plan", dir);
        let dry = backup_at(s, dir, &root, Some(pb), true, hash)?;
        check_empty(s, dir, Some(&head.snapshot), &root, Some(&dry), out)?;
        out.say(format!("plan: {} into /{prefix}", plan_line(&dry)));
        out.put("plan", &dry.summary);
        out.put("prefix", prefix);
        return Ok(Ok(()));
    }
    let _room = reserve_note(s.c, here)?;
    if others && places::quiet(s, dir, &head.snapshot, &root, hash)?.is_some() {
        if theirs != mine {
            places::unsure(dir);
        }
        still_read(s.c, here, prefix)?;
        places::still(dir)?;
        let recorded = if marked {
            nothing_new(s.c, here, &head.snapshot)?;
            say_not_recorded(dir, out);
            true
        } else {
            files_on_disk_for(s.c, here, &head.snapshot)?;
            record_pushed(s.c, here, prefix, prefix_state(prefix, &head.snapshot), out)?
        };
        if recorded {
            out.say(format!("{} has nothing that HEAD's /{prefix} lacks: nothing to push (HEAD {}, generation {})", dir.display(), short(&head.snapshot), head.generation));
        }
        out.put("head", &head);
        return Ok(Ok(()));
    }
    let ours = backup_at(s, dir, &root, Some(pb), false, hash)?;
    #[cfg(feature = "test-index-hooks")]
    test_pause("SBCLOUD_TEST_PAUSE_AFTER_BACKUP");
    if let Some(lost) = lost(dir, false) {
        // (gone since its walk: its own mode and time, which the version needs, can't be read any more)
        return Err(lost.into());
    }
    // (refused as empty first, which changes no state; said to be emptied only when it is still the folder that was read)
    if fail_on_empty() {
        check_empty(s, dir, Some(&head.snapshot), &root, Some(&ours), out)?;
    }
    still_read(s.c, here, prefix)?;
    places::still(dir)?;
    // (what HEAD would have: with what stays in it)
    let read = ours.clone();
    let ours = if others { places::kept(s, dir, Some(prefix), &head.snapshot, ours, force, false)? } else { ours };
    if theirs != mine {
        places::unsure(dir);
    }
    if force {
        forced(s, dir, Some(prefix), true, Some(&ours), out)?;
    }
    check_empty(s, dir, Some(&head.snapshot), &root, Some(&read), out)?;
    // (our backup's trees aren't in the index this session loaded: open the repository again, once)
    let fresh = s.c.indexed()?;
    // (nothing to push when the backup's /<prefix> holds the same entries, contents and modes as HEAD's: tree ids alone
    //  would differ by metadata a pull can't restore (ctimes, inodes). The prefix directory's own metadata stays HEAD's,
    //  see `graft`)
    // (the prefix directory's own node too: a chmod, a new mtime or a tag on the folder itself is a change)
    let hsnap = snapshot(&fresh, &head.snapshot)?;
    refuse_incomplete(s, &hsnap)?;
    test_pause("SBCLOUD_TEST_PAUSE_PART_NODE");
    let our_node = prefix_node(&fresh, &hsnap, prefix, &ours, dir)?;
    let same = match (theirs, node_at(&fresh, &hsnap, &root)?) {
        (Some((true, Some(t), _)), Some(h)) => {
            folder_key(&h) == folder_key(&our_node) && same_entries(&fresh, t, our_node.subtree.unwrap_or(ours.tree))?
        }
        _ => false,
    };
    let tree = graft(s.c, &fresh, &head.snapshot, prefix, &ours, dir)?;
    test_pause("SBCLOUD_TEST_PAUSE_PART_MADE");
    if same {
        if marked {
            nothing_new(s.c, here, &head.snapshot)?;
            say_not_recorded(dir, out);
        } else {
            files_on_disk_for(s.c, here, &head.snapshot)?;
        }
        if marked || record_pushed(s.c, here, prefix, prefix_state(prefix, &head.snapshot), out)? {
            out.say(format!("{} matches HEAD's /{prefix}: nothing to push (HEAD {}, generation {})", dir.display(), short(&head.snapshot), head.generation));
        }
        out.put("head", &head);
        return Ok(Ok(()));
    }
    let new = match commit_tree(s, &fresh, tree, "push-subtree", Some((here, &|id| prefix_state(prefix, id))), out)? {
        Ok(new) => new,
        Err(stale) => return Ok(Err(stale)),
    };
    if marked {
        say_not_recorded(dir, out);
    } else {
        recorded_or_noted(here, record_pushed(s.c, here, prefix, prefix_state(prefix, &new.snapshot), out), out)?;
    }
    out.say(format!("pushed: {}", plan_line(&ours)));
    out.put("summary", &ours.summary);
    out.put("prefix", prefix);
    out.say(format!("pushed {} into /{prefix}: HEAD {} -> {} (generation {})", dir.display(), short(&head.snapshot), short(&new.snapshot), new.generation));
    Ok(Ok(()))
}

/// Whether trees `a` and `b` hold the same entries with the same kind (a symlink's target included), contents, mode,
/// mtime, extended attributes and size: what a push records and a pull restores. Left out: what a pull can't restore
/// or doesn't (ctime, inode, device, link count, access time, owners).
fn same_entries<S: rustic_core::IndexedTree>(repo: &Repository<S>, a: rustic_core::TreeId, b: rustic_core::TreeId) -> Result<bool> {
    if a == b {
        return Ok(true);
    }
    let entries = |t: rustic_core::TreeId| -> Result<BTreeMap<PathBuf, serde_json::Value>> {
        let mut root = rustic_core::repofile::Node::new_node(std::ffi::OsStr::new(""), rustic_core::repofile::NodeType::Dir, Default::default());
        root.subtree = Some(t);
        let mut o = LsOptions::default();
        o.recursive = true;
        let mut m = BTreeMap::new();
        for item in repo.ls(&root, &o).map_err(|e| said!(e, "{e}"))? {
            let (p, n) = item.map_err(|e| said!(e, "{e}"))?;
            let _ = m.insert(p, entry_key(&n));
        }
        Ok(m)
    };
    Ok(entries(a)? == entries(b)?)
}

/// Whether a sub-path folder differs from its subtree in snapshot `pb` (a dry backup against it, deletions, modes).
fn sparse_changed(s: &Session, dir: &Path, root: &str, pb: &str, hash: bool) -> Result<bool> {
    let dry = backup_at(s, dir, root, Some(pb), true, hash)?;
    // (the folder's own mode, mtime and extended attributes too, against /<prefix>'s own node in `pb`)
    let own = with_trees!(s, r => {
        let sn = snapshot(r, pb)?;
        match node_at(r, &sn, root)? {
            Some(n) if n.is_dir() => folder_meta_differs(dir, &n)?,
            _ => false,
        }
    });
    Ok(own
        || changes(&dry) > 0
        || with_trees!(s, r => deleted_since_at(r, pb, root, &dry)? || mode_changed_at(r, dir, pb, root)?)
        || paths_differ(s, dir, pb, root)?)
}

/// sync of a sub-path folder: by whether the folder and HEAD's subtree changed since the subtree it last matched.
/// Neither: up to date (and HEAD, if it moved elsewhere, is what it now matches); only the folder: a sparse push; only
/// HEAD's subtree: a pull of it with --delete; both: stop (a merge within the subtree is #899's part B).
fn sparse_sync(s: &Session, dir: &Path, prefix: &str, pb: &str, plan: bool, hash: bool, out: &mut Out) -> Result<Result<(), Both>> {
    let here = hold_seen(s.c, dir, prefix, None)?;
    if !plan {
        open_disks(&here)?;
    }
    stopped(s.c, &here, prefix, plan_of(s.c, &here.path, plan), sparse_sync_held(s, &here, prefix, pb, plan, hash, out))
}

fn sparse_sync_held(s: &Session, here: &MadeDir, prefix: &str, pb: &str, plan: bool, hash: bool, out: &mut Out) -> Result<Result<(), Both>> {
    let dir = here.path.as_path();
    let root = format!("{VOL}/{prefix}");
    let head = s.head()?.head.clone().ok_or_else(|| anyhow!("nothing pushed yet"))?;
    // (before it is compared with, or recorded as what the folder matches)
    refuse_incomplete_ids(s, Some(&head.snapshot), None)?;
    if check_place(s, dir, Some(prefix), Some(pb), false, out)? {
        return Ok(Ok(()));
    }
    let (theirs, mine) = with_trees!(s, r => (subtree_at(r, &head.snapshot, &root)?, subtree_at(r, pb, &root)?));
    if let Some((false, _, _)) = theirs {
        return Ok(Err(Both(None, format!(
            "/{prefix} is no longer a directory in HEAD {} (generation {}): someone replaced it, so {} can't follow it, \
             and nothing was changed.{} `{} --force` puts the folder back at /{prefix} (the other version \
             stays in history); or pull /{prefix} somewhere else to look at it.",
            short(&head.snapshot), head.generation, dir.display(), empty_now(dir), dir_cmd("push", dir)))));
    }
    // (a file above it: a push with --force couldn't put it back there either)
    let lacks = if theirs.is_none() { with_trees!(s, r => lacks(r, &snapshot(r, &head.snapshot)?, prefix)?) } else { None };
    // (before it is compared, as in `sync_held`)
    if !plan && theirs != mine {
        s.writing(dir, true)?;
    }
    let others = !places::bad(dir).is_empty();
    places::say(dir, places::KEPT, out);
    let local = if others { places::quiet(s, dir, pb, &root, hash)?.is_none() } else { sparse_changed(s, dir, &root, pb, hash)? };
    places::still(dir)?;
    if !plan {
        // (what was compared: another in its place would be pushed, or lose its files to a pull)
        still_there(s.c, here, prefix, None, "compared")?;
    }
    out.put("prefix", prefix);
    // (a disk in it that isn't the one it had gets what it lacks)
    match (local, theirs != mine || !local && others && places::lacking(dir)) {
        (false, false) => {
            if !plan {
                files_on_disk_for(s.c, here, &head.snapshot)?;
            }
            // (that one has the same at the path)
            places::also(dir, &head.snapshot);
            if !plan && pb != head.snapshot && !record_pushed(s.c, here, prefix, prefix_state(prefix, &head.snapshot), out)? {
                return Ok(Ok(()));
            }
            out.say(format!("up to date with /{prefix} in HEAD {} (generation {})", short(&head.snapshot), head.generation));
            Ok(Ok(()))
        }
        (true, false) => {
            sparse_push(s, dir, Some(here).filter(|_| !plan), prefix, pb, plan, false, hash, out)??;
            if others && !plan {
                places::fill(dir);
            }
            Ok(Ok(()))
        }
        (_, true) if lacks.as_ref().is_some_and(|l| l.at.is_some()) => {
            let l = lacks.unwrap();
            Ok(Err(Both(None, format!("{} (HEAD {}, generation {}), so {} can't follow it, and nothing was changed.{} If you don't need its files any more, \
                remove the folder. {}", l.is(), short(&head.snapshot), head.generation, dir.display(), empty_now(dir), l.way_on(dir, Some(pb))))))
        }
        (true, true) if theirs.is_none() => Ok(Err(Both(None, format!(
            "/{prefix} is gone from HEAD {} (generation {}), and {} has changes of its own, so nothing was changed.{} `{} --force` puts the folder back at /{prefix} \
             as it is here. If you don't need it any more, remove the folder. The version that it last matched has /{prefix} without your changes: `{} --rev {}` pulls it into a new folder",
            short(&head.snapshot), head.generation, dir.display(), empty_now(dir), dir_cmd("push", dir), pull_cmd(Some(prefix), &dir_word(&beside(dir, "OLD"))), short(pb))))),
        (false, true) => {
            if theirs.is_none() {
                return Ok(Err(Both(None, format!(
                    "/{prefix} is gone from HEAD {} (generation {}), and {} has no changes of its own.{} Keep it with \
                     `{} --force`, or remove the folder.", short(&head.snapshot), head.generation, dir.display(), empty_now(dir), dir_cmd("push", dir)))));
            }
            out.say(format!("/{prefix} changed in HEAD {} (generation {}); no local changes: pulling", short(&head.snapshot), head.generation));
            pull_fresh(s, Some(prefix), Some(dir), true, plan, None, None, Some(here).filter(|_| !plan), true, out)?;
            Ok(Ok(()))
        }
        (true, true) => Ok(Err(Both(None, format!(
            "both changed /{prefix}: {} and HEAD {} (generation {}).{} Merging within a sub-path isn't supported yet; choose \
             `{} --delete` (take HEAD's: your changes here are lost, and files that it doesn't have are removed; into a new folder where that is refused), or `{} --force` (take yours; theirs \
             stay in history).", dir.display(), short(&head.snapshot), head.generation, empty_now(dir), pull_cmd(Some(prefix), &dir_word(dir)), dir_cmd("push", dir))))),
    }
}

/// status of a sub-path folder: against the subtree it last matched, and whether HEAD's has moved on.
/// (Ok(false): HEAD holds something other than a directory at the prefix, so the folder can't follow it: exit 4)
fn sparse_status(s: &Session, dir: &Path, prefix: &str, pb: &str, hash: bool, out: &mut Out) -> Result<bool> {
    let root = format!("{VOL}/{prefix}");
    let head = s.head()?.head.clone();
    let theirs = match &head {
        Some(h) => with_trees!(s, r => subtree_at(r, &h.snapshot, &root)?),
        None => None,
    };
    let moved = head.is_some() && with_trees!(s, r => theirs != subtree_at(r, pb, &root)?);
    if let Some((false, _, _)) = theirs {
        say_err(&format!("sb-cloud: /{prefix} is no longer a directory in HEAD (someone replaced it): {} can't follow it, and a \
                   sync refuses. `{} --force` puts the folder back.", dir.display(), dir_cmd("push", dir)));
        out.put("error", "not-a-directory");
        out.put("prefix", prefix);
        out.put("base", pb);
        return Ok(false);
    }
    out.say(format!("folder {} (/{prefix} of the volume)  base {}{}", dir.display(), short(pb),
        if moved { format!("  (HEAD's /{prefix} has changed)") } else { String::new() }));
    let dry = backup_at(s, dir, &root, Some(pb), true, hash)?;
    places::say(dir, places::KEPT, out);
    let changes = places::ours(dir, local_changes_at(s, dir, pb, &root)?);
    let del = if places::bad(dir).is_empty() { with_trees!(s, r => deleted_since_at(r, pb, &root, &dry)?) } else { changes.iter().any(|c| c.0 == '-') };
    out.say(format!("vs base: {}{}", plan_line(&dry), if del { "; some files deleted" } else { "" }));
    out.put("vs_base", &dry.summary);
    out.put("deleted", del);
    if !changes.is_empty() {
        out.say(format!("local changes since {} ({}):", short(pb), changes.len()));
    }
    for (k, p) in changes.iter().take(200) {
        out.say(format!("  {k} /{prefix}/{p}"));
    }
    if changes.len() > 200 {
        out.say(format!("  ... and {} more (--json lists all)", changes.len() - 200));
    }
    out.put("local_changes", changes.iter().map(|(k, p)| serde_json::json!({"kind": k, "path": format!("/{prefix}/{p}")})).collect::<Vec<_>>());
    out.put("prefix", prefix);
    out.put("base", pb);
    out.put("head_subtree_changed", moved);
    Ok(true)
}

/// Where a single file (or symlink) `rel` may be pulled to (#981): a path in a directory that exists, or a folder synced
/// where the file lands at its own path there (a whole folder for a file at the top, a sub-path folder of the file's
/// directory). Any other directory, or a path whose directory doesn't exist, is refused before anything is written:
/// the file would land in a folder that records nothing of it, whose pushes are then always stale and whose sync merges
/// it at the wrong path.
fn single_file_target_ok(c: &Conf, rel: &str, target: &Path) -> Result<()> {
    let (dir, name) = rel.rsplit_once('/').unwrap_or(("", rel));
    let shown = target.display();
    let pull_dir = pull_cmd(Some(dir), "DIR");
    // (a target written as a directory, `Live/` or `.`, names a directory whether or not it exists: one that doesn't
    //  would be made to hold the file, with no state)
    let as_dir = target.as_os_str().as_encoded_bytes().ends_with(b"/") || target.file_name().is_none();
    if as_dir && !target.is_dir() {
        bail!("{shown} doesn't exist; a single file is pulled into a directory that exists, and nothing was changed. \
               Pull it to a file path, or pull the file's directory ({pull_dir})");
    }
    if target.is_dir() {
        let canon = std::fs::canonicalize(target).at("can't look at", target)?;
        let here = load_state_checked(c)?.get(&canon.to_string_lossy().to_string()).map(|f| f.prefix.clone().unwrap_or_default());
        if here.as_deref() == Some(dir) {
            return Ok(());
        }
        let what = match here {
            Some(p) if p.is_empty() => "a folder synced with the whole volume".to_string(),
            Some(p) => format!("a folder synced with /{p}"),
            None => "a directory that isn't a synced folder".to_string(),
        };
        bail!("{shown} is {what}, so /{rel} would land at the wrong path in it; nothing was changed. Pull the file to a file \
               path ({}), or its directory ({pull_dir})", target.join(name).display());
    }
    let parent = target.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    if !parent.is_dir() {
        bail!("{} doesn't exist; a single file is pulled into a directory that exists, and nothing was changed. Create it, \
               or pull the file's directory ({pull_dir})", parent.display());
    }
    Ok(())
}

/// A directory and its path (relative to the working directory or absolute): one this command's own `mkdir` made, held
/// open from just after that until the cleanup, or the one a pull fills, until it is recorded. Held open, its inode can't be freed and
/// reused: a directory put in its place since always has another (ext4 reuses a removed directory's inode at once, and
/// a coarse clock can give a replacement the same birth time, so neither inode nor times alone tell them apart, #1005).
struct MadeDir {
    path: PathBuf,
    held: Option<std::sync::Arc<std::fs::File>>,
    /// Its filesystems, opened by [`open_disks`] before anything is written there.
    disks: std::sync::OnceLock<Vec<Disk>>,
}

/// Make the directory `target` and any missing parents, one level at a time, but no more than its last `new` levels (those above them
/// were there when that was asked: one that is gone by now isn't made, it may be a synced folder), and add the levels this call's own
/// `mkdir` made to `made`, outermost first (those above one that fails too). A level already there (EEXIST) is not this call's, whoever made it; and once one is
/// found under a level made here (another process got there between two mkdirs), nothing below it is taken as this
/// call's either (#1005 Codex).
fn make_dirs(target: &Path, new: usize, made: &mut Vec<MadeDir>) -> std::result::Result<(), refusal::At> {
    let mut foreign = false;
    let mut p = PathBuf::new();
    let there = target.components().count().saturating_sub(new);
    for (i, c) in target.components().enumerate() {
        p.push(c);
        // (a mkdir below one that is gone fails)
        if i < there || !matches!(c, std::path::Component::Normal(_)) {
            continue;
        }
        mkdir_race_hook("before", &p);
        match std::fs::create_dir(&p) {
            Ok(()) => {
                if !foreign {
                    // (one that can't be opened can't be told from another later: it goes at once, still empty)
                    made.push(hold_dir(&p).inspect_err(|_| {
                        let _ = std::fs::remove_dir(&p);
                    }).at("can't open", &p)?);
                }
                mkdir_race_hook("after", &p);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && p.is_dir() => {
                foreign |= !made.is_empty();
            }
            Err(e) => return Err(e).at("can't create", &p),
        }
    }
    Ok(())
}

/// The directories one command made for a folder, removed again ([`remove_made_dir`]) however it ends, unless `keep`.
struct MadeDirs<'a> {
    c: &'a Conf,
    dirs: Vec<MadeDir>,
    keep: bool,
}

impl MadeDirs<'_> {
    /// Whether `target` was made here, is still that directory, and is empty.
    fn untouched(&self, target: &Path) -> bool {
        self.dirs.last().is_some_and(|d| d.path == target && same_dir(d)) && is_empty(target)
    }
}

impl MadeDirs<'_> {
    /// Remove them, innermost first, as far as they are empty and still the ones made.
    fn clean(&mut self) {
        if self.keep {
            return;
        }
        // (a plan holds no lock on the folder, and no command one on those it is in: each one's is taken for its removal,
        //  and one whose lock can't be had, because another command has it, say, stays, with those it is in)
        for d in std::mem::take(&mut self.dirs).iter().rev() {
            let lock = std::fs::canonicalize(&d.path).map(|dir| lock_folder(self.c, &dir));
            if matches!(&lock, Ok(Err(_))) {
                return;
            }
            remove_made_dir(d);
        }
    }
}

impl Drop for MadeDirs<'_> {
    fn drop(&mut self) {
        self.clean();
    }
}

/// The directory at `p`, held open (not following a symlink at its last name). On Linux that needs no permission on the
/// directory itself. Not on unix: nothing is held.
fn hold_dir(p: &Path) -> std::io::Result<MadeDir> {
    if mkdir_race_hook("unheld", p) {
        return Err(std::io::Error::other("a test hook: unheld"));
    }
    // (by the system's own call: in a static build (musl) `custom_flags` drops O_PATH, and the open needs the permission to read then)
    #[cfg(target_os = "linux")]
    let held = {
        use std::os::unix::ffi::OsStrExt;
        let path = std::ffi::CString::new(p.as_os_str().as_bytes())?;
        loop {
            // SAFETY: the path is NUL-terminated, and the call takes no other pointer.
            let fd = unsafe { libc::open(path.as_ptr(), libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_PATH | libc::O_CLOEXEC) };
            let e = std::io::Error::last_os_error();
            match own_opened_fd(fd) {
                Some(fd) => break Some(std::sync::Arc::new(std::fs::File::from(fd))),
                None if fd >= 0 => return Err(std::io::Error::other("standard input, output or errors aren't open")),
                None if e.kind() == std::io::ErrorKind::Interrupted => {}
                None => return Err(e),
            }
        }
    };
    #[cfg(all(unix, not(target_os = "linux")))]
    let held = {
        use std::os::unix::fs::OpenOptionsExt;
        Some(std::sync::Arc::new(std::fs::OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW).open(p)?))
    };
    #[cfg(not(unix))]
    let held = None;
    Ok(MadeDir { path: p.to_path_buf(), held, disks: Default::default() })
}

/// Whether what is at `d`'s path is still the directory held open (same device and inode, which no other can have while it is held).
/// Not on unix: nothing is held, and whether a directory is there is all
/// that is known.
fn same_dir(d: &MadeDir) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (Some(held), Ok(now)) = (d.held.as_ref().and_then(|f| f.metadata().ok()), std::fs::symlink_metadata(&d.path)) else { return false };
        // (nlink: a filesystem that gives a removed directory's inode number away while that is held, NFS say; not one that
        //  gives every directory 0 links)
        now.is_dir() && (held.nlink() > 0 || now.nlink() == 0) && (held.dev(), held.ino()) == (now.dev(), now.ino())
    }
    #[cfg(not(unix))]
    d.path.is_dir()
}

/// Whether something else is at `d`'s path now: not that it is gone, or can't be looked at (a mount that is stale, say).
fn other_there(d: &MadeDir) -> bool {
    !same_dir(d) && std::fs::symlink_metadata(&d.path).is_ok()
}

/// Whether two held directories are one (always, where nothing is held).
fn same_held(a: &MadeDir, b: &MadeDir) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let id = |d: &MadeDir| d.held.as_ref().and_then(|f| f.metadata().ok()).map(|m| (m.dev(), m.ino()));
        id(a).is_some() && id(a) == id(b)
    }
    #[cfg(not(unix))]
    {
        let _ = (a, b);
        true
    }
}

/// Sets the mode of the directory held open, wherever it is now, never another's at its path.
#[cfg(unix)]
fn chmod_held(d: &MadeDir, mode: u32) -> std::io::Result<()> {
    let mode: std::fs::Permissions = std::os::unix::fs::PermissionsExt::from_mode(mode);
    // (on Linux it is held without access, which fchmod refuses. Without /proc its path is used, after a look: another put there
    //  between the two gets the mode)
    #[cfg(target_os = "linux")]
    let done = d.held.as_ref().is_some_and(|f| std::fs::set_permissions(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(f)), mode.clone()).is_ok());
    #[cfg(not(target_os = "linux"))]
    let done = d.held.as_ref().is_some_and(|f| f.set_permissions(mode.clone()).is_ok());
    if done || !same_dir(d) {
        return if done { Ok(()) } else { Err(std::io::Error::other(format!("{} was replaced meanwhile", d.path.display()))) };
    }
    std::fs::set_permissions(&d.path, mode)
}

fn put_there(dir: &Path, or: &str) -> anyhow::Error {
    Another(format!("another folder was put at {} just when this command began{or}: nothing was done. If a disk went away, mount it, and run the same command again", dir.display())).into()
}

/// The folder at `dir`, held open: only the one that was judged ([`settle`]), and with `seen` only that one, which the command that calls this has
/// compared. All that this command reads there is that one's from here on ([`inside`]).
fn hold_seen(c: &Conf, dir: &Path, rel: &str, seen: Option<&MadeDir>) -> Result<MadeDir> {
    if seen.is_some() {
        mkdir_race_hook("to-push", dir);
    }
    test_pause("SBCLOUD_TEST_PAUSE_JUDGED");
    let here = hold_dir(dir).at("can't open", dir)?;
    if let Some(seen) = seen.filter(|seen| !same_held(seen, &here)) {
        return Err(replaced(c, seen, rel, None));
    }
    // (nothing was written yet, and the record is that of the folder that was judged: it stays. With none held, none was there to be judged)
    if opened(dir).map_or(cfg!(unix), |judged| !same_held(&judged, &here)) {
        return Err(if fail_on_empty() && is_empty(dir) { NoFiles::Swapped(dir.to_path_buf()).into() } else {
            put_there(dir, "")
        });
    }
    set_opened(dir, Some(&here));
    test_pause("SBCLOUD_TEST_PAUSE_OPENED");
    Ok(here)
}

/// Remove `d` if it is still the [`same_dir`] and empty (`rmdir`): one put in its place, or one that has gained an entry,
/// stays. The look and the rmdir are two steps: an empty directory put there between them is removed (and, not on unix, one
/// put there at any time).
fn remove_made_dir(d: &MadeDir) {
    if same_dir(d) {
        let _ = std::fs::remove_dir(&d.path);
    }
}

/// What a pull wrote in the folder state before it made or filled the folder (see [`forget`]), taken back however the
/// pull ends unless `keep`.
struct Marked<'a> {
    c: &'a Conf,
    dir: PathBuf,
    /// The folder; None: it wasn't there.
    was: Option<MadeDir>,
    /// For a sync, when the version the folder last matched has no files: nothing can be missing in another
    /// folder in its place, a disk mounted again say, and that is synced as it is.
    fresh: bool,
    /// What the state had for the folder ([`raw_state`]).
    before: Option<serde_json::Value>,
    keep: bool,
}

impl Marked<'_> {
    fn undo(&mut self) -> Result<()> {
        self.keep = true;
        // (one that wasn't there and is now, or another in its place: with the state it had, a sync would take what is missing
        //  in it for an edit)
        // (not one that is gone, nor, with --fail-on-empty, an empty one, the place of a disk that went away: its state is the
        //  disk's, and a sync refuses either)
        let other = !self.fresh && self.was.as_ref().map_or_else(|| self.dir.exists(), |was| other_there(was) && !(fail_on_empty() && is_empty(&self.dir)));
        if other && self.before.is_some() {
            // (nor kept as one that this pull was changing, nor marked as a path's if it was as one never synced)
            if self.before.as_ref().is_some_and(|e| e.get("aside").is_some_and(|a| a == true)) || is_aside(self.c, &self.dir) {
                let _ = drop_state(self.c, &self.dir);
            }
            return Err(Another(format!("another folder is at {} now: it isn't recorded as synced", self.dir.display())).into());
        }
        put_state_back(self.c, &self.dir, self.before.take())
    }
}

impl Drop for Marked<'_> {
    fn drop(&mut self) {
        if !self.keep {
            let _ = self.undo();
        }
    }
}

/// The folder state doesn't say any more what `dir`, which had the state `before`, matches: a folder of the whole volume is
/// as one never synced here, which a sync merges and takes nothing as deleted from. One of a sub-path, or that a pull of
/// `rel` was making one, is marked as a pull that didn't finish, which push, sync and status refuse: taken for a folder of
/// the whole volume, its files would land at the volume's top.
fn forget(c: &Conf, dir: &Path, rel: &str, before: Option<&FolderState>) -> Result<()> {
    let part = before.filter(|f| is_partial(f));
    if rel.is_empty() && part.is_none() {
        return drop_state(c, dir);
    }
    let prefix = if rel.is_empty() { part.and_then(|f| f.prefix.clone()) } else { Some(rel.to_string()) };
    set_state(c, dir, FolderState { base: NO_BASE.into(), prefix, ..Default::default() })
}

/// Whether `dir`'s entry is one that a pull has marked ([`put_aside`]).
fn is_aside(c: &Conf, dir: &Path) -> bool {
    load_state_at(&state_path(c)).is_ok_and(|s| s.get(&*dir.to_string_lossy()).is_some_and(|f| f.aside))
}

/// [`forget`] for a pull that is about to change the folder: one of the whole volume, or that this makes one, keeps or gets an
/// entry that says so ([`FolderState::aside`]), until the pull records it as synced or puts back what the state had.
fn put_aside(c: &Conf, dir: &Path, rel: &str, before: Option<&FolderState>) -> Result<()> {
    if !rel.is_empty() || before.is_some_and(is_partial) {
        return forget(c, dir, rel, before);
    }
    // (the folder's id stays, that of an earlier pull that stopped too)
    let client = load_state_at(&state_path(c))?.remove(&*dir.to_string_lossy()).map(|f| f.client).unwrap_or_default();
    put_entry(c, dir, Some(serde_json::to_value(FolderState { client, state_version: STATE_VERSION, aside: true, ..Default::default() })?))
}

/// Records a version that has what was read from the folder: for one that is gone too, or can't be looked at, or, with
/// --fail-on-empty, whose place is empty (it matches that version once it is back). Another in its place isn't recorded as synced.
fn record_read(c: &Conf, here: &MadeDir, f: FolderState) -> Result<()> {
    match set_state_of(c, &here.path, Some(here), f.clone()) {
        Err(e) if e.is::<Other>() => {
            let e = replaced(c, here, "", None);
            if e.is::<NoFiles>() {
                set_state(c, &here.path, f)?;
            }
            Err(e)
        }
        done => done,
    }
}

/// Refuses when the folder a command works on isn't the same one any more: another in its place isn't recorded as synced. One that is
/// gone, or can't be looked at, keeps the state it has.
fn still_there(c: &Conf, here: &MadeDir, rel: &str, before: Option<&FolderState>, when: &str) -> Result<()> {
    if when == "compared" {
        test_pause("SBCLOUD_TEST_PAUSE_COMPARING");
    }
    mkdir_race_hook(when, &here.path);
    if same_dir(here) {
        return Ok(());
    }
    match std::fs::symlink_metadata(&here.path) {
        Ok(_) => Err(replaced(c, here, rel, before)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => bail!("{} was removed meanwhile", here.path.display()),
        Err(e) => Err(e).at_with(&here.path, || format!("{} can't be looked at any more", here.path.display())).map_err(Into::into),
    }
}

/// Refuses, before HEAD moves, when another folder is in the place of the one a push read: some of what it read may be from that
/// one. (One that is gone was read whole before that: see [`lost`].)
fn still_read(c: &Conf, here: &MadeDir, rel: &str) -> Result<()> {
    mkdir_race_hook("read", &here.path);
    if other_there(here) {
        return Err(replaced(c, here, rel, None).context("nothing was pushed"));
    }
    Ok(())
}

/// Records `f` as the state of the folder `here`, if it is still that one before, while and after it is recorded.
fn record_of(c: &Conf, here: &MadeDir, rel: &str, before: Option<&FolderState>, mut f: FolderState) -> Result<()> {
    // (its entry was set aside when the pull began)
    f.folder = before.and_then(|had| same_yet(here, had, &f));
    still_there(c, here, rel, before, "filled")?;
    files_on_disk(here).inspect_err(|e| {
        let version = f.prefix_base.as_ref().unwrap_or(&f.base).clone();
        set_mark(c, here, e, Mark::new(c, here, f.prefix.clone(), Some(Was::Version(version))));
    }).with_context(|| format!("{NOT_RECORDED}. Don't go on with it there: what was written may not be what the disk holds. \
        Pull into a new folder, on a disk that is all right"))?;
    set_state_of(c, &here.path, Some(here), f).map_err(|e| if e.is::<Other>() { replaced(c, here, rel, before) } else { e })?;
    still_there(c, here, rel, before, "recorded")
}

/// Records `f` as the state of the folder `here` once HEAD has what was read there (false: not recorded). Another in its place has
/// none of it: that one is as one never synced here ([`forget`]), and this says so. (One that is gone is recorded.) An empty one with
/// --fail-on-empty is no other folder but a place without its disk, which has what was pushed: recorded (see [`replaced`]).
fn record_pushed(c: &Conf, here: &MadeDir, prefix: &str, f: FolderState, out: &mut Out) -> Result<bool> {
    mkdir_race_hook("pushed", &here.path);
    match set_state_as(c, &here.path, Some(here), f.clone(), true) {
        Err(e) if e.is::<Other>() => {}
        done => return done.map(|()| true),
    }
    if fail_on_empty() && is_empty(&here.path) {
        // (the entry is of the folder on the disk, which is still held here. A push that had something new has noted its tag, see `set_state_as`.
        //  And with the disks that it had for that same version: an entry that doesn't say them isn't gone by, see `by_entry`)
        let mut f = f;
        if let Some((id, disks)) = load_state_checked(c)?.get(&*here.path.to_string_lossy()).and_then(|had| Some((same_yet(here, had, &f)?, had.other_disks.clone()))) {
            (f.folder, f.other_disks) = (Some(id), disks);
        }
        set_state(c, &here.path, f).context("HEAD has the push, but it couldn't be recorded for the folder")?;
        out.say(format!("HEAD has what was in the folder. But {}", NoFiles::Swapped(here.path.clone())));
        out.put("replaced", true);
        return Ok(false);
    }
    forget(c, &here.path, prefix, None).context("HEAD has what was in the folder, but another was put in its place meanwhile, and its state couldn't be changed: a sync before that could take what is missing as deleted")?;
    out.say(format!("{} was replaced meanwhile: HEAD has what was in it, but another folder is there now, and isn't recorded as synced. Look at it, then pull again", here.path.display()));
    out.put("replaced", true);
    Ok(false)
}

/// What a push ends with once HEAD has it: when its folder can't be recorded for want of room, the note from before HEAD moved
/// ([`Publishing`]) says the same to the next command, so the push is done. Not when another folder is in its place: the note isn't of
/// that one, whose record may still say an older version.
fn recorded_or_noted(here: &MadeDir, done: Result<bool>, out: &mut Out) -> Result<()> {
    match done {
        Err(e) if no_space(&e) && same_dir(here) => {
            say_err(&format!("sb-cloud: warning: HEAD has the push, but there is no room to record it for the folder ({}): it is noted, and the next \
                command here records it", redact::scrub(&format!("{e:#}"))));
            out.put("record_pending", true);
            Ok(())
        }
        done => done.map(drop),
    }
}

/// [`replaced`] has said so, and the state is as it must be.
#[derive(Debug)]
struct Another(String);

impl std::fmt::Display for Another {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Another {}

/// What had stopped the command when another folder was found in the place of the one it worked on, if anything (`--json`).
fn stopped_by(e: &anyhow::Error) -> Option<String> {
    let now = match (e.downcast_ref::<Another>(), e.downcast_ref::<NoFiles>()) {
        (Some(now), _) => now.to_string(),
        (_, Some(now @ NoFiles::Swapped(_))) => now.to_string(),
        _ => return None,
    };
    let below: Vec<String> = e.chain().map(|e| e.to_string()).skip_while(|e| *e != now).skip(1).collect();
    (!below.is_empty()).then(|| below.join(": "))
}

/// What a command that works on the folder ends with: for one that stops, for any reason, and another folder is in its place
/// now, that too ([`replaced`]). A disk that goes away often shows first as a file that can't be read, or no space for a pull; its
/// record left as it is, the next sync would take what is missing in the mount point as deleted.
///
/// For a plan (`plan`: see [`plan_of`]) also when it ends well: what it says is of a folder that isn't there any more.
fn stopped<E: Into<String>>(c: &Conf, here: &MadeDir, rel: &str, plan: Option<PlanOf>, done: Result<Result<(), E>>) -> Result<Result<(), E>> {
    let said = |e: &anyhow::Error| e.is::<Another>() || e.is::<Replaced>() || matches!(e.downcast_ref(), Some(NoFiles::Empty(_) | NoFiles::EmptyNoBase { .. } | NoFiles::EmptyOther { .. } | NoFiles::Forced { .. } | NoFiles::EmptyNoted { .. } | NoFiles::Swapped(_) | NoFiles::NothingStored(_)));
    if plan.is_none() && matches!(&done, Ok(Ok(()))) || matches!(&done, Err(e) if said(e)) {
        return done;
    }
    mkdir_race_hook("stopped", &here.path);
    #[cfg(feature = "test-index-hooks")]
    if plan.is_some() {
        test_pause("SBCLOUD_TEST_PAUSE_PLANNED");
    }
    if !other_there(here) {
        return done;
    }
    // (with what stopped it below: a report of its own, or that HEAD has the merge)
    let e = match done {
        Err(e) => Some(e),
        Ok(Err(stop)) => Some(anyhow!(Into::<String>::into(stop))),
        Ok(Ok(())) => None,
    };
    let now = match plan {
        None => replaced(c, here, rel, None),
        Some(was) => plan_replaced(c, here, was),
    };
    let Some(e) = e else { return Err(now) };
    Err(match now.downcast::<NoFiles>() {
        Ok(now) => e.context(now),
        Err(now) => e.context(Another(format!("{now:#}"))),
    })
}

/// What the state had for a folder when a plan of it began (None: nothing, or it couldn't be read).
struct PlanOf(Option<serde_json::Value>);

/// For a plan: what [`stopped`] goes by.
fn plan_of(c: &Conf, dir: &Path, plan: bool) -> Option<PlanOf> {
    plan.then(|| PlanOf(raw_state(c, dir).unwrap_or_default()))
}

/// [`replaced`], for a plan. It takes no lock, so the other folder may be another command's, made and recorded meanwhile, or
/// being filled: that one's record stays.
fn plan_replaced(c: &Conf, here: &MadeDir, was: PlanOf) -> anyhow::Error {
    if fail_on_empty() && is_empty(&here.path) {
        return NoFiles::Swapped(here.path.clone()).into();
    }
    let lock = lock_folder(c, &here.path);
    if !matches!(&lock, Err(e) if e.is::<Busy>()) && was.0.is_some() && raw_state(c, &here.path).is_ok_and(|now| now == was.0) {
        return replaced(c, here, "", folder_state(c, &here.path).as_ref());
    }
    Another(format!("{} was replaced meanwhile: this plan was of the folder that was there before", here.path.display())).into()
}

/// Another folder is in the place of `here`: what the state had for it goes ([`forget`]), and the error that says so. Not when that one
/// is empty with --fail-on-empty, the place of a disk that isn't mounted: as one never synced it would be filled, and the disk, once it is
/// back, would have the state of what was filled in there, so that a sync takes what the disk doesn't have for deleted.
fn replaced(c: &Conf, here: &MadeDir, rel: &str, before: Option<&FolderState>) -> anyhow::Error {
    if fail_on_empty() && is_empty(&here.path) {
        return NoFiles::Swapped(here.path.clone()).into();
    }
    let e = format!("{} was replaced meanwhile: it isn't recorded as synced. Look at it, then pull again", here.path.display());
    match forget(c, &here.path, rel, before) {
        Ok(()) => Another(e),
        Err(u) => Another(format!("{e}. But its state couldn't be changed, so a sync before that could take what is missing as deleted: {u:#}")),
    }
    .into()
}

/// Refuses to make `path` when a folder that it is in, of the same volume, is gone and was synced here ([`gone`]): made again on the way,
/// that one would look as if its files had been deleted, or stand in the place of one whose disk is away. The answer: how many of the
/// folders that it is in aren't there, for [`make_dirs`].
fn none_gone_above(s: &Session, path: &Path) -> Result<usize> {
    let mut new = 0;
    for dir in path.ancestors().skip(1).take_while(|dir| !dir.exists()) {
        new += 1;
        if !recorded(s.c, dir)? {
            continue;
        }
        return Err(gone(s, dir)?.unwrap_or_else(|| NoFiles::GoneAbove { dir: dir.to_path_buf(), path: path.to_path_buf() }).into());
    }
    Ok(new)
}

/// The same for the folders in `into`: refuses to write a tree there that has a folder at the place of one that is gone and was synced here.
/// `has_dir`: whether that tree has a folder at a path below `into`.
fn none_gone_beneath(s: &Session, into: &Path, has_dir: impl Fn(&str) -> Result<bool>) -> Result<()> {
    let own = state_path(s.c).file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    let noted = noted_folders(s.c, into).0.into_iter().filter(|(volume, _)| *volume == own).map(|(_, n)| n.dir);
    for dir in load_state_checked(s.c)?.into_keys().chain(noted).map(PathBuf::from) {
        let Some(below) = dir.strip_prefix(into).ok().and_then(Path::to_str).filter(|p| !p.is_empty()) else { continue };
        if !dir.exists() && has_dir(below)? {
            return Err(NoFiles::GoneBeneath { dir, into: into.to_path_buf() }.into());
        }
    }
    Ok(())
}

/// With the test hooks built in, `SBCLOUD_TEST_MKDIR_RACE=<when>:<path>` plays another process at `<path>`: `before`
/// makes it (with a user attribute) just before `make_dirs`' own mkdir of it, so that mkdir finds it there; the others put
/// a new directory in its place: `after` that mkdir, before the pull's `setup` in it, once the restore is `planned`,
/// once it is `filled`, and once it is `recorded` as synced; for a merge also once it is `merged`, `to-restore` and
/// `to-write`, for a push once it is `read` and once HEAD has it (`pushed`), for a sync once it is `compared` and, in its pull,
/// `to-pull`, and before the plan of a pull into a folder no sync made (`prepared`).
/// `edit-<when>` writes a file into it instead, `gone-<when>` leaves nothing there, `empty-<when>` removes what is in it, and `deny-<when>` leaves it in a directory
/// that can't be searched any more. `stop` is a
/// command killed just after the mkdir, and with `unheld` the directory can't be opened (the answer is true).
#[cfg(feature = "test-index-hooks")]
fn mkdir_race_hook(when: &str, p: &Path) -> bool {
    let Ok(spec) = std::env::var("SBCLOUD_TEST_MKDIR_RACE") else { return false };
    let Some((w, target)) = spec.split_once(':') else { return false };
    if std::path::absolute(p).ok() != std::path::absolute(target).ok() {
        return false;
    }
    if (w, when) == ("stop", "after") {
        std::process::abort();
    }
    if w.strip_prefix("edit-") == Some(when) {
        let _ = std::fs::write(p.join("theirs"), b"theirs");
    }
    #[cfg(unix)]
    if let (Some(dir), true) = (p.parent(), w.strip_prefix("deny-") == Some(when)) {
        let _ = std::fs::set_permissions(dir, std::os::unix::fs::PermissionsExt::from_mode(0o000));
    }
    if w.strip_prefix("empty-") == Some(when) {
        for e in std::fs::read_dir(p).into_iter().flatten().flatten() {
            let _ = std::fs::remove_file(e.path()).or_else(|_| std::fs::remove_dir_all(e.path()));
        }
    }
    let gone = w.strip_prefix("gone-") == Some(when);
    let own = w.strip_prefix("own-") == Some(when);
    if w != when && !gone && !own || when == "unheld" {
        return w == when;
    }
    if when != "before" && std::fs::remove_dir(p).is_err() {
        let _ = std::fs::rename(p, p.with_extension("moved"));
    }
    if gone {
        return true;
    }
    let _ = std::fs::create_dir(p);
    if own {
        let _ = std::fs::write(p.join("own"), b"mine");
    }
    #[cfg(unix)]
    if when == "setup" || when == "after" {
        // (a mode that the pull would change)
        let _ = std::fs::set_permissions(p, std::os::unix::fs::PermissionsExt::from_mode(0o500));
    }
    #[cfg(target_os = "linux")]
    {
        use std::os::unix::ffi::OsStrExt;
        if let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) {
            // SAFETY: NUL-terminated path, name and a buffer of the given length.
            let _ = unsafe { libc::setxattr(c.as_ptr(), c"user.xdg.tags".as_ptr(), b"theirs".as_ptr().cast(), 6, 0) };
        }
    }
    true
}
#[cfg(not(feature = "test-index-hooks"))]
fn mkdir_race_hook(_: &str, _: &Path) -> bool {
    false
}

/// With the test hooks built in, the error (or, `=panic`, the panic) that the environment variable `name` asks for.
#[cfg(not(feature = "test-index-hooks"))]
fn test_fail(_: &str) -> Option<anyhow::Error> {
    None
}
/// Tests, hooks build only: the steps from the note before HEAD moves to the folder's record after it ([`Publishing`]), in the order
/// they are taken. `SBCLOUD_TEST_STEP=stop@N` ends the process at the Nth, as a kill would; `fill@N:FILE` fills the disk of FILE
/// there (`inodes@N:FILE`: with empty files beside it too, until there is no inode left).
#[cfg(not(feature = "test-index-hooks"))]
fn test_step(_: &str) {}
#[cfg(feature = "test-index-hooks")]
fn test_step(name: &str) {
    static STEPS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let Ok(spec) = std::env::var("SBCLOUD_TEST_STEP") else { return };
    let Some((how, at)) = spec.split_once('@') else { return };
    let (n, file) = at.split_once(':').unwrap_or((at, ""));
    // (its number, or its name)
    if n.parse() != Ok(STEPS.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1) && n != name {
        return;
    }
    say_err(&format!("(test: {how} at the step {name})"));
    if how == "stop" {
        std::process::abort();
    }
    // (a call to a disk that hangs, as far as a test without one can have it)
    if how == "hang" {
        std::thread::sleep(std::time::Duration::from_secs(file.parse().unwrap_or(120)));
        return;
    }
    for size in [4096, 1] {
        if let Ok(mut f) = std::fs::OpenOptions::new().append(true).create(true).open(file) {
            while f.write_all(&vec![b'x'; size]).is_ok() {}
        }
    }
    if how == "inodes" {
        while std::fs::File::create(format!("{file}.{}", STEPS.fetch_add(1, std::sync::atomic::Ordering::SeqCst))).is_ok() {}
    }
}
#[cfg(not(feature = "test-index-hooks"))]
fn test_errno(_: &str) -> Option<std::io::Error> {
    None
}
/// The error whose number the environment gives.
#[cfg(feature = "test-index-hooks")]
fn test_errno(name: &str) -> Option<std::io::Error> {
    // (`N@K`: only the Kth time)
    static TIMES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let spec = std::env::var(name).ok()?;
    let (errno, at) = spec.split_once('@').map_or((spec.as_str(), None), |(errno, at)| (errno, Some(at)));
    let now = TIMES.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
    errno.parse().ok().filter(|_| at.is_none_or(|at| at.parse() == Ok(now))).map(std::io::Error::from_raw_os_error)
}
#[cfg(feature = "test-index-hooks")]
fn test_fail(name: &str) -> Option<anyhow::Error> {
    let what = std::env::var_os(name)?;
    if what == "panic" {
        panic!("{name}");
    }
    Some(anyhow!("{name}"))
}

fn pull(s: &Session, path: Option<&str>, to: Option<&Path>, delete: bool, plan: bool, rev: Option<&str>, out: &mut Out) -> Result<()> {
    pull_fresh(s, path, to, delete, plan, rev, None, None, false, out)
}

/// The folder a sync made to pull into isn't the same one any more, or isn't empty ([`pull_fresh`]).
#[derive(Debug)]
struct Replaced;

impl std::fmt::Display for Replaced {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the folder was replaced, or files were put into it, while the pull was prepared; nothing was written")
    }
}

impl std::error::Error for Replaced {}

/// Refuses ([`Replaced`]) when the folder made last isn't the same one any more, or isn't empty.
fn still_fresh(fresh: Option<&MadeDirs<'_>>, when: &str) -> Result<()> {
    let Some(made) = fresh else { return Ok(()) };
    let last = made.dirs.last().map(|d| d.path.as_path());
    if let Some(p) = last {
        mkdir_race_hook(when, p);
        if made.untouched(p) {
            return Ok(());
        }
    }
    Err(Replaced.into())
}

/// `pull`; with `fresh`, only into the folder made last there, looked at again before anything is changed in it. A file is
/// written by its path, so any pull looks, once the folder is filled, whether it is still the same one, before it is
/// recorded as synced, and once more after that ([`still_there`]). With `seen`, only into that folder, the one a sync compared.
/// `sync`: a sync's own pull, or the plan of one ([`not_anothers`]).
#[allow(clippy::too_many_arguments)]
fn pull_fresh(s: &Session, path: Option<&str>, to: Option<&Path>, delete: bool, plan: bool, rev: Option<&str>, fresh: Option<&MadeDirs<'_>>, seen: Option<&MadeDir>, sync: bool, out: &mut Out) -> Result<()> {
    // (tests: a sync has compared its folder, and takes HEAD's version)
    test_pause("SBCLOUD_TEST_PAUSE_COMPARED");
    // (the topmost directory this pull makes for the folder, if any: removed again, with those below it, when the pull
    //  is only planned or is refused before changing anything, so either leaves the destination as it found it (#970
    //  item 4))
    // (made one level at a time: a directory is this pull's only if its own mkdir made it, so one another process makes
    //  or renames into place meanwhile is never taken for this pull's and removed, #1000 item 1)
    // (removed again however the pull ends, as long as they are empty; then the folder's state is put back, and then its lock
    //  is let go: the order these are declared in, from the last, for a panic too)
    let mut held: Option<FolderLock> = None;
    let mut mark: Option<Marked> = None;
    let mut made = MadeDirs { c: s.c, dirs: vec![], keep: false };
    // (the folder this fills: a pull that stops while another is there leaves no record on that one either. Where the state was
    //  marked, see `Marked::undo`)
    //  (for a plan, the folder it is of, and what the state had for it)
    let mut here: Option<(MadeDir, Option<PlanOf>)> = None;
    let mut done = pull_into(s, path, to, delete, plan, rev, fresh, seen, sync, &mut held, &mut mark, &mut made, &mut here, out);
    if mark.is_none() && here.is_some() {
        let (here, was) = here.take().expect("looked at just before");
        done = stopped::<Stale>(s.c, &here, "", was, done.map(Ok)).map(|_| ());
    } else if let (Some((here, _)), Err(_)) = (&here, &done) {
        mkdir_race_hook("stopped", &here.path);
        // (files were written, so the mark stays, see below: not on another folder)
        if other_there(here) && !(fail_on_empty() && is_empty(&here.path)) && is_aside(s.c, &here.path) {
            let _ = drop_state(s.c, &here.path);
        }
    }
    made.clean();
    match (done, mark.as_mut().filter(|mark| !mark.keep).map_or(Ok(()), |mark| mark.undo())) {
        (done, Ok(())) => done,
        (Ok(()), Err(u)) => Err(anyhow!("nothing was restored (a plan), but the folder's state couldn't be put back as it was: {u:#}")),
        // (said once)
        (Err(e), Err(u)) if u.is::<Another>() && e.is::<Another>() => Err(e),
        (Err(e), Err(u)) if u.is::<Another>() && !e.is::<Replaced>() => Err(e.context(Another(format!("{u:#}")))),
        // (no `Replaced`, after which a sync would go on with the other folder)
        (Err(e), Err(u)) if u.is::<Another>() => Err(Another(format!("{e:#}; and {u:#}")).into()),
        (Err(e), Err(u)) => Err(said!(e, "{e:#}; and the folder's state couldn't be put back as it was: {u:#}")),
    }
}

/// [`pull_fresh`], up to its cleanup.
#[allow(clippy::too_many_arguments)]
fn pull_into<'a>(s: &Session<'a>, path: Option<&str>, to: Option<&Path>, delete: bool, plan: bool, rev: Option<&str>, fresh: Option<&MadeDirs<'_>>, seen: Option<&MadeDir>, sync: bool, held: &mut Option<FolderLock>, mark: &mut Option<Marked<'a>>, made: &mut MadeDirs<'a>, here: &mut Option<(MadeDir, Option<PlanOf>)>, out: &mut Out) -> Result<()> {
    let h = s.head()?.head.clone().ok_or_else(|| anyhow!("nothing pushed yet"))?;
    // (the version restored: HEAD's, or with --rev an older one, which becomes the folder's base; `h` stays HEAD, as
    //  reported (#928))
    let version = match rev {
        Some(r) => {
            // (exit 5 changes nothing: an older version isn't restored either while HEAD names a failed push's snapshot)
            refuse_incomplete_ids(s, Some(&h.snapshot), None)?;
            resolve_rev(s, r)?
        }
        None => h.snapshot.clone(),
    };
    let rel = norm_rel(path.unwrap_or(""))?;
    let rel = rel.as_str();
    let mut target = match to {
        Some(t) => t.to_path_buf(),
        None if rel.is_empty() => PathBuf::from("."),
        None => PathBuf::from(rel.rsplit('/').next().unwrap_or(rel)),
    };
    let repo = s.repo()?;
    let snap = snapshot(repo, &version)?;
    // (before anything is changed: the restore checks it too, but by then a sub-path folder's state is marked)
    refuse_incomplete(s, &snap)?;
    // (the snapshot's skipped-files record, read now: a malformed one refuses the pull before anything is changed, not
    //  after the restore (#1093). The stale report below reads it again)
    skip_record(&snap)?;
    dest_root(&target)?;
    let node = repo.node_from_snapshot_and_path(&snap, format!("{VOL}/{rel}").trim_end_matches('/'))
        .map_err(|e| said!(e, "no /{rel} in {}: {e}", rev.unwrap_or("HEAD")))?;
    if !node.is_dir() {
        single_file_target_ok(s.c, rel, &target)?;
        // (what --delete removes is what the pulled version doesn't have, and this one has the one file only)
        if delete && target.is_dir() {
            bail!("with --delete, pulling the single file /{rel} into the folder {} would remove everything else in it; nothing was \
                   changed. Pull it without --delete", target.display());
        }
    }
    let mut ls_opts = LsOptions::default();
    ls_opts.recursive = true;
    let ls = repo.ls(&node, &ls_opts).map_err(|e| said!(e, "{e}"))?;
    // (a folder with files whose base HEAD's list doesn't name (its whole-folder base, or for a pull of the sub-path it
    //  holds, that one's) is refused before anything is made, restored or deleted: see base_not_in_head. An empty or
    //  new folder has nothing to lose)
    // (a single file goes into a synced folder too (the target the folder, or a path in it): that folder's base is
    //  checked the same way. The folder state is read checked: a damaged one is an error here, before any change)
    // (`D/gone/..` is D for the pull, though the system doesn't find it: see `path_to_be`)
    let folder = if node.is_dir() || target.is_dir() {
        std::fs::canonicalize(&target).ok().or_else(|| path_to_be(&target).ok().filter(|p| p.exists()))
    } else {
        target.parent().filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf).or(Some(PathBuf::from(".")))
            .and_then(|p| std::fs::canonicalize(p).ok())
    };
    if let Some(canon) = folder {
        let has_files = !is_empty(&canon);
        // (the synced folder holding it: the nearest registered one at or above it, so a target nested in a folder
        //  (`pull d/x --to F/d/x`, `pull d --to F/d`) is checked against that folder's base, not skipped because the
        //  directory itself isn't registered)
        // (a sub-path folder: its sub-path's base, whichever path this pull takes; a whole folder: its base. One
        //  registered with no base yet (a pull of it that didn't finish) is passed over exactly as an unregistered
        //  directory is: the walk goes on up, and with no based folder above, the pull goes ahead as into any folder)
        // (a plan writes nothing, and is made with a damaged state too)
        let states = if plan { load_state_checked(s.c).unwrap_or_default() } else { load_state_checked(s.c)? };
        let based = |f: &FolderState| if f.prefix.as_deref().is_some_and(|p| !p.is_empty()) {
            f.prefix_base.clone()
        } else {
            Some(f.base.clone()).filter(|_| !is_partial(f))
        }.filter(|b| !b.is_empty() && b != NO_BASE);
        let holder = canon.ancestors()
            .find_map(|p| states.get(&p.to_string_lossy().to_string()).and_then(|f| Some((p.to_path_buf(), f.prefix.clone(), based(f)?))));
        if let Some((at, prefix, b)) = holder.filter(|_| has_files) {
            if base_unusable(s, repo, &b)? {
                let prefix = prefix.as_deref().filter(|p| !p.is_empty());
                return Err(base_not_in_head(&at, prefix, prefix.and_then(|p| head_lacks(s, p)).as_ref(), &b, &h.snapshot));
            }
        }
        if delete && has_files && node.is_dir() {
            if let Some(e) = not_anothers(s.c, &canon, rel, plan, sync, None)? {
                out.say(format!("this is only a plan; the pull would stop: {e:#}"));
                out.put("would_refuse", format!("{e:#}"));
            }
        }
    }
    let mut before: Option<FolderState> = None;
    let mut untold = false;
    let mut was_empty = false;
    let has_dir = |dir: &str| Ok(node_at(repo, &snap, &format!("{VOL}/{rel}/{dir}"))?.is_some_and(|n| n.is_dir()));
    if node.is_dir() {
        if target.components().any(|c| matches!(c, std::path::Component::ParentDir)) {
            // (`..` after a folder that isn't there: the folder it means, so nothing is made on the way)
            target = path_to_be(&target)?;
        }
        let at = path_to_be(&target)?;
        let above = none_gone_above(s, &at)?;
        // (a plan for a folder that is there is made with a damaged state too, see below)
        if !plan || !at.exists() || load_state_checked(s.c).is_ok() {
            none_gone_beneath(s, &at, has_dir)?;
        }
        let state = || -> Result<Option<FolderState>> {
            // (a plan of the whole volume into a folder that is there is made with a damaged state too, as one of a folder never
            //  synced; one that isn't there isn't made then: nothing shows whether it had files)
            Ok(if plan && rel.is_empty() && at.exists() { folder_state(s.c, &at) } else { load_state_checked(s.c)?.get(&at.to_string_lossy().to_string()).cloned() })
        };
        // (locked, and its state set aside, before it is made: a pull, or a plan, that is killed at any point after its
        //  mkdir would else leave an empty folder that the state says had files, and the next sync would delete them from
        //  HEAD. The folder is this command's until it returns: see FolderLock. Any other plan changes nothing there, and
        //  runs beside another command)
        #[cfg(feature = "test-index-hooks")]
        test_pause("SBCLOUD_TEST_PAUSE_BEFORE_LOCK");
        if !plan || (!at.exists() && state()?.is_some()) {
            *held = Some(lock_folder(s.c, &at)?);
        }
        if let Some(seen) = seen {
            still_there(s.c, seen, rel, None, "to-pull")?;
        }
        trusted(s.c, &at)?;
        none_marks_any(s.c, &at)?;
        // (whether the folder's record can be gone by, should this pull stop half-way: see `first_write`)
        let compared = places::looked(&at).filter(|_| sync);
        untold = settle(s, &at, held.is_some() && !plan, true, false)?;
        if let Some(compared) = compared {
            places::go_on(&at, compared)?;
        }
        if !plan {
            s.writing(&at, delete)?;
        }
        before = state()?;
        // (looked at once more now that the folder is this command's: another may have pulled into it meanwhile)
        if held.is_some() && delete && at.exists() && !is_empty(&at) {
            not_anothers(s.c, &at, rel, plan, sync, None)?;
        }
        // (#899: a folder about to hold a subtree is marked as one before anything is written into it, so a pull that
        //  fails part-way, or whose state can't be saved, never leaves it looking like a whole folder (#913 Codex item 3).
        //  It records no base, so push, sync and status refuse it instead of taking it for the whole volume. A single file
        //  or symlink pulled alone marks nothing: its target isn't a folder (#913 Codex item 4))
        // (the same for the whole volume into a sub-path's folder)
        // (put back if the pull is refused before changing anything, so a refused pull leaves the folder as synced as it
        //  was, #987)
        let missing = !at.exists();
        let set_aside = match &before {
            Some(_) if missing => held.is_some(),
            _ if plan => false,
            None => !rel.is_empty(),
            Some(f) => !rel.is_empty() || is_partial(f) || is_empty(&at),
        };
        if set_aside {
            let was = if missing { None } else { Some(hold_dir(&at).at("can't open", &at)?) };
            if let (Some(seen), Some(was)) = (seen, &was) {
                if !same_held(seen, was) {
                    return Err(replaced(s.c, seen, rel, None));
                }
            }
            let entry = raw_state(s.c, &at)?;
            *mark = Some(Marked { c: s.c, dir: at.clone(), was, fresh: fresh.is_some() && !before.as_ref().map_or(Ok(false), |f| had_files(s, f))?, before: entry, keep: false });
            put_aside(s.c, &at, rel, before.as_ref())?;
        }
        if let Err(e) = make_dirs(&target, above + usize::from(missing), &mut made.dirs) {
            none_gone_above(s, &at)?;
            return Err(e.into());
        }
        if !plan {
            mkdir_race_hook("reopened", &at);
            // (kept from here on, so that a pull that stops in what follows leaves no record on another folder: see `stopped`)
            let d = &here.insert((hold_dir(&at).at("can't open", &at)?, None)).0;
            mkdir_race_hook("held", &at);
            #[cfg(feature = "test-index-hooks")]
            test_pause("SBCLOUD_TEST_PAUSE_HELD");
            open_disks(d)?;
            // (the one just made, if it was made here, and the one that was looked at)
            let another = |made: Option<&MadeDir>| made.is_some_and(|m| !same_held(m, d));
            if std::fs::canonicalize(&target).at("can't look at", &target)? != at || !same_dir(d)
                || another(made.dirs.last().filter(|m| m.path == target)) || another(mark.as_ref().and_then(|mark| mark.was.as_ref())) {
                // (a state that wasn't set aside doesn't stay on another folder. When only a link points elsewhere now, or the
                //  folder is gone, it does)
                if fresh.is_none() && mark.is_none() {
                    still_there(s.c, d, rel, before.as_ref(), "refused")?;
                }
                if fresh.is_none() && fail_on_empty() && is_empty(&at) {
                    return Err(NoFiles::Swapped(at).into());
                }
                return Err(Replaced.into());
            }
            if mark.is_none() && another(seen) {
                return Err(replaced(s.c, d, rel, before.as_ref()));
            }
            #[cfg(feature = "test-index-hooks")]
            test_pause("SBCLOUD_TEST_PAUSE_LOOKED");
            // (by its own path from here on: a link that named it may name another folder later)
            target = at.clone();
            was_empty = is_empty(&at);
        } else if !missing {
            *here = hold_dir(&at).ok().map(|d| (d, plan_of(s.c, &at, true)));
        }
        check_case_collisions(repo, &node, &target, !plan)?;
    }
    // (a plan changes nothing there, so it needs no look on the way)
    let here = here.as_ref().filter(|_| !plan).map(|(d, _)| d);
    let dest = Destination::new(dest_root(&target)?, !node.is_dir())?;
    // (what this folder last matched of /<rel>, if it is a folder of that same path: a fast pull's trust rule diffs HEAD
    //  there against it)
    let last_base = before.as_ref().filter(|f| f.prefix.as_deref().unwrap_or("") == rel)
        .and_then(|f| if rel.is_empty() { Some(f.base.clone()).filter(|b| !b.is_empty() && b != NO_BASE) } else { f.prefix_base.clone() });
    // (it was empty, under the lock: if it still is when the restore fails, nothing was written, whoever made it)
    let untouched = || was_empty && here.is_some_and(|d| same_dir(d) && is_empty(&d.path));
    // (the folder is looked at again here, and once everything is planned, just before the first write: with another in its
    //  place, the disk it was on may have gone away, and files would go into its mount point)
    let same_yet = |when: [&str; 2]| match (fresh, here) {
        (None, Some(d)) => still_there(s.c, d, rel, before.as_ref(), when[0]),
        _ => still_fresh(fresh, when[1]),
    };
    if fresh.is_some() {
        mkdir_race_hook("prepared", &target);
    }
    same_yet(["prepared", "setup"])?;
    // (a sub-path folder takes /<prefix>'s own mode at the end of its pull (`restore_prefix_meta`), which may lack owner
    //  write (0555): owner-writable while the restore writes into it, that mode set again afterwards)
    // (and put back as it was if the pull stops before then: a space check that refuses says nothing changed, #984)
    #[cfg(unix)]
    let mut writable_from: Option<u32> = None;
    #[cfg(unix)]
    if let (Some(d), false) = (here, rel.is_empty()) {
        use std::os::unix::fs::PermissionsExt;
        let now = d.held.as_ref().map(|f| f.metadata()).transpose().at("can't look at", &d.path)?.map_or(0o700, |m| m.permissions().mode() & 0o7777);
        if now & 0o700 != 0o700 {
            chmod_held(d, now | 0o700).at("can't set the mode of", &d.path)?;
            writable_from = Some(now);
        }
    }
    let mut ropts = RestoreOptions::default();
    // (the walk for what to remove would stop at a single file that isn't there yet, which has nothing beside it to remove)
    ropts.delete = delete && (node.is_dir() || std::fs::symlink_metadata(&target).is_ok());
    // (a file with the same size and mtime can still hold other bytes. By default every existing file is read; with
    //  --fast-pull, a whole-folder pull reads only the files that may differ: see restore_folder)
    // (a sub-path folder records it too, its paths relative to the folder (#899 part 2): its next backup, stored under
    //  /volume/<prefix>, looks them up from there)
    let whole = match std::fs::canonicalize(&target) {
        Ok(t) if node.is_dir() => Some(t),
        _ => None,
    };
    // (free space is read where the files will land: the folder, or a single file's directory)
    //  (a file that is already there is measured itself: it may be on a filesystem of its own, a bind mount, #970 item 2)
    //  (and a single file into a folder lands at the folder's <name>: measured there when that exists, #1000 item 2)
    let landing = if !node.is_dir() && target.is_dir() { target.join(rel.rsplit('/').next().unwrap_or(rel)) } else { target.clone() };
    let space_at = if node.is_dir() { target.clone() } else if landing.exists() { landing } else if target.is_dir() { target.clone() } else { target.parent().filter(|p| !p.as_os_str().is_empty()).map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from(".")) };
    let sub = Some((rel, last_base.as_deref()));
    // (a sub-path folder's own mode is applied by restore_prefix_meta, outside the listing: counted with it)
    let prefix_setid = usize::from(!rel.is_empty() && node.is_dir() && node.meta.mode.is_some_and(|m| m & GO_MODE_SETID != 0));
    // (a whole folder with files: its state is set aside once the plan is made, just before the first write, when a pull that
    //  then fails part-way would leave something that the next sync pushes: with HEAD's version as the base, a file not yet
    //  there is a deletion, and an older version's files are edits. Any other base stays: a sync that stopped half-way in an
    //  unchanged folder then merges three-way without conflicts. A file that was missing before the pull is still a deletion
    //  there)
    // (a folder never synced is marked then too: it is a synced folder from its first file on, though this has no version of it yet)
    let late = !plan && rel.is_empty() && mark.is_none() && before.as_ref().is_none_or(|f| rev.is_some() || f.base == version);
    // (and not any more when it was empty and still is, unless an earlier pull left it so)
    let first = late && before.is_none() && here.is_some_and(|d| raw_state(s.c, &d.path).is_ok_and(|e| e.is_none()));
    let unmark = || {
        if let Some(d) = here.filter(|_| first && untouched()) {
            let _ = drop_state(s.c, &d.path);
        }
    };
    let refused = std::cell::Cell::new(false);
    let mark_none = mark.is_none();
    let listed = ls.clone();
    // (a sync writes nothing into the place of a disk that is away. A person's pull does: then the folder itself has those files)
    let left_out = places::left_out(&target, sync && node.is_dir(), listed.clone().filter_map(|r| r.ok()).map(|e| e.0))?;
    let ls = ls.filter(move |r| !r.as_ref().is_ok_and(|(p, _)| left_out.contains(p)));
    if node.is_dir() && here.is_some() {
        places::say(&target, if sync { places::KEPT } else { "this pull puts the version's files there, too" }, out);
    }
    let first_write = || -> Result<()> {
        same_yet(["planned", "planned"]).inspect_err(|_| refused.set(true))?;
        if node.is_dir() {
            none_gone_beneath(s, &target, has_dir).inspect_err(|_| refused.set(true))?;
        }
        let Some(d) = here else { return Ok(()) };
        // (nor has anybody looked at what is on a disk that came since, whose files the plan may remove or write over)
        places::still(&d.path).inspect_err(|_| refused.set(true))?;
        if delete {
            places::no_extra(&d.path, listed.clone().filter_map(|r| r.ok()).map(|e| e.0)).inspect_err(|_| refused.set(true))?;
        }
        // (once more, the states read again: an older sb-cloud, which doesn't look for what this one says (see `Session::writing`),
        //  may have pulled into a folder in this one while this pull was planned)
        if delete && !is_empty(&d.path) {
            not_anothers(s.c, &d.path, rel, plan, sync, Some(&before)).inspect_err(|_| refused.set(true))?;
        }
        // (what an earlier push noted, and [`settle`] left open, is of the files as they were. When it couldn't tell whether HEAD has that push,
        //  the folder's record from before it is no longer one to go by either, should this pull stop half-way)
        let noted = std::fs::symlink_metadata(note_path(s.c, &d.path)).is_ok();
        if late || noted && untold && rel.is_empty() && mark_none {
            put_aside(s.c, &d.path, rel, before.as_ref())?;
        }
        if noted {
            drop_note(s.c, &d.path);
        }
        #[cfg(feature = "test-index-hooks")]
        test_pause("SBCLOUD_TEST_PAUSE_FIRST_WRITE");
        Ok(())
    };
    // (files may be in it from here on: only a refusal that wrote nothing takes the mark back, never a panic)
    if let Some(mark) = mark.as_mut() {
        mark.keep = !plan;
    }
    let restored = match test_fail("SBCLOUD_TEST_FAIL_RESTORE") {
        Some(e) => Err(e),
        None => restore_folder(s, repo, whole.as_deref(), sub, &space_at, &snap, ls, &dest, &mut ropts, plan, prefix_setid, &first_write, out),
    };
    #[cfg(unix)]
    if let (Err(_), Some(mode), Some(d)) = (&restored, writable_from, here) {
        let _ = chmod_held(d, mode);
    }
    // (a folder this pull made, or found empty, that is still empty: whatever failed, nothing was written)
    if matches!(&restored, Err(e) if refused.get() || untouched() || e.is::<NothingChanged>()) {
        if let Some(mark) = mark.as_mut() {
            mark.keep = false;
        }
        unmark();
    }
    let (counts, bytes, stamp) = restored?;
    out.put("restore_files", counts);
    out.say(format!("plan: {} to restore", human(bytes)));
    let last = (|| -> Result<()> {
        report_stale(&snap, rel, out)?;
        out.put("restore_bytes", bytes);
        if plan || (!node.is_dir() && !rel.is_empty()) {
            if !plan {
                say_not_set(&dest, NotSet::default(), out);
            }
            return Ok(());
        }
        let Some(here) = here else { return Ok(()) };
        let mut own = NotSet::default();
        // (one put in its place meanwhile isn't recorded as synced, nor given /<prefix>'s mode)
        if !rel.is_empty() {
            still_there(s.c, here, rel, before.as_ref(), "restored")?;
            own = restore_prefix_meta(&target, &node)?;
        }
        say_not_set(&dest, own, out);
        if let Some(e) = test_fail("SBCLOUD_TEST_FAIL_RECORD") {
            return Err(e);
        }
        places::stayed_while_written(&here.path).map_err(|e| said!(e, "{e}. Pull again"))?;
        places::has_all(s, &here.path, Some(rel), &version, last_base.as_deref(), !sync)?;
        // (recording waits for the folder state's lock)
        record_of(s.c, here, rel, before.as_ref(), if rel.is_empty() {
            let client = before.as_ref().map(|f| f.client.clone()).unwrap_or_default();
            FolderState { base: version.clone(), restored_before: stamp.map(|t| t.to_string()), client, ..Default::default() }
        } else {
            prefix_state(rel, &version)
        })
    })();
    if let Err(e) = last {
        // (an empty version into an empty folder, and it couldn't be recorded: as if it had never been pulled)
        if let Some(mark) = mark.as_mut().filter(|_| untouched()) {
            mark.keep = false;
        }
        unmark();
        return Err(e);
    }
    if plan {
        return Ok(());
    }
    made.keep = true;
    match rev {
        Some(r) => out.say(format!("pulled {r} ({}) into {}; HEAD is {} (generation {})", short(&version), target.display(), short(&h.snapshot), h.generation)),
        None => out.say(format!("pulled HEAD {} (generation {}) into {}", short(&h.snapshot), h.generation, target.display())),
    }
    out.put("head", &h);
    out.put("restored", &version);
    Ok(())
}

/// The time a pull records as its end, for the next backup's trust in restored files (see `backup_in`): taken a
/// short pause after the restore's last write, so that every file the restore wrote has a ctime well before it.
fn pull_done() -> jiff::Timestamp {
    std::thread::sleep(std::time::Duration::from_millis(50));
    jiff::Timestamp::now()
}

/// Whether files were deleted relative to snapshot `base`: its file count exceeds the unmodified + changed in `dry`.
fn deleted_since(s: &Session, base: &str, dry: &SnapshotFile) -> Result<bool> {
    with_trees!(s, r => deleted_since_in(r, base, dry))
}

fn deleted_since_in<S: rustic_core::IndexedTree>(repo: &Repository<S>, base: &str, dry: &SnapshotFile) -> Result<bool> {
    deleted_since_at(repo, base, VOL, dry)
}

/// `deleted_since_in` for a backup stored at volume path `root`: below the root, the files are counted (the base's
/// summary counts the whole volume).
fn deleted_since_at<S: rustic_core::IndexedTree>(repo: &Repository<S>, base: &str, root: &str, dry: &SnapshotFile) -> Result<bool> {
    let snap = snapshot(repo, base)?;
    // (a tree edit's snapshot (rm, restore, a merge) has no backup summary: count its files)
    let before = match snap.summary.as_ref().filter(|_| root == VOL) {
        Some(m) => m.total_files_processed,
        None => {
            let Some(node) = node_at(repo, &snap, root)? else { return Ok(false) }; // (nothing there)
            let mut o = LsOptions::default();
            o.recursive = true;
            let mut n = 0;
            // (every entry but a directory, as the backup's summary counts them: symlinks too)
            for item in repo.ls(&node, &o).map_err(|e| said!(e, "{e}"))? {
                if !item.map_err(|e| said!(e, "{e}"))?.1.is_dir() {
                    n += 1;
                }
            }
            n
        }
    };
    let kept = dry.summary.as_ref().map(|m| m.files_unmodified + m.files_changed).unwrap_or(0);
    Ok(before > kept)
}

fn absent_snapshot(h: &Head) -> HeadProblem {
    HeadProblem(format!("HEAD (generation {}) names snapshot {}, which isn't in the volume", h.generation, short(&h.snapshot)))
}

fn sync(s: &Session, dir: &Path, plan: bool, hash: bool, delete_gone: bool, out: &mut Out) -> Result<Result<(), Both>> {
    writable()?;
    let path = if dir.exists() { dir.to_path_buf() } else { path_to_be(dir)? };
    if path.exists() {
        return sync_there(s, &path, plan, hash, out);
    }
    // (a sub-path folder whose state doesn't say which sub-path (an older client's): refused, with --plan too)
    if load_state_checked(s.c)?.get(&path.to_string_lossy().to_string()).is_some_and(|f| f.prefix.is_none()) {
        whole_folder(s.c, &path)?;
    }
    // (a HEAD that is refused (exit 5) is so before the folder is made)
    let head = s.head()?.head.clone();
    if let Some(head) = &head {
        refuse_incomplete_ids(s, Some(&head.snapshot), None)?;
        if !repair::snapshot_exists(s, &head.snapshot)? {
            return Err(absent_snapshot(head).into());
        }
    }
    let gone = gone(s, &path)?;
    let (deletes, from) = (gone.is_some(), if let Some(NoFiles::Gone { from, .. }) = &gone { from.clone() } else { None });
    // (--delete-gone removes what the folder had: not known, for one that records no version, and nothing, for one that had no files)
    if let Some(gone) = gone.filter(|g| !delete_gone || !matches!(g, NoFiles::Gone { .. })) {
        return Err(gone.into());
    }
    if deletes {
        none_noted(s, &path, from)?;
        *MADE_GONE.lock().unwrap_or_else(|e| e.into_inner()) = Some(path.clone());
    }
    // (HEAD has no files for it either: one made here would be recorded in the place of the one that is away, as in `check_place`)
    if !deletes && recorded(s.c, &path)? {
        let sub = load_state_checked(s.c)?.remove(&*path.to_string_lossy()).and_then(|f| f.prefix);
        if let (Some(h), Some(p)) = (&head, &sub) {
            if let Some(l) = with_trees!(s, r => lacks(r, &snapshot(r, &h.snapshot)?, p)?) {
                return Ok(Err(Both(None, format!("{} is gone, and {} (HEAD {}, generation {}): there is nothing to sync, and nothing was changed. If its disk \
                    isn't mounted, mount it and run the same command again, which then says how to go on with the files there.",
                    path.display(), l.is(), short(&h.snapshot), h.generation))));
            }
        }
        let has = head.as_ref().map_or_else(|| "the volume has no version".into(), |h| format!("HEAD {} (generation {}) has no files there", short(&h.snapshot), h.generation));
        out.say(format!("{} is gone, and {has}: nothing to do", path.display()));
        if let Some(head) = &head {
            out.put("head", head);
        }
        out.put("unchanged", true);
        return Ok(Ok(()));
    }
    let above = none_gone_above(s, &path)?;
    none_marks_any(s.c, &path)?;
    if plan {
        // (a dry run leaves no folder: an empty one would be taken for an edit by the next sync)
        if deletes {
            out.say(format!("plan: {} is gone: the files it had would be taken as deleted, unless HEAD's changed since", path.display()));
        } else if head.is_some() {
            pull(s, None, Some(&path), false, true, None, out)?;
        } else {
            out.say(format!("plan: {} would be made and synced", path.display()));
        }
        return Ok(Ok(()));
    }
    // (what this makes is removed again when the sync fails, as long as it is empty, for the same reason, and before the
    //  lock is let go; but not when another command took it meanwhile)
    let _held = lock_folder(s.c, &path)?;
    s.writing(&path, false)?;
    let mut made = MadeDirs { c: s.c, dirs: vec![], keep: false };
    if let Err(e) = make_dirs(&path, above + 1, &mut made.dirs) {
        none_gone_above(s, &path)?;
        return Err(e.into());
    }
    // (a folder that someone else put there meanwhile, a disk mounted again say, or put a file into, is synced as any other)
    //  (not on unix: nothing tells whether it is the same one)
    let done = if cfg!(unix) && !deletes && head.is_some() {
        match pull_fresh(s, None, Some(&path), false, false, None, Some(&made), None, true, out) {
            Err(e) if e.is::<Replaced>() => {
                out.obj.remove("setid_cleared"); // (the pull's, which restored nothing)
                sync_there(s, &path, plan, hash, out)
            }
            done => done.map(Ok),
        }
    } else {
        sync_there(s, &path, plan, hash, out)
    };
    made.keep = matches!(done, Ok(Ok(())));
    drop(made);
    match done {
        // (the usual advice, to push the folder, doesn't fit one that isn't there. One that lost HEAD or was refused says so itself)
        Ok(Err(Both(None, _))) if deletes && !path.exists() => Ok(Err(Both(None, format!("{} is gone, and HEAD's files there have changed since it was last \
            synced: nothing was removed. Pull them (`sb-cloud pull --help`: PATH and --to), look at the changes, and delete \
            the folder again if they can go", path.display())))),
        done => done,
    }
}

fn sync_there(s: &Session, dir: &Path, plan: bool, hash: bool, out: &mut Out) -> Result<Result<(), Both>> {
    let done = places::twice(|| sync_once(s, dir, plan, hash, out))?;
    // (a path's folder with a disk that isn't the one it had: what it has is pushed, and it gets what it lacks from the version that is HEAD now)
    if done.is_ok() && places::to_fill() {
        return places::twice(|| sync_once(&Session::new(s.c, Some(Level::Full))?, dir, plan, hash, out));
    }
    Ok(done)
}

fn sync_once(s: &Session, dir: &Path, plan: bool, hash: bool, out: &mut Out) -> Result<Result<(), Both>> {
    let dir = std::fs::canonicalize(dir).at("can't look at", dir)?;
    let _held = if plan { None } else { Some(lock_folder(s.c, &dir)?) };
    trusted(s.c, &dir)?;
    settle(s, &dir, !plan, false, false)?;
    // (and once more, of the folder that is held since: with --plan too)
    trusted(s.c, &dir)?;
    if part_vacant(s, &dir, out)? {
        return Ok(Ok(()));
    }
    if let Some((prefix, pb)) = sparse_of(s, &dir)? {
        return sparse_sync(s, &dir, &prefix, &pb, plan, hash, out);
    }
    whole_folder(s.c, &dir)?;
    // (the folder this compares: another in its place would be pushed, or lose its files to a pull)
    let here = hold_seen(s.c, &dir, "", None)?;
    if !plan {
        open_disks(&here)?;
    }
    stopped(s.c, &here, "", plan_of(s.c, &here.path, plan), sync_held(s, &here, plan, hash, out))
}

fn sync_held(s: &Session, here: &MadeDir, plan: bool, hash: bool, out: &mut Out) -> Result<Result<(), Both>> {
    let dir = here.path.as_path();
    let compared = || if plan { Ok(()) } else { still_there(s.c, here, "", None, "compared") };
    let h = s.head()?;
    let Some(head) = h.head.clone() else {
        out.say("no HEAD yet: pushing");
        push(s, dir, Some(here).filter(|_| !plan), plan, false, hash, out)??;
        return Ok(Ok(()));
    };
    // ("up to date" with a failed push's snapshot would be wrong: exit 5, as any other command on it)
    refuse_incomplete_ids(s, Some(&head.snapshot), None)?;
    let base = base_of(s.c, dir);
    if check_place(s, dir, None, base.as_deref(), false, out)? {
        return Ok(Ok(()));
    }
    if let (Some(b), false) = (base.as_deref(), places::bad(dir).is_empty()) {
        return sync_other_disks(s, here, plan, hash, b, &head, out);
    }
    if base.as_deref() == Some(head.snapshot.as_str()) {
        let same = unchanged_since(s, dir, &head.snapshot, hash, out)?;
        compared()?;
        if same {
            out.say(format!("up to date with HEAD {} (generation {})", short(&head.snapshot), head.generation));
            return Ok(Ok(()));
        }
        push(s, dir, Some(here).filter(|_| !plan), plan, false, hash, out)??;
        return Ok(Ok(()));
    }
    // (before the folder is compared: without local changes it takes HEAD's version, and what that doesn't have goes)
    if !plan {
        s.writing(dir, true)?;
    }
    test_pause("SBCLOUD_TEST_PAUSE_EMPTY");
    let empty = std::fs::read_dir(&*inside(dir).at("can't read", dir)?).at("can't read", dir)?.next().is_none();
    // (a base HEAD's list doesn't name: neither "no local changes" nor a merge can be decided against it, refused
    //  before anything is read or written)
    if let Some(b) = base.as_deref().filter(|_| !empty) {
        if base_outside_head(s, b)? {
            return Err(base_not_in_head(dir, None, None, b, &head.snapshot));
        }
    }
    let clean = match &base {
        Some(b) => unchanged_since(s, dir, b, hash, out)?,
        None => empty,
    };
    compared()?;
    if clean {
        out.say(format!("HEAD moved to {} (generation {}); no local changes: pulling", short(&head.snapshot), head.generation));
        pull_fresh(s, None, Some(dir), true, plan, None, None, Some(here).filter(|_| !plan), true, out)?;
        return Ok(Ok(()));
    }
    // (both changed: merge three-way when no path conflicts, as git's pull would; stop only on real conflicts)
    out.say(format!("both changed since {}: merging with HEAD {} (generation {})",
        base.as_deref().map(short).unwrap_or("never synced"), short(&head.snapshot), head.generation));
    match merge_into_head(s, dir, Some(here).filter(|_| !plan), plan, hash, true, out)? {
        Ok(()) => Ok(Ok(())),
        Err(MergeStop::Conflicts(m)) => Ok(Err(Both(None, m))),
        Err(MergeStop::Stale(Stale(why, m))) => Ok(Err(Both(Some(why), m))),
    }
}

/// A sync of a folder with other disks in it than those of its entry ([`places`]): what is missing there isn't deleted. With nothing else to push,
/// HEAD's files come to the folder; else that part is merged two-way, and the rest by the version `base`. A disk that is away gets nothing: what would be
/// written into its place would be hidden once it is mounted.
fn sync_other_disks(s: &Session, here: &MadeDir, plan: bool, hash: bool, base: &str, head: &Head, out: &mut Out) -> Result<Result<(), Both>> {
    let dir = here.path.as_path();
    places::say(dir, places::KEPT, out);
    if base != head.snapshot {
        if !plan {
            s.writing(dir, true)?;
        }
        if base_outside_head(s, base)? {
            return Err(base_not_in_head(dir, None, None, base, &head.snapshot));
        }
    }
    let quiet = places::quiet(s, dir, base, VOL, hash)?.is_some();
    if !plan {
        still_there(s.c, here, "", None, "compared")?;
    }
    places::still(dir)?;
    if quiet && base == head.snapshot && !places::lacking(dir) {
        // (so a disk that has all of HEAD's files is known from here on)
        if !plan {
            files_on_disk_for(s.c, here, base)?;
            if !record_pushed(s.c, here, "", FolderState { base: base.to_string(), ..Default::default() }, out)? {
                return Ok(Ok(()));
            }
        }
        out.say(format!("up to date with HEAD {} (generation {})", short(&head.snapshot), head.generation));
        return Ok(Ok(()));
    }
    if quiet && places::all_in(s, dir, &head.snapshot)? {
        out.say(format!("no local changes: pulling HEAD {} (generation {})", short(&head.snapshot), head.generation));
        pull_fresh(s, None, Some(dir), true, plan, None, None, Some(here).filter(|_| !plan), true, out)?;
        return Ok(Ok(()));
    }
    out.say(format!("merging with HEAD {} (generation {})", short(&head.snapshot), head.generation));
    Ok(match merge_into_head(s, dir, Some(here).filter(|_| !plan), plan, hash, true, out)? {
        Ok(()) => Ok(()),
        Err(MergeStop::Conflicts(m)) => Err(Both(None, m)),
        Err(MergeStop::Stale(Stale(why, m))) => Err(Both(Some(why), m)),
    })
}

/// When the snapshot of the HEAD that the command began from is gone: the HEAD that is there by now, or a HEAD problem (another version
/// may be there, and the old one's snapshot removed since). HEAD is read again only then, so a command whose version is there makes one
/// request here; and one that couldn't read HEAD doesn't try again.
fn head_replaced(s: &Session) -> Result<Option<Head>> {
    let Ok(HeadRef { head: Some(h), .. }) = s.head() else { return Ok(None) };
    if !matches!(repair::snapshot_exists(s, &h.snapshot), Ok(false)) {
        return Ok(None);
    }
    let now = read_head_inner(&s.op).ok().and_then(|n| n.head).filter(|n| n.snapshot != h.snapshot);
    match now {
        Some(n) if repair::snapshot_exists(s, &n.snapshot).unwrap_or(true) => Ok(Some(n)),
        now => Err(absent_snapshot(now.as_ref().unwrap_or(h)).into()),
    }
}

/// (Ok(false): the folder can't be compared with HEAD as it stands (see `sparse_status`): exit 4)
fn status(s: &Session, dir: Option<&Path>, hash: bool, out: &mut Out) -> Result<bool> {
    let mut h = s.head()?.head.clone();
    // (HEAD alone: it reads no snapshot, so it looks whether the one that HEAD names is there. This is how HEAD is looked at)
    let mut problem = None;
    if dir.is_none() {
        test_pause("SBCLOUD_TEST_PAUSE_STATUS");
        match head_replaced(s) {
            Ok(Some(now)) => h = Some(now),
            Ok(None) => {}
            Err(e) => problem = Some(e),
        }
    }
    out.say(match &h {
        Some(h) => format!("volume {:?}  HEAD {} (generation {}, {}, t={})", s.c.name, short(&h.snapshot), h.generation, h.host, h.time),
        None => format!("volume {:?}  HEAD none", s.c.name),
    });
    out.put("head", &h);
    if let Some(e) = problem {
        return Err(e);
    }
    if let Some(d) = dir {
        let d = std::fs::canonicalize(d).at("can't look at", d)?;
        settle(s, &d, false, false, true)?;
        if let Some(mark) = mark_of(s.c, &d) {
            let restarted = mark.restarted(&d);
            out.say(format!("folder {}  can't be synced any more: an earlier command wrote into it, and its disk didn't say that it has all of that{}", d.display(),
                if restarted { ". The machine was started anew since, or its disk mounted anew, or that can't be told: files there can be old, empty or gone" } else { "" }));
            out.put("not_on_disk", serde_json::json!({"restarted_since_mark": restarted}));
        }
        if let Some((prefix, pb)) = sparse_of(s, &d)? {
            return sparse_status(s, &d, &prefix, &pb, hash, out);
        }
        whole_folder(s.c, &d)?;
        places::say(&d, places::KEPT, out);
        let base = base_of(s.c, &d);
        let moved = h.as_ref().map(|h| Some(&h.snapshot) != base.as_ref()).unwrap_or(false);
        out.say(format!("folder {}  base {}{}", d.display(), base.as_deref().map(short).unwrap_or("never synced"),
            if moved { "  (HEAD has moved)" } else { "" }));
        if let Some(h) = &h {
            let dry = backup(s, &d, Some(&h.snapshot), true, hash)?;
            let del = if places::bad(&d).is_empty() { deleted_since(s, &h.snapshot, &dry)? } else { places::ours(&d, local_changes(s, &d, &h.snapshot)?).iter().any(|c| c.0 == '-') };
            out.say(format!("vs HEAD: {}{}", plan_line(&dry), if del { "; some files deleted" } else { "" }));
            out.put("vs_head", &dry.summary);
            out.put("deleted", del);
        }
        // (which files: the folder against what it last matched (its base), so the list is what a push would send;
        //  what others changed since is `sb-cloud diff`)
        if let Some(b) = base.as_deref().or(h.as_ref().map(|h| h.snapshot.as_str())) {
            let changes = places::ours(&d, local_changes(s, &d, b)?);
            let shown = 200;
            if !changes.is_empty() {
                out.say(format!("local changes since {} ({}):", short(b), changes.len()));
            }
            for (k, p) in changes.iter().take(shown) {
                out.say(format!("  {k} /{p}"));
            }
            if changes.len() > shown {
                out.say(format!("  ... and {} more (--json lists all)", changes.len() - shown));
            }
            out.put("local_changes", changes.iter().map(|(k, p)| serde_json::json!({"kind": k, "path": format!("/{p}")})).collect::<Vec<_>>());
        }
        out.put("base", &base);
    }
    Ok(true)
}

/// Whether a file or folder in `dir` has other permission bits than in snapshot `snap` (a chmod changes neither size,
/// content nor mtime, and a pulled folder's files are matched without their ctime: the backup comparison can't see it).
fn mode_changed(s: &Session, dir: &Path, snap: &str) -> Result<bool> {
    with_trees!(s, r => mode_changed_in(r, dir, snap))
}

fn mode_changed_in<S: rustic_core::IndexedTree>(repo: &Repository<S>, dir: &Path, snap: &str) -> Result<bool> {
    mode_changed_at(repo, dir, snap, VOL)
}

#[cfg(unix)]
fn mode_changed_at<S: rustic_core::IndexedTree>(repo: &Repository<S>, dir: &Path, snap: &str, root: &str) -> Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    let sn = snapshot(repo, snap)?;
    let Some(node) = node_at(repo, &sn, root)? else { return Ok(false) }; // (nothing there to compare)
    let at = inside(dir).at("can't read", dir)?;
    let mut o = LsOptions::default();
    o.recursive = true;
    for item in repo.ls(&node, &o).map_err(|e| said!(e, "{e}"))? {
        let (p, n) = item.map_err(|e| said!(e, "{e}"))?;
        let (Some(mode), false) = (n.meta.mode, matches!(n.node_type, rustic_core::repofile::NodeType::Symlink { .. })) else { continue };
        let Ok(md) = std::fs::symlink_metadata(at.join(&p)) else { continue }; // (gone: the comparison's business)
        if md.file_type().is_symlink() {
            continue;
        }
        if md.permissions().mode() & 0o7777 != recorded_mode_bits(mode) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Whether folder `dir` is proven unchanged since snapshot `base` without a backup: one single-threaded walk
/// beside a stream of the base's listing (git status's way; a dry-run backup of 100k files spends seconds handing
/// files between threads). Proven only when
/// - every base entry exists locally under its exact name (one of its directory's entries, not merely a name that
///   resolves) with the same type and mode; a file or symlink with the same mtime, a file the same size, and a
///   symlink the same target bytes;
/// - every file is vouched for: its record in the folder's local index vouches for its stat and the base node's
///   content (`Rec::vouches`, racy window included), or the base node's own inode and ctime (the folder pushed it)
///   equal its stat, with the same size and mtime, both before the base backup's start less the racy window;
/// - every local directory has exactly as many entries as the base's (nothing added).
///
/// Anything else (no index, an unknown kind of file, a read error) answers false, and the caller runs the backup.
#[cfg(unix)]
fn proven_unchanged<S: rustic_core::IndexedTree>(s: &Session, repo: &Repository<S>, dir: &Path, base: &str) -> Result<bool> {
    use std::os::unix::fs::PermissionsExt;
    use rustic_core::repofile::NodeType;
    let Ok(sn) = snapshot(repo, base) else { return Ok(false) };
    let Ok(root) = repo.node_from_snapshot_and_path(&sn, VOL) else { return Ok(false) };
    // (the racy rule, as for pulls: a record vouches only for times older than its proof by the racy window, and the
    //  base's own nodes only for times before its backup started, less the window; never without a backup summary)
    let own_before = racy_before(&sn);
    let state_dir = state_path(s.c).parent().map(Path::to_path_buf).unwrap_or_default();
    let ix = index::Index::open(&index::path_for(&state_dir, &s.c.name, dir)).ok();
    // (a directory's entries by their exact names: a base name must be one of them, not merely resolve, which on a
    //  case-folding filesystem it does after a case-only rename; any error reading the directory proves nothing)
    let names = |p: &Path| -> Option<std::collections::HashSet<std::ffi::OsString>> {
        std::fs::read_dir(p).ok()?.map(|e| e.ok().map(|e| e.file_name())).collect()
    };
    // (directories open on the walk: path, its local entries, entries seen in the base)
    let Ok(at) = inside(dir) else { return Ok(false) };
    let Some(n0) = names(&at) else { return Ok(false) };
    let mut open: Vec<(PathBuf, std::collections::HashSet<std::ffi::OsString>, usize)> = vec![(PathBuf::new(), n0, 0)];
    let mut o = LsOptions::default();
    o.recursive = true;
    for item in repo.ls(&root, &o).map_err(|e| said!(e, "{e}"))? {
        let Ok((p, n)) = item else { return Ok(false) };
        let parent = p.parent().map(Path::to_path_buf).unwrap_or_default();
        while open.last().is_some_and(|(d, _, _)| *d != parent) {
            let (_, local, seen) = open.pop().unwrap_or_default();
            if local.len() != seen {
                return Ok(false);
            }
        }
        let Some(top) = open.last_mut() else { return Ok(false) };
        if !p.file_name().is_some_and(|f| top.1.contains(f)) {
            return Ok(false);
        }
        top.2 += 1;
        let local = at.join(&p);
        let Ok(md) = std::fs::symlink_metadata(&local) else { return Ok(false) };
        let mode_ok = n.meta.mode.is_none_or(|m| md.permissions().mode() & 0o7777 == recorded_mode_bits(m));
        // (a file's or symlink's own mtime is part of what a push records: a change to it alone is a change)
        let mtime_ok = md.modified().ok().and_then(|t| jiff::Timestamp::try_from(t).ok()) == n.meta.mtime;
        match &n.node_type {
            NodeType::Dir => {
                let Some(k) = names(&local).filter(|_| md.is_dir() && mode_ok) else { return Ok(false) };
                open.push((p, k, 0));
            }
            NodeType::File => {
                if !md.is_file() || !mode_ok || !mtime_ok || md.len() != n.meta.size {
                    return Ok(false);
                }
                let rec = index::Rec::of(&md, &n);
                let record = ix.as_ref().and_then(|ix| ix.get(&p).ok().flatten());
                let own_ids = own_ids(&n, &md) && md.len() == n.meta.size
                    && md.modified().ok().and_then(|t| jiff::Timestamp::try_from(t).ok()) == n.meta.mtime;
                if !file_unchanged(record.as_ref(), &rec, own_ids, own_before) {
                    return Ok(false);
                }
            }
            NodeType::Symlink { .. } => {
                // (the target's exact bytes: as paths, `x` and `x/` compare equal)
                let same = std::fs::read_link(&local).ok().is_some_and(|t| t.as_os_str() == n.node_type.to_link().as_os_str());
                if !md.file_type().is_symlink() || !same || !mtime_ok {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(open.into_iter().all(|(_, local, seen)| local.len() == seen))
}

/// The no-op shortcut's decision for one file whose current stat is `now`: its index record vouches for it (the
/// same stat and content, older than the record's proof by the racy window), or `own_ids` (its inode and ctime are
/// the base node's, with the same size and mtime) with both times before the base backup's racy bound.
fn file_unchanged(record: Option<&index::Rec>, now: &index::Rec, own_ids: bool, own_before: Option<i64>) -> bool {
    record.is_some_and(|r| r.vouches(now)) || (own_ids && before_racy(now.ctime_ns, now.mtime_ns, own_before))
}

#[cfg(not(unix))]
fn proven_unchanged<S: rustic_core::IndexedTree>(_s: &Session, _repo: &Repository<S>, _dir: &Path, _base: &str) -> Result<bool> {
    Ok(false)
}

/// Whether folder `dir` has no local changes since `base`: proven by the stat walk when it can be, else by a
/// dry-run backup (new or changed files), the deletion check and the permission check.
fn unchanged_since(s: &Session, dir: &Path, base: &str, hash: bool, out: &mut Out) -> Result<bool> {
    // (the shortcut is opt-in with --fast-sync until it checks devices and the index's blobs (#736); by default every
    //  sync runs the backup. Fast pulls, on by default, don't turn it on)
    let fast = FAST_SYNC.load(std::sync::atomic::Ordering::Relaxed);
    if fast && !hash && with_trees!(s, r => proven_unchanged(s, r, dir, base))? {
        trace("sync: proven unchanged by the stat walk (no backup)");
        out.put("proven_unchanged", true);
        return Ok(true);
    }
    out.put("proven_unchanged", false);
    let dry = backup(s, dir, Some(base), true, hash)?;
    Ok(changes(&dry) == 0 && !deleted_since(s, base, &dry)? && !mode_changed(s, dir, base)? && !paths_differ(s, dir, base, VOL)?)
}

#[cfg(not(unix))]
fn mode_changed_at<S: rustic_core::IndexedTree>(_repo: &Repository<S>, _dir: &Path, _snap: &str, _root: &str) -> Result<bool> {
    Ok(false)
}

/// Whether the folder's entries (every path, with its kind: directory, symlink or other) differ from those of snapshot
/// `snap`'s tree at volume path `root`. A dry backup's counts miss some changes: a new empty directory, a deleted
/// directory or symlink. Contents and modes are compared elsewhere.
fn paths_differ(s: &Session, dir: &Path, snap: &str, root: &str) -> Result<bool> {
    with_trees!(s, repo => paths_differ_in(repo, dir, snap, root))
}

/// `paths_differ` with the repository already open.
fn paths_differ_in<S: rustic_core::IndexedTree>(repo: &Repository<S>, dir: &Path, snap: &str, root: &str) -> Result<bool> {
    let kind = |is_dir: bool, is_link: bool| if is_dir { 'd' } else if is_link { 'l' } else { 'f' };
    let mut remote = std::collections::BTreeSet::new();
    let sn = snapshot(repo, snap)?;
    if let Some(node) = node_at(repo, &sn, root)? {
        let mut o = LsOptions::default();
        o.recursive = true;
        for item in repo.ls(&node, &o).map_err(|e| said!(e, "{e}"))? {
            let (p, n) = item.map_err(|e| said!(e, "{e}"))?;
            let _ = remote.insert((p.to_string_lossy().to_string(), kind(n.is_dir(), n.is_symlink())));
        }
    }
    let mut local = std::collections::BTreeSet::new();
    let at = inside(dir).at("can't read", dir)?;
    let mut stack = vec![at.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).at("can't read", &d)? {
            let e = e.at("can't read", &d)?;
            let md = std::fs::symlink_metadata(e.path()).at("can't look at", &e.path())?;
            let rel = e.path().strip_prefix(&*at).unwrap().to_string_lossy().to_string();
            let _ = local.insert((rel, kind(md.is_dir(), md.file_type().is_symlink())));
            if md.is_dir() {
                stack.push(e.path());
            }
        }
    }
    Ok(remote != local)
}

/// The folder's files against snapshot `snap`, by size and mtime (restic's comparison, without hashing):
/// `+` new, `M` size or mtime differs, `-` gone.  Directories aren't listed, only files and symlinks.
fn local_changes(s: &Session, dir: &Path, snap: &str) -> Result<Vec<(char, String)>> {
    local_changes_at(s, dir, snap, VOL)
}

/// `local_changes` against the snapshot's tree at volume path `root` (paths relative to it).
fn local_changes_at(s: &Session, dir: &Path, snap: &str, root: &str) -> Result<Vec<(char, String)>> {
    with_trees!(s, repo => {
    let sn = snapshot(repo, snap)?;
    let node = node_at(repo, &sn, root)?;
    let mut o = LsOptions::default();
    o.recursive = true;
    let mut remote: BTreeMap<String, (u64, Option<jiff::Timestamp>)> = BTreeMap::new();
    if let Some(node) = &node {
        for item in repo.ls(node, &o).map_err(|e| said!(e, "{e}"))? {
            let (p, n) = item.map_err(|e| said!(e, "{e}"))?;
            if !n.is_dir() {
                remote.insert(p.to_string_lossy().to_string(), (n.meta.size, n.meta.mtime));
            }
        }
    }
    let mut local: BTreeMap<String, (u64, Option<jiff::Timestamp>)> = BTreeMap::new();
    let at = inside(dir).at("can't read", dir)?;
    let mut stack = vec![at.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).at("can't read", &d)? {
            let e = e.at("can't read", &d)?;
            let md = std::fs::symlink_metadata(e.path()).at("can't look at", &e.path())?;
            if md.is_dir() {
                stack.push(e.path());
                continue;
            }
            let rel = e.path().strip_prefix(&*at).unwrap().to_string_lossy().to_string();
            let mt = md.modified().ok().and_then(|t| jiff::Timestamp::try_from(t).ok());
            local.insert(rel, (md.len(), mt));
        }
    }
    let mut out = vec![];
    for (p, (sz, mt)) in &local {
        match remote.get(p) {
            None => out.push(('+', p.clone())),
            Some((rsz, rmt)) if rsz != sz || rmt != mt => out.push(('M', p.clone())),
            _ => {}
        }
    }
    for p in remote.keys() {
        if !local.contains_key(p) {
            out.push(('-', p.clone()));
        }
    }
    out.sort_by(|a, b| a.1.cmp(&b.1));
    Ok(out)
    })
}

/// The next older snapshot of HEAD's visible history after `cur`, and whether history between the two was removed:
/// parents are followed while they exist and aren't forgotten; at a forgotten or missing parent, the walk goes on at
/// the next kept snapshot forget recorded, or stops ("history before this point was removed").
fn history_step<S: rustic_core::Open>(s: &Session, repo: &Repository<S>, cur: &SnapshotFile) -> Result<(Option<SnapshotFile>, bool)> {
    let f = s.forgotten()?;
    let ids = f.ids();
    let mut found: BTreeMap<String, SnapshotFile> = BTreeMap::new();
    let parent = cur.parent.map(|p| p.to_hex().to_string());
    let (next, gap) = retention::next_in_history(&cur.id.to_hex(), parent.as_deref(), &ids, &f.chain, &mut |id| {
        if !s.stored()?.contains(id) {
            return Ok(false);
        }
        found.insert(id.to_string(), snapshot(repo, id)?);
        Ok(true)
    })?;
    Ok((next.map(|n| found.remove(&n).expect("read by the walk")), gap))
}

const HISTORY_REMOVED: &str = "(history before this point was removed)";

/// A file's history: walking HEAD's parents, the versions where PATH's content (or existence) changed.
fn file_log(s: &Session, path: &str, n: usize, out: &mut Out) -> Result<()> {
    let h = s.head()?.head.clone().ok_or_else(|| anyhow!("nothing pushed yet"))?;
    with_trees!(s, repo => {
    let rel = norm_rel(path)?;
    let rel = rel.as_str();
    let content = |snap: &SnapshotFile| -> Result<Option<(Option<Vec<String>>, u64)>> {
        Ok(node_at(repo, snap, &format!("{VOL}/{rel}"))?.map(|n| {
            (n.content.as_ref().map(|c| c.iter().map(|i| i.to_hex().to_string()).collect()), n.meta.size)
        }))
    };
    let mut cur = snapshot(repo, &h.snapshot)?;
    let mut rows = vec![];
    let mut walked = 0;
    loop {
        let here = content(&cur)?;
        // (the next older visible version: across removed history, the change is against the next kept version)
        let (parent, gap) = history_step(s, repo, &cur)?;
        let before = match &parent { Some(p) => content(p)?, None => None };
        if here.as_ref().map(|x| &x.0) != before.as_ref().map(|x| &x.0) || (parent.is_none() && here.is_some()) {
            let what = match (&before, &here) {
                (None, Some((_, sz))) if gap => format!("present ({})", human(*sz)),
                (None, Some((_, sz))) => format!("added ({})", human(*sz)),
                (Some(_), None) => "deleted".to_string(),
                (Some(_), Some((_, sz))) => format!("changed ({})", human(*sz)),
                (None, None) => "-".to_string(),
            };
            let id = cur.id.to_hex().to_string();
            out.say(format!("{}  {}  {what}", short(&id), cur.time.strftime("%Y-%m-%d %H:%M:%S")));
            let mut row = serde_json::json!({"snapshot": id, "time": cur.time.to_string(), "change": what});
            if gap { row["history_removed_before"] = true.into(); }
            rows.push(row);
            if rows.len() >= n { break; }
        }
        if gap { out.say(format!("  {HISTORY_REMOVED}")); }
        walked += 1;
        match parent {
            Some(p) if walked < 10_000 => cur = p,
            _ => break,
        }
    }
    if rows.is_empty() { out.say(format!("/{rel}: no versions in HEAD's history")); }
    out.put("versions", rows);
    Ok(())
    })
}

/// A version in `log`: its line, and its object in --json.
fn log_row(sn: &SnapshotFile) -> (String, serde_json::Value) {
    let id = sn.id.to_hex().to_string();
    let kind = ["rm", "restore", "keep-both", "merge"].into_iter().find(|t| sn.tags.contains(t)).unwrap_or("push");
    let what = match &sn.summary {
        Some(m) => format!("{} files  +{}", m.total_files_processed, human(m.data_added)),
        None => "(tree edit: no data read or uploaded)".into(),
    };
    (format!("{}  {}  {:<9} {}", short(&id), sn.time.strftime("%Y-%m-%d %H:%M:%S"), kind, what),
        serde_json::json!({"snapshot": id, "time": sn.time.to_string(), "kind": kind,
            "files": sn.summary.as_ref().map(|m| m.total_files_processed), "added": sn.summary.as_ref().map(|m| m.data_added)}))
}

fn log(s: &Session, n: usize, out: &mut Out) -> Result<()> {
    let h = s.head()?.head.clone().ok_or_else(|| anyhow!("nothing pushed yet"))?;
    with_trees!(s, repo => {
    let mut cur = Some(snapshot(repo, &h.snapshot)?);
    let mut rows = vec![];
    while let Some(sn) = cur.take() {
        if rows.len() >= n {
            break;
        }
        let (line, mut row) = log_row(&sn);
        out.say(format!("{line}{}", if rows.is_empty() { "  [HEAD]" } else { "" }));
        // (the walk stops cleanly at removed history, or goes on at the next kept version)
        let (next, gap) = history_step(s, repo, &sn)?;
        if gap {
            row["history_removed_before"] = true.into();
            out.say(format!("  {HISTORY_REMOVED}"));
        }
        rows.push(row);
        cur = next;
    }
    out.put("log", rows);
    Ok(())
    })
}

/// Every version that is stored and wasn't removed from history, newest first, and how it stands to HEAD: what a person looks at when
/// HEAD's history may have been cut off (`history-orphaned`).
fn log_all(s: &Session, n: usize, out: &mut Out) -> Result<()> {
    let h = s.head()?.head.clone().ok_or_else(|| anyhow!("nothing pushed yet"))?;
    let gone = s.forgotten()?.ids();
    with_trees!(s, repo => {
    // (all of them at once, not one after the other along HEAD's history: that can be thousands of requests)
    let mut all = repo.get_all_snapshots().map_err(|e| said!(e, "not every stored version could be read: {e}"))?;
    let parents: BTreeMap<String, Option<String>> = all.iter().map(|x| (x.id.to_hex().to_string(), x.parent.map(|p| p.to_hex().to_string()))).collect();
    if !parents.contains_key(&h.snapshot) {
        // (it says why)
        snapshot(repo, &h.snapshot)?;
        bail!("HEAD names version {}, which wasn't there when the stored ones were read: run this again", h.snapshot);
    }
    let mut history = std::collections::BTreeSet::new();
    let mut cur = Some(h.snapshot.clone());
    while let Some(id) = cur.take().filter(|id| history.insert(id.clone())) {
        cur = retention::next_in_history(&id, parents[&id].as_deref(), &gone, &s.forgotten()?.chain, &mut |p| Ok(parents.contains_key(p)))?.0;
    }
    let stored = all.len();
    all.retain(|sn| !gone.contains(&sn.id.to_hex().to_string()));
    let removed = stored - all.len();
    all.sort_by(|a, b| b.time.timestamp().cmp(&a.time.timestamp()));
    let (total, mut rows) = (all.len(), vec![]);
    for sn in all.iter().take(n) {
        let (line, mut row) = log_row(sn);
        let id = sn.id.to_hex().to_string();
        let place = if id == h.snapshot { "head" } else if history.contains(&id) { "history" } else if incomplete(sn) { "incomplete" } else { "beside" };
        let parent = sn.parent.map(|p| p.to_hex().to_string());
        out.say(format!("{line}{}{}", match place {
            "head" => "  [HEAD]",
            "history" => "",
            "incomplete" => "  [not in HEAD's history: a push that couldn't read everything]",
            _ => "  [not in HEAD's history]",
        }, if parent.is_none() { "  [no parent]" } else { "" }));
        row["place"] = place.into();
        row["parent"] = parent.into();
        rows.push(row);
    }
    if total > n {
        out.say(format!("... and {} older", total - n));
    }
    if removed > 0 {
        out.say(format!("({removed} more were removed from history, and their files aren't deleted yet)"));
    }
    out.put("log", rows);
    out.put("stored", total);
    out.put("removed", removed);
    Ok(())
    })
}

fn ls(s: &Session, path: Option<&str>, recursive: bool, rev: Option<&str>, out: &mut Out) -> Result<()> {
    let mut h = s.head()?.head.clone().ok_or_else(|| anyhow!("nothing pushed yet"))?;
    if let Some(r) = rev { h.snapshot = resolve_rev(s, r)?; }
    with_trees!(s, repo => {
    let snap = snapshot(repo, &h.snapshot)?;
    let rel = norm_rel(path.unwrap_or(""))?;
    let node = repo.node_from_snapshot_and_path(&snap, format!("{VOL}/{rel}").trim_end_matches('/'))
        .map_err(|e| said!(e, "no /{rel} in HEAD: {e}"))?;
    let mut o = LsOptions::default();
    o.recursive = recursive;
    let items = repo.ls(&node, &o).map_err(|e| said!(e, "{e}"))?.map(|i| i.map_err(|e| said!(e, "{e}")));
    out.stream(
        "items",
        items,
        |(p, n)| format!("{}{}", p.to_string_lossy(), if n.is_dir() { "/" } else { "" }),
        |(p, n)| serde_json::json!({"path": p.to_string_lossy(), "dir": n.is_dir(), "size": n.meta.size}),
    )?;
    Ok(())
    })
}

fn cat(s: &Session, path: &str, range: Option<&str>, rev: Option<&str>) -> Result<()> {
    let mut h = s.head()?.head.clone().ok_or_else(|| anyhow!("nothing pushed yet"))?;
    if let Some(r) = rev { h.snapshot = resolve_rev(s, r)?; }
    let repo = s.repo()?;
    let snap = snapshot(repo, &h.snapshot)?;
    let rel = norm_rel(path)?;
    if rel.is_empty() { bail!("cat needs a file path"); }
    let node = repo.node_from_snapshot_and_path(&snap, &format!("{VOL}/{rel}"))
        .map_err(|e| said!(e, "no /{rel} in HEAD: {e}"))?;
    let size = node.meta.size as usize;
    let (lo, hi) = match range {
        Some(r) => {
            let (a, b) = r.split_once(':').ok_or_else(|| anyhow!("--range is a:b"))?;
            let a: usize = if a.is_empty() { 0 } else { a.parse()? };
            let b: usize = if b.is_empty() { size } else { b.parse::<usize>()?.min(size) };
            (a.min(b), b)
        }
        None => (0, size),
    };
    let f = repo.open_file(&node).map_err(|e| said!(e, "{e}"))?;
    // (only the chunks under [lo, hi) are fetched: a range read, not the whole file)
    if hi > lo {
        let bytes = repo.read_file_at(&f, lo, hi - lo).map_err(|e| said!(e, "{e}"))?;
        std::io::stdout().write_all(&bytes)?; // scrub-gate: cat-bytes
    }
    Ok(())
}

/// Whether HEAD `h` has no usable index list: the field missing (an older client's; `index_missing`, told apart from
/// an empty list when read), or an empty list. Every HEAD names a snapshot, whose root tree at least is in an index
/// file, so an empty list is damage or a write around the rules. Either way, writers, forget, prune and squash refuse
/// it (reads list for the first, see nothing for the second), and only the migration or repair-head rebuild it.
pub(crate) fn legacy_head(h: &Head) -> bool {
    h.index_missing || h.index.is_empty()
}

/// The index list a new HEAD names: `head`'s (the HEAD it is a child of; none for a first HEAD), plus the index files
/// this command wrote or adopted from an unfinished push of the folder (`resume`) that are still listed. Never the
/// listing itself, which may still show files a prune has retired and is about to delete, or another writer's.
fn publish_index_list(head: Option<&Head>, listed: &[String]) -> Vec<String> {
    publish_list(head.map(|h| h.index.as_slice()).unwrap_or(&[]), &usable_written(), listed)
}

/// HEAD's new list: the base HEAD's, plus each of `usable` (the backup's own index files, and the repair's ones the
/// load used; never a rejected one) still listed. A first HEAD (none before, no snapshots): only this command's own; a
/// parent with no list never gets here, a writer refuses it first.
fn publish_list(base: &[String], usable: &std::collections::BTreeSet<String>, listed: &[String]) -> Vec<String> {
    let mut v = base.to_vec();
    for w in usable {
        if listed.contains(w) && !v.contains(w) {
            v.push(w.clone());
        }
    }
    v
}

/// The index files now (one listing, on writes only).
fn repo_index_ids(s: &Session) -> Result<Vec<String>> {
    let ids = with_files!(s, r => r.list_index_ids()).map_err(|e| said!(e, "list index: {e}"))?;
    if s.uncached.get().is_none() {
        s.c.save_index_cache(&ids);
    }
    Ok(ids)
}

// ---------- step 2: tree edits (no data re-read, every blob reused) ----------

/// Changes the volume's `LAST_EDIT` to what `change` makes of it (null when it is missing; [`repair::mark_damaged`]
/// when it is damaged; None: leave it).
pub(crate) fn edit_record(op: &opendal::Operator, change: impl Fn(&serde_json::Value) -> Option<serde_json::Value>) -> Result<()> {
    let read = || rt().block_on(async {
        let etag = match op.stat("LAST_EDIT").await {
            Ok(m) => m.etag().map(str::to_string),
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => return Ok((serde_json::Value::Null, None)),
            Err(e) => return Err(e),
        };
        let read = op.read_with("LAST_EDIT");
        let b = match &etag { Some(e) => read.if_match(e).await, None => read.await }?;
        Ok((repair::mark_damaged(&b.to_vec()), etag))
    });
    let mut last = anyhow!("it kept changing");
    for n in 0..5 {
        if n > 0 {
            std::thread::sleep(std::time::Duration::from_millis(100 * n));
        }
        // (an error can be another command's write between the two requests: read again, never written over)
        let done = read().map_err(anyhow::Error::from).and_then(|(old, etag)| match change(&old) {
            Some(new) => cas_obj(op, "LAST_EDIT", &new, etag.as_deref()),
            None => Ok(true),
        });
        match done {
            Ok(true) => return Ok(()),
            Ok(false) => {}
            Err(e) if e.is::<Refused>() => return Err(e),
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Records in the volume's `LAST_EDIT` that HEAD was moved to `new` by something that leaves no folder's record there (rm,
/// restore, repair-head), or before one does (a merge): `repair-head` goes by it (#1272). Written after HEAD moved, and
/// never over the record of a later move. `passed_over`: what `repair-head` left aside when it moved HEAD (None: not a repair).
pub(crate) fn record_edit(op: &opendal::Operator, new: &Head, passed_over: Option<Vec<String>>) -> Result<()> {
    #[cfg(feature = "test-index-hooks")]
    test_pause("SBCLOUD_TEST_PAUSE_BEFORE_RECORD");
    edit_record(op, |old| {
        // (nor over a damaged one that has a later generation anywhere: repair-head asks about it)
        if match repair::Edit::of(old) {
            Some(_) => old["generation"].as_u64().is_some_and(|g| g >= new.generation),
            None => repair::readable_generation(old.to_string().as_bytes()).is_some_and(|g| g > new.generation),
        } {
            return None;
        }
        // (what earlier repairs left aside, and a later one that is about to move HEAD, stay)
        let next: Vec<_> = old["next"].as_array().into_iter().flatten().filter(|n| repair::named(n).is_some_and(|(_, g)| g > new.generation)).collect();
        Some(serde_json::json!({
            "snapshot": new.snapshot, "generation": new.generation, "host": new.host, "time": new.time, "repair": passed_over.is_some(),
            "passed_over": passed_over.clone().unwrap_or_else(|| repair::strings(&old["passed_over"])), "next": next,
        }))
    })
}

/// Says that the record ([`record_edit`]) wasn't written.
pub(crate) fn unrecorded(e: &anyhow::Error, out: &mut Out) {
    out.say(format!("(HEAD moved, but the record that says so to repair-head couldn't be written: {})", redact::scrub(&format!("{e:#}"))));
    out.put("unrecorded", true);
}

/// A new snapshot of `tree`, child of HEAD (its metadata copied, the summary dropped), committed by CAS. `of`: the folder it is of, and
/// that one's record once HEAD has the snapshot of the given id (see [`Publishing`]).
fn commit_tree<S: rustic_core::IndexedTree>(s: &Session, repo: &Repository<S>, tree: rustic_core::TreeId, tag: &str, of: Option<(&MadeDir, &dyn Fn(&str) -> FolderState)>, out: &mut Out) -> Result<Result<Head, Stale>> {
    let h = s.head()?;
    let head = h.head.clone().ok_or_else(|| anyhow!("nothing pushed yet"))?;
    let mut snap = snapshot(repo, &head.snapshot)?;
    // (a commit on HEAD's tree (rm, restore, a sub-path push, a merge) would carry a failed push's missing files over
    //  as deleted, and drop the summary that marks them: refused, #1094)
    refuse_incomplete(s, &snap)?;
    snap.tree = tree;
    snap.parent = Some(head.snapshot.parse().map_err(|e| anyhow!("HEAD's snapshot id: {e:?}"))?);
    snap.time = jiff::Zoned::now();
    snap.tags = Default::default(); // (not the parent's own kind tag)
    snap.tags.add("sbcloud".to_string());
    snap.tags.add(tag.to_string());
    snap.summary = None;
    let id = repo.save_snapshot(&snap).map_err(|e| said!(e, "save snapshot: {e}"))?.to_hex().to_string();
    if tag == "push-subtree" {
        // (as in `push_read`)
        test_pause("SBCLOUD_TEST_PAUSE_BEFORE_HEAD");
    }
    let index = publish_index_list(h.head.as_ref(), &repo_index_ids(s)?);
    let new = Head { snapshot: id.clone(), generation: head.generation + 1, host: host(), time: now(), index, index_missing: false, last_save: None };
    let noted = of.map(|(here, then)| note_publishing(s.c, here, Some(&head.snapshot), &new, then(&id)).map(|noted| (here, noted))).transpose()?;
    let published = publish_head(s, new, h, out)?;
    if let Some((here, noted)) = &noted {
        match &published {
            Published::Head(new) => head_moved(s.c, here, &new.snapshot),
            _ => noted.undo(s.c, here),
        }
    }
    let new = match published {
        Published::Head(new) => new,
        Published::Lost => return Ok(Err(Stale(StaleReason::Moved, format!("someone pushed first; snapshot {} is stored but is not HEAD. Retry.", short(&id))))),
        Published::Refused(reason, why) => return Ok(Err(Stale(reason, format!("{why}: {}. Retry.", not_head(s, &id))))),
    };
    // (a sub-path push records its folder's base next)
    if tag != "push-subtree" {
        if let Err(e) = record_edit(&s.op, &new, None) {
            unrecorded(&e, out);
        }
    }
    out.say(format!("HEAD {} -> {} (generation {})", short(&head.snapshot), short(&id), new.generation));
    out.put("head", &new);
    Ok(Ok(new))
}

#[derive(Serialize, Deserialize, Clone)]
struct TrashEntry {
    path: String,
    snapshot: String,
    time: u64,
    host: String,
}

/// The folder's walk is at its end. (Each name where [`test_pause`] is called: a release build keeps one that is chosen before)
fn walk_ended(plan: bool) {
    if plan {
        test_pause("SBCLOUD_TEST_PAUSE_DRY_WALKED");
    } else {
        test_pause("SBCLOUD_TEST_PAUSE_WALKED");
    }
}

/// Tests only (tests/codex-final.sh; hooks build): with `NAME=<path>` set, write `<path>.ready` and wait (up to 120 s)
/// for `<path>.go`, so a test can act at exactly this point. Compiled out of a release build.
#[cfg(not(feature = "test-index-hooks"))]
fn test_pause(_: &str) {}
#[cfg(feature = "test-index-hooks")]
fn test_pause(name: &str) {
    let Some(p) = std::env::var_os(name) else { return };
    let p = PathBuf::from(p);
    let _ = std::fs::write(p.with_extension("ready"), b"");
    for _ in 0..1200 {
        if p.with_extension("go").exists() {
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
}

/// Tests only (tests/codex-final.sh): `SBCLOUD_TEST_TRASH=fail` makes every conditional write of the Trash lose,
/// `=corrupt` makes reading it fail as malformed JSON would.
#[cfg(feature = "test-index-hooks")]
fn trash_test(name: &str, what: &str) -> bool {
    name == "TRASH" && std::env::var("SBCLOUD_TEST_TRASH").is_ok_and(|v| v == what)
}
#[cfg(not(feature = "test-index-hooks"))]
fn trash_test(_: &str, _: &str) -> bool {
    false
}

fn read_obj<T: serde::de::DeserializeOwned + Default>(op: &opendal::Operator, name: &str) -> Result<(T, Option<String>)> {
    if trash_test(name, "corrupt") {
        bail!("{name}: malformed (a test hook)");
    }
    rt().block_on(async {
        match op.stat(name).await {
            Err(e) if e.kind() == opendal::ErrorKind::NotFound => Ok((T::default(), None)),
            Err(e) => Err(said!(e, "{name}: {e}")),
            Ok(m) => {
                let etag = m.etag().map(str::to_string);
                let r = match &etag { Some(e) => op.read_with(name).if_match(e).await, None => op.read(name).await };
                let buf = r.map_err(|e| said!(e, "{name}: {e}"))?;
                Ok((serde_json::from_slice(&buf.to_vec())?, etag))
            }
        }
    })
}

/// The storage doesn't allow the write (403): trying again doesn't help.
#[derive(Debug)]
pub(crate) struct Refused(String);

impl std::fmt::Display for Refused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Refused {}

fn cas_obj<T: Serialize>(op: &opendal::Operator, name: &str, v: &T, etag: Option<&str>) -> Result<bool> {
    writable()?;
    if trash_test(name, "fail") {
        return Ok(false);
    }
    // (as a storage that refuses this write)
    #[cfg(feature = "test-index-hooks")]
    if name == "LAST_EDIT" && etag.is_some() && std::env::var_os("SBCLOUD_TEST_RECORD_REFUSED").is_some() {
        return Err(Refused(format!("{name}: 403 (test)")).into());
    }
    let body = serde_json::to_vec(v)?;
    rt().block_on(async {
        let w = op.write_with(name, body);
        let r = match etag { Some(e) => w.if_match(e).await, None => w.if_not_exists(true).await };
        match r {
            Ok(_) => Ok(true),
            Err(e) if e.kind() == opendal::ErrorKind::ConditionNotMatch => Ok(false),
            Err(e) if e.kind() == opendal::ErrorKind::PermissionDenied => Err(Refused(format!("{name}: {e}")).into()),
            Err(e) => Err(said!(e, "{name}: {e}")),
        }
    })
}

fn node_size<S: rustic_core::IndexedTree>(repo: &Repository<S>, node: &rustic_core::repofile::Node) -> Result<u64> {
    if !node.is_dir() {
        return Ok(node.meta.size);
    }
    let mut o = LsOptions::default();
    o.recursive = true;
    let mut n = 0;
    for item in repo.ls(node, &o).map_err(|e| said!(e, "{e}"))? {
        let (_, nd) = item.map_err(|e| said!(e, "{e}"))?;
        if !nd.is_dir() { n += nd.meta.size; }
    }
    Ok(n)
}

fn rm(s: &Session, path: &str, plan: bool, out: &mut Out) -> Result<Result<(), Stale>> {
    writable()?;
    let rel = norm_rel(path)?;
    if rel.is_empty() { bail!("rm needs a path below the volume's root, not the root itself"); }
    let head = s.head()?.head.clone().ok_or_else(|| anyhow!("nothing pushed yet"))?;
    with_trees!(s, repo => {
    let snap = snapshot(repo, &head.snapshot)?;
    // (before the Trash is written: a failed push's snapshot as HEAD is a HEAD problem, #1094)
    refuse_incomplete(s, &snap)?;
    let node = node_at(repo, &snap, &format!("{VOL}/{rel}"))?.ok_or_else(|| anyhow!("no /{rel} in HEAD"))?;
    let size = node_size(repo, &node)?;
    out.say(format!("plan: move /{rel} ({}) to the Trash", human(size)));
    out.put("bytes", size);
    if plan { return Ok(Ok(())); }
    let edit = rustic_core::PathEdit { path: PathBuf::from(format!("{}/{rel}", &VOL[1..])), node: None };
    let tree = repo.edit_tree_paths(snap.tree, &[edit]).map_err(|e| said!(e, "{e}"))?;
    // (the Trash entry first, then HEAD: if the Trash can't be read or written, nothing is removed. If HEAD then
    //  doesn't move, the entry is taken out again; one left behind is harmless, since restore refuses a path HEAD has)
    let entry = TrashEntry { path: rel.clone(), snapshot: head.snapshot.clone(), time: now(), host: host() };
    trash_update(&s.op, |t| t.push(entry.clone()))?;
    let r = commit_tree(s, repo, tree, "rm", None, out)?;
    match &r {
        Ok(_) => out.say(format!("in the Trash: /{rel} ({})", cmd("restore", &path_word(&rel)))),
        Err(_) => {
            let _ = trash_update(&s.op, |t| t.retain(|e| !(e.path == entry.path && e.snapshot == entry.snapshot && e.time == entry.time)));
        }
    }
    Ok(r.map(|_| ()))
    })
}

/// Change the Trash list by CAS, retried on lost races; an unreadable list or five lost races is an error.
fn trash_update(op: &opendal::Operator, f: impl Fn(&mut Vec<TrashEntry>)) -> Result<()> {
    for _ in 0..5 {
        let (mut trash, etag): (Vec<TrashEntry>, _) = read_obj(op, "TRASH")?;
        f(&mut trash);
        if cas_obj(op, "TRASH", &trash, etag.as_deref())? {
            return Ok(());
        }
    }
    bail!("the Trash list kept changing under us (5 tries); nothing was removed")
}

fn restore(s: &Session, path: Option<&str>, plan: bool, out: &mut Out) -> Result<Result<(), Stale>> {
    if path.is_some() {
        writable()?;
    }
    let (mut trash, etag): (Vec<TrashEntry>, _) = read_obj(&s.op, "TRASH")?;
    let Some(path) = path else {
        for t in &trash { out.say(format!("/{}  (removed t={} from {} on {})", t.path, t.time, short(&t.snapshot), t.host)); }
        if trash.is_empty() { out.say("the Trash is empty"); }
        out.put("trash", &trash);
        return Ok(Ok(()));
    };
    let rel = norm_rel(path)?;
    if rel.is_empty() { bail!("restore needs a path below the volume's root"); }
    let i = trash.iter().rposition(|t| norm_rel(&t.path).is_ok_and(|p| p == rel)).ok_or_else(|| anyhow!("/{rel} is not in the Trash"))?;
    let entry = trash[i].clone();
    s.not_forgotten(&entry.snapshot)?;
    stored(s, &entry.snapshot)?;
    let head = s.head()?.head.clone().ok_or_else(|| anyhow!("nothing pushed yet"))?;
    // (planning reads trees only; putting the path back needs the full index: `edit_tree_paths` checks the restored
    //  files' blobs and lengths)
    if !plan { s.repo()?; }
    with_trees!(s, repo => {
    let hsnap = snapshot(repo, &head.snapshot)?;
    refuse_incomplete(s, &hsnap)?;
    if node_at(repo, &hsnap, &format!("{VOL}/{rel}"))?.is_some() {
        bail!("/{rel} exists in HEAD; move it aside first");
    }
    let from = snapshot(repo, &entry.snapshot)?;
    refuse_incomplete(s, &from)?;
    let node = repo.node_from_snapshot_and_path(&from, &format!("{VOL}/{rel}")).map_err(|e| said!(e, "{e}"))?;
    out.say(format!("plan: put /{rel} ({}) back from snapshot {}", human(node_size(repo, &node)?), short(&entry.snapshot)));
    if plan { return Ok(Ok(())); }
    let edit = rustic_core::PathEdit { path: PathBuf::from(format!("{}/{rel}", &VOL[1..])), node: Some(node) };
    let tree = repo.edit_tree_paths(hsnap.tree, &[edit]).map_err(|e| said!(e, "{e}"))?;
    let r = commit_tree(s, repo, tree, "restore", None, out)?;
    if r.is_ok() {
        trash.remove(i);
        let _ = cas_obj(&s.op, "TRASH", &trash, etag.as_deref())?;
    }
    Ok(r.map(|_| ()))
    })
}

/// push --keep-both: back up the folder with its base as parent (its own snapshot, not committed), merge that with
/// HEAD three-way against the base, commit the merge, and bring the folder up to the merged tree.
/// `require_clean` (sync): merge only if no path conflicts (checked by a dry run first); else stop with Both.
fn keep_both(s: &Session, dir: &Path, plan: bool, hash: bool, out: &mut Out) -> Result<Result<(), Stale>> {
    match merge_into_head(s, dir, None, plan, hash, false, out)? {
        Ok(()) => Ok(Ok(())),
        Err(MergeStop::Stale(stale)) => Ok(Err(stale)),
        // (only a sync stops on conflicts)
        Err(MergeStop::Conflicts(m)) => Ok(Err(Stale(StaleReason::Other, m))),
    }
}

enum MergeStop {
    Stale(Stale),
    Conflicts(String),
}

impl From<MergeStop> for String {
    fn from(stop: MergeStop) -> String {
        match stop { MergeStop::Stale(Stale(_, m)) | MergeStop::Conflicts(m) => m }
    }
}

fn merge_into_head(s: &Session, dir: &Path, seen: Option<&MadeDir>, plan: bool, hash: bool, require_clean: bool, out: &mut Out) -> Result<Result<(), MergeStop>> {
    places::twice(|| merge_once(s, dir, seen, plan, hash, require_clean, out))
}

fn merge_once(s: &Session, dir: &Path, seen: Option<&MadeDir>, plan: bool, hash: bool, require_clean: bool, out: &mut Out) -> Result<Result<(), MergeStop>> {
    writable()?;
    let dir = std::fs::canonicalize(dir).at("no folder", dir)?;
    let _held = if plan { None } else { Some(lock_folder(s.c, &dir)?) };
    let marked = go_by_mark(s, &dir, false, true)?;
    if !marked {
        settle(s, &dir, !plan, false, false)?;
        trusted(s.c, &dir)?;
    }
    if sparse_of(s, &dir)?.is_some() {
        bail!("{} holds only part of the volume; merging within a sub-path isn't supported yet. Choose `{}` (when only one side changed), or `{} --force` \
               (take yours; theirs stay in history).", dir.display(), dir_cmd("sync", &dir), dir_cmd("push", &dir));
    }
    whole_folder(s.c, &dir)?;
    // (the folder this backs up, until the merge is in it and recorded)
    let here = hold_seen(s.c, &dir, "", seen)?;
    if !plan && !marked {
        open_disks(&here)?;
    }
    stopped(s.c, &here, "", plan_of(s.c, &here.path, plan), merge_held(s, &here, plan, hash, require_clean, out))
}

fn merge_held(s: &Session, here: &MadeDir, plan: bool, hash: bool, require_clean: bool, out: &mut Out) -> Result<Result<(), MergeStop>> {
    let dir = here.path.as_path();
    let head = s.head()?.head.clone();
    let base = base_of(s.c, dir);
    let Some(head) = head else { return Ok(push(s, dir, Some(here).filter(|_| !plan), plan, false, hash, out)?.map_err(MergeStop::Stale)); };
    if check_place(s, dir, None, base.as_deref(), false, out)? {
        return Ok(Ok(()));
    }
    // (another folder than the one that was synced there, and HEAD has no files: somebody took them out, and a merge without a base would put all of them back)
    if folder_state(s.c, dir).is_some_and(|f| f.not == Some(NotBy::Another)) && !with_trees!(s, r => has_files(r, &head.snapshot)?) {
        return Ok(Err(MergeStop::Stale(Stale(StaleReason::Other, format!("{} isn't the folder that was last synced there, and HEAD {} (generation {}) has no files: \
            whether somebody took them out, or this folder has files that were never pushed, can't be told, so nothing was done. `{} --force` puts the files \
            that are here into HEAD", dir.display(), short(&head.snapshot), head.generation, dir_cmd("push", dir))))));
    }
    // (a marked folder comes here only while HEAD is what it has: it is pushed)
    let others = base.is_some() && !places::bad(dir).is_empty() && going(dir).is_none();
    places::say(dir, places::KEPT, out);
    if base.as_deref() == Some(head.snapshot.as_str()) && !others {
        // (HEAD hasn't moved: a plain push)
        return Ok(push(s, dir, Some(here).filter(|_| !plan), plan, false, hash, out)?.map_err(MergeStop::Stale));
    }
    // (a base whose root isn't in the index loaded from HEAD's list can't be merged against: HEAD was moved back past
    //  it, by a repair or by hand, and only what HEAD names is read. Refused before anything is written)
    if let Some(b) = base.as_deref() {
        if base_outside_head(s, b)? {
            return Err(base_not_in_head(dir, None, None, b, &head.snapshot));
        }
    }
    // (HEAD's snapshot is theirs in the merge: a failed push's would count the files it couldn't read as deleted by
    //  them, and the merged commit would drop them for everyone. Refused before anything is read or written, #1094)
    // (and the base: a folder that last matched a failed push's snapshot lacks its missing files, which the merge would
    //  take for deleted by us, #1094 Codex)
    refuse_incomplete_ids(s, Some(&head.snapshot), base.as_deref())?;
    // (what the merge doesn't have goes from the folder. Said and looked at before anything is uploaded)
    if !plan {
        s.writing(dir, true)?;
    }
    // (against the base: files the folder never had aren't deleted by a merge)
    check_empty(s, dir, base.as_deref(), VOL, None, out)?;
    // (a push that lost HEAD says to sync: what it uploaded is reused here as by the next push; and what a merge
    //  that stops, on conflicts or because HEAD moved, uploaded is reused by whatever the user chooses next)
    // (kept until the note is written, at the commit)
    let _room;
    let (ours, marker) = if plan {
        (backup(s, dir, base.as_deref(), true, hash)?, None)
    } else {
        _room = reserve_note(s.c, here)?;
        let (ours, marker) = backup_resuming(s, dir, base.as_deref(), hash, false, out)?;
        test_pause("SBCLOUD_TEST_PAUSE_MERGE_READ");
        (ours, Some(marker))
    };
    check_empty(s, dir, base.as_deref(), VOL, Some(&ours), out)?;
    out.say(format!("ours: {}", plan_line(&ours)));
    if plan {
        // (what HEAD has there that the base didn't would come with the merge)
        none_gone_beneath(s, dir, |below| with_trees!(s, r => {
            let there = |id: &str| -> Result<bool> { Ok(node_at(r, &snapshot(r, id)?, &format!("{VOL}/{below}"))?.is_some_and(|n| n.is_dir())) };
            Ok(there(&head.snapshot)? && !base.as_deref().map_or(Ok(false), there)?)
        }))?;
        out.say(format!("plan: merge with HEAD {} (generation {}) against base {}", short(&head.snapshot), head.generation,
            base.as_deref().map(short).unwrap_or("none")));
        return Ok(Ok(()));
    }
    // (our backup's trees aren't in the index this session loaded: open the repository again, once)
    let fresh = s.c.indexed()?;
    let repo = &fresh;
    let base_tree = match &base { Some(b) => Some(snapshot(repo, b)?.tree), None => None };
    let theirs = snapshot(repo, &head.snapshot)?.tree;
    places::still(dir)?;
    // (under another disk than that version's what is missing wasn't deleted: that part is merged two-way)
    let trimmed;
    let (repo, base_tree) = match base_tree.filter(|_| others) {
        Some(b) => {
            let b = places::less(repo, b, dir)?;
            trimmed = s.c.indexed()?;
            (&trimmed, Some(b))
        }
        None => (repo, base_tree),
    };
    let suffix = format!(".conflict-{}-{}", host().split('.').next().unwrap_or("host").chars().take(16).collect::<String>(),
        jiff::Zoned::now().strftime("%Y%m%d-%H%M%S"));
    if require_clean {
        let (_, conflicts) = repo.merge3_trees(base_tree, ours.tree, theirs, &suffix, true).map_err(|e| said!(e, "merge: {e}"))?;
        let conflicts: Vec<_> = conflicts.into_iter().filter(|c| !matches!(c, rustic_core::MergeConflict::Renamed { .. })).collect();
        if !conflicts.is_empty() {
            let paths: Vec<String> = conflicts.iter().map(|c| match c {
                rustic_core::MergeConflict::BothChanged { path, .. } => format!("both changed: {}", strip_vol(path)),
                rustic_core::MergeConflict::DeletedVsChanged { path, .. } => format!("deleted vs changed: {}", strip_vol(path)),
                rustic_core::MergeConflict::ModeBothChanged { path } => format!("both changed the mode of the directory {}", strip_vol(path)),
                _ => format!("{c:?}"),
            }).collect();
            out.put("conflicts", &paths);
            return Ok(Err(MergeStop::Conflicts(format!(
                "both changed, and the merge has {} conflict(s):\n    {}\n {} choose: `{push} --keep-both` (keep both versions of each), \
                 `{} --delete` (take HEAD: your changes here are lost, and files that it doesn't have are removed; into a new folder where that is refused), or `{push} --force` (take yours).",
                paths.len(), paths.join("\n    "), empty_now(dir), pull_cmd(None, &dir_word(dir)), push = dir_cmd("push", dir)))));
        }
    }
    let (merged, conflicts) = repo.merge3_trees(base_tree, ours.tree, theirs, &suffix, false).map_err(|e| said!(e, "merge: {e}"))?;
    // (a copy name longer than filesystems allow (255 bytes) couldn't be restored: refuse before HEAD moves)
    for c in &conflicts {
        if let rustic_core::MergeConflict::BothChanged { path, ours_at } = c {
            if ours_at.file_name().is_some_and(|n| n.as_encoded_bytes().len() > 255) {
                bail!("can't keep both versions of {}: the copy's name would be longer than 255 bytes. Rename the file, \
                       then retry; nothing was changed", strip_vol(path));
            }
        }
    }
    let mut notes = vec![];
    for c in &conflicts {
        let line = match c {
            rustic_core::MergeConflict::BothChanged { path, ours_at } =>
                format!("both changed {}: theirs kept, yours at {}", strip_vol(path), strip_vol(ours_at)),
            rustic_core::MergeConflict::DeletedVsChanged { path, kept } =>
                format!("deleted on one side, changed on the other: {} ({kept} kept)", strip_vol(path)),
            rustic_core::MergeConflict::Renamed { from, to, by } =>
                format!("renamed by {by}: {} -> {} (the other side's version followed)", strip_vol(from), strip_vol(to)),
            rustic_core::MergeConflict::ModeBothChanged { path } =>
                format!("both changed the mode of the directory {}: theirs kept", strip_vol(path)),
        };
        out.say(format!("  {line}"));
        notes.push(line);
    }
    out.put("conflicts", notes);
    // (the merged trees were just written: a fresh open reads them)
    let fresh2 = s.c.indexed()?;
    // (a case-folding folder can't hold paths that differ only in case: refuse before HEAD moves, not after)
    if case_insensitive(&inside(dir).at("can't read", dir)?, true) {
        let mut root = rustic_core::repofile::Node::new_node(std::ffi::OsStr::new(""), rustic_core::repofile::NodeType::Dir, Default::default());
        root.subtree = Some(merged);
        case_collisions(&fresh2, &root, dir)?;
    }
    none_gone_beneath(s, dir, |dir| Ok(node_in(&fresh2, merged, &format!("{VOL}/{dir}"), "the merged tree")?.is_some_and(|n| n.is_dir()))).context("the merge isn't committed")?;
    // (another folder in its place since it was backed up, or before: what that one lacks isn't deleted)
    still_there(s.c, here, "", None, "merged").context("the merge isn't committed")?;
    let ours_id = ours.id.to_hex().to_string();
    let backup = |_: &str| FolderState { base: ours_id.clone(), ..Default::default() };
    places::still(dir)?;
    places::has_all(s, dir, None, &ours_id, None, false)?;
    // (all that the folder lacked was HEAD's: nothing to commit)
    let nothing_new = others && same_entries(&fresh2, theirs, merged)?;
    let new = if nothing_new { head.clone() } else { match commit_tree(s, repo, merged, if require_clean { "merge" } else { "keep-both" }, Some((here, &backup)), out)? {
        Ok(h) => h,
        Err(stale) => return Ok(Err(MergeStop::Stale(stale))),
    } };
    if let Some(m) = &marker {
        let _ = std::fs::remove_file(m);
    }
    // (HEAD has the merge from here on: a failure says so, never "nothing was committed", #1093)
    let merged_yet = || format!("HEAD has the merge ({}, generation {})", short(&new.snapshot), new.generation);
    // (and our backup is the folder's base before anything else is done with it, so that it is however the rest ends: with the
    //  old base, a file deleted here and put back in HEAD since would be deleted there again. For a disk that went away too)
    mkdir_race_hook("committed", dir);
    if !nothing_new {
        record_read(s.c, here, backup("")).with_context(merged_yet)?;
    }
    #[cfg(feature = "test-index-hooks")]
    test_pause("SBCLOUD_TEST_PAUSE_BEFORE_RESTORE");
    mkdir_race_hook("to-compare", dir);
    // (the folder may have changed since our backup read it: restoring the merge would overwrite or delete those
    //  changes. Compare it with our backup first (racy files re-read); if anything changed, leave the folder as it
    //  is: the next sync merges the rest from there)
    let changed = match test_fail("SBCLOUD_TEST_FAIL_COMPARE").map_or_else(|| changed_since_backup(s, &fresh2, dir, &ours_id), Err) {
        Ok(c) => c,
        Err(e) => {
            still_there(s.c, here, "", None, "after-compare").with_context(|| format!("{}, but the folder couldn't be compared with it ({e:#})", merged_yet()))?;
            return Err(e.context(format!("{}, but {} couldn't be compared with it, so nothing in it was overwritten; its base is \
                now your backup. Run `{}` to merge the rest", merged_yet(), dir.display(), dir_cmd("sync", dir))));
        }
    };
    let meanwhile = || Ok(Err(MergeStop::Stale(Stale(StaleReason::Other, format!(
        "{}, but {} changed while it was merged, so nothing in it was overwritten. \
         Run `{}` again to merge the rest.", merged_yet(), dir.display(), dir_cmd("sync", dir))))));
    if changed || places::changed(dir)? {
        still_there(s.c, here, "", None, "after-compare").with_context(merged_yet)?;
        return meanwhile();
    }
    test_pause("SBCLOUD_TEST_PAUSE_COMPARED");
    if others {
        places::has_all(s, dir, None, &new.snapshot, base.as_deref(), false)?;
    }
    // (the folder now takes the merged tree; files theirs deleted that ours left alone go too)
    let mut o2 = Out { json: true, obj: Default::default(), opened: false };
    let restored = s.c.indexed().and_then(|fresh3| pull_snapshot(s, &fresh3, &new.snapshot, here, &mut o2));
    // (or a disk in it came or went before the first change)
    if matches!(&restored, Err(e) if matches!(e.downcast_ref(), Some(places::Stop::Changed(_)))) {
        return meanwhile();
    }
    restored.map_err(|e| {
        let then = if e.is::<NotOnDisk>() { String::new() } else { format!("; run `{}`", dir_cmd("sync", dir)) };
        e.context(format!("{}, but restoring it into {} failed{then}", merged_yet(), dir.display()))
    })?;
    for key in ["not_set", "devices_left_out"] {
        if let Some(n) = o2.obj.remove(key) {
            out.put(key, n);
        }
    }
    let n = conflicts.iter().filter(|c| !matches!(c, rustic_core::MergeConflict::Renamed { .. })).count();
    out.say(format!("merged into HEAD {}; {} now matches it ({} conflict(s))", short(&new.snapshot), dir.display(), n));
    Ok(Ok(()))
}

/// Whether folder `dir` changed since our backup `ours_id` (a merge just committed): a dry backup with it as the parent
/// (racy files re-read) finds a change, a deletion or a new mode, or the folder's entries differ from the backup's
/// (a new or deleted directory, empty or holding only directories, which a dry backup's counts miss; restoring the
/// merge would delete it, #1093: the same comparison `unchanged_since` makes). A file that can't be backed up now (over push's
/// --skip-larger-than, or unreadable) is a change too: it appeared or changed since our backup, so the folder isn't
/// overwritten. Any other failure is an error.
fn changed_since_backup<S: rustic_core::IndexedIds>(s: &Session, repo: &Repository<S>, dir: &Path, ours_id: &str) -> Result<bool> {
    let check = match backup_in(s, repo, dir, Some(ours_id), true, false) {
        Ok(c) => c,
        Err(e) if e.downcast_ref::<FileReport>().is_some() || e.downcast_ref::<NoFiles>().is_some() => return Ok(true),
        Err(e) => return Err(e),
    };
    Ok(changes(&check) > 0
        || deleted_since_in(repo, ours_id, &check)?
        || mode_changed_in(repo, dir, ours_id)?
        || paths_differ_in(repo, dir, ours_id, VOL)?)
}

/// A path argument inside the volume, as names joined by `/`: empty names and `.` dropped, `..` refused (it could
/// name the root, or a place outside the volume, in disguise). The root is "": commands that need a path below it
/// refuse "".
fn norm_rel(path: &str) -> Result<String> {
    let mut names = vec![];
    for n in path.split('/') {
        match n {
            "" | "." => {}
            ".." => bail!("{path}: `..` isn't allowed in a volume path"),
            n => names.push(n),
        }
    }
    Ok(names.join("/"))
}

fn strip_vol(p: &Path) -> String {
    // (by components, joined with `/` as the tree stores names: on Windows a joined path holds `\`)
    let names: Vec<String> = p
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(n) => Some(n.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    let skip = usize::from(names.first().is_some_and(|n| *n == VOL[1..]));
    format!("/{}", names[skip..].join("/"))
}

/// Whether `dir`'s filesystem folds case (macOS, Windows): a probe file, then its other-case name.
/// Whether `dir`'s filesystem folds case, without writing when it can tell: a name already there, in the other
/// case, is the same file (same device and inode) on a folding filesystem. `None` when no name has a letter.
fn case_folds_readonly(dir: &Path) -> Option<bool> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        let other: String = name.chars().map(|c| if c.is_lowercase() { c.to_ascii_uppercase() } else { c.to_ascii_lowercase() }).collect();
        if other == name {
            continue;
        }
        let Ok(m1) = e.path().symlink_metadata() else { continue };
        return Some(match dir.join(&other).symlink_metadata() {
            #[cfg(unix)]
            Ok(m2) => m1.dev() == m2.dev() && m1.ino() == m2.ino(),
            #[cfg(not(unix))]
            Ok(_) => { let _ = m1; true }
            Err(_) => false,
        });
    }
    None
}

/// Whether `dir`'s filesystem folds case (macOS, Windows). Read-only when a name there tells; otherwise, if
/// `may_write`, a probe file: a fresh name, neither spelling present, created exclusively and removed, so no existing
/// file is ever touched. A dry run passes `may_write = false` and changes nothing (not even the folder's mtime).
fn case_insensitive(dir: &Path, may_write: bool) -> bool {
    #[cfg(feature = "test-index-hooks")]
    if std::env::var_os("SBCLOUD_TEST_CASEFOLD").is_some_and(|v| !v.is_empty()) {
        return true; // (tests: no case-folding filesystem on Linux CI)
    }
    if let Some(folds) = case_folds_readonly(dir) {
        return folds;
    }
    if !may_write {
        return false;
    }
    // (the probe file would move the folder's mtime: kept as it was (#987))
    keeping_dir_mtime(dir, || case_probe(dir))
}

/// `case_insensitive`'s probe: make `.sbcloud-Case-Probe-…` in `dir` and look for it under its lower-case name.
fn case_probe(dir: &Path) -> bool {
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.subsec_nanos()).unwrap_or(0);
    for attempt in 0..8 {
        let tag = format!("{}-{nanos:09}-{attempt}", std::process::id());
        let a = dir.join(format!(".sbcloud-Case-Probe-{tag}"));
        let b = dir.join(format!(".sbcloud-case-probe-{tag}"));
        if a.symlink_metadata().is_ok() || b.symlink_metadata().is_ok() {
            continue;
        }
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&a) {
            Ok(f) => {
                drop(f);
                let folded = b.symlink_metadata().is_ok();
                let _ = std::fs::remove_file(&a);
                return folded;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return false,
        }
    }
    false
}

/// On a case-folding filesystem, paths in the tree that differ only in case would overwrite each other on restore:
/// refuse, naming them (reflect-sync's lesson: probe the root, never guess).
fn check_case_collisions(repo: &Repo, node: &rustic_core::repofile::Node, dir: &Path, may_write: bool) -> Result<()> {
    if !case_insensitive(dir, may_write) {
        return Ok(());
    }
    case_collisions(repo, node, dir)
}

/// The same for a folder that is known to fold case.
fn case_collisions(repo: &Repo, node: &rustic_core::repofile::Node, dir: &Path) -> Result<()> {
    let mut o = LsOptions::default();
    o.recursive = true;
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    let mut clashes = vec![];
    for item in repo.ls(node, &o).map_err(|e| said!(e, "{e}"))? {
        let (p, _) = item.map_err(|e| said!(e, "{e}"))?;
        let p = p.to_string_lossy().to_string();
        if let Some(prev) = seen.insert(p.to_lowercase(), p.clone()) {
            clashes.push(format!("{prev} / {p}"));
        }
    }
    if !clashes.is_empty() {
        bail!("{} folds case, and HEAD has paths that differ only in case (restoring would overwrite one):\n    {}\n  \
               rename one of each pair from a case-sensitive machine (or pull a single path)", dir.display(), clashes.join("\n    "));
    }
    Ok(())
}

/// Whether pulls are fast (see `fast_pull_on`), set once from the command line and the environment.
static FAST_PULL: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
/// --fast-sync: the no-op sync shortcut, opt-in (#736).
static FAST_SYNC: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether pulls trust what the local index vouches for: on by default on unix (the only systems with the local
/// index); off with --no-fast-pull, or with SBCLOUD_FAST_PULL=0 (a flag wins over the environment). Err: a request
/// that can't be met (both flags, or --fast-pull where there is no local index).
fn fast_pull_on(fast: bool, no_fast: bool, env: Option<&str>) -> std::result::Result<bool, String> {
    if fast && no_fast {
        return Err("--fast-pull and --no-fast-pull contradict each other".into());
    }
    if fast && !cfg!(unix) {
        return Err("--fast-pull needs unix (its local index); this build isn't supported here: every pull reads every \
                    file, and an edit made during a pull that keeps size and mtime can be taken for the pull's write (#783)".into());
    }
    if fast {
        return Ok(true);
    }
    if no_fast || !cfg!(unix) {
        return Ok(false);
    }
    Ok(!matches!(env.map(|v| v.trim().to_ascii_lowercase()).as_deref(), Some("0" | "false" | "no" | "off")))
}

/// `--no-space-check`: pulls skip `fits`.
static NO_SPACE_CHECK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The bytes free to this user on the filesystem holding `at` (statvfs: `f_bavail * f_frsize`), or None if that
/// can't be read. (With the test hooks built in, `SBCLOUD_TEST_FREE_BYTES` stands in for it.)
#[cfg(unix)]
fn free_bytes(at: &Path) -> Option<u64> {
    #[cfg(feature = "test-index-hooks")]
    if let Some(n) = std::env::var("SBCLOUD_TEST_FREE_BYTES").ok().and_then(|v| v.parse::<u64>().ok()) {
        return Some(n);
    }
    use std::os::unix::ffi::OsStrExt;
    let c = std::ffi::CString::new(at.as_os_str().as_bytes()).ok()?;
    let mut st: libc::statvfs = unsafe { std::mem::zeroed() };
    // SAFETY: a NUL-terminated path and a struct of the right type, both owned here.
    if unsafe { libc::statvfs(c.as_ptr(), &mut st) } != 0 {
        return None;
    }
    Some((st.f_bavail as u64).saturating_mul(st.f_frsize as u64))
}
#[cfg(not(unix))]
fn free_bytes(_: &Path) -> Option<u64> {
    None
}

/// Whether a restore writing about `need` bytes fits where `at` is: `Err` with the message when it clearly doesn't
/// (#898: refuse before changing anything, rather than fail part-way). A margin covers files being replaced, which keep
/// their old blocks until the end: 5% of `need`, and at least `need` itself up to 1 GiB, so a small pull isn't refused
/// on a nearly full disk that holds it twice over. Free space that can't be read passes. `--no-space-check` skips it.
fn fits(at: &Path, need: u64) -> std::result::Result<(), String> {
    if need == 0 || NO_SPACE_CHECK.load(std::sync::atomic::Ordering::Relaxed) {
        return Ok(());
    }
    let Some(free) = free_bytes(at) else { return Ok(()) };
    let margin = (need / 20).max(need.min(1 << 30));
    if need.saturating_add(margin) <= free {
        return Ok(());
    }
    Err(format!(
        "this pull needs about {} (and a margin of {} while files are replaced), but only {} is free where {} is. \
         Nothing was changed. Free some space, or run it again with --no-space-check to try anyway (the estimate \
         can be off: compression, sparse files, quotas)",
        human(need), human(margin), human(free), at.display()))
}

/// Which existing files a pull into the synced folder `dir` may trust without reading, so that a routine pull costs
/// in proportion to what changed, not to the folder's size (a hard requirement: 10 TB folders). The restore asks
/// only about files whose size and mtime match the target's; such a file is trusted only if
/// - HEAD didn't change it since the folder's base (a tree diff: only changed folders are read; exact path bytes),
///   and
/// - its inode, ctime, size and mtime equal its record in the folder's local index (written when a pull last proved
///   its bytes; see `index.rs`), or its inode and ctime are the target's own (the folder pushed it, unchanged since).
///
/// Nothing on disk is touched to decide.
struct TrustRule {
    changed: std::collections::BTreeSet<PathBuf>,
    /// The own rule's racy bound: see `own`.
    own_before: Option<i64>,
}

impl TrustRule {
    /// (`damaged`: set when a lookup fails, so the pull can say the index is damaged; that file isn't trusted)
    #[cfg(unix)]
    fn trusts(&self, ix: &index::Index, damaged: &std::cell::Cell<bool>, path: &Path, node: &rustic_core::repofile::Node, md: &std::fs::Metadata) -> bool {
        if self.changed.contains(path) {
            return false;
        }
        match ix.get(path) {
            Ok(Some(r)) if r.vouches(&index::Rec::of(md, node)) => true,
            Ok(_) => own(node, md, self.own_before),
            Err(_) => {
                damaged.set(true);
                false
            }
        }
    }
    #[cfg(not(unix))]
    fn trusts(&self, _: &index::Index, _: &std::cell::Cell<bool>, _: &Path, _: &rustic_core::repofile::Node, _: &std::fs::Metadata) -> bool {
        false
    }
}

/// Whether a file's inode and ctime are the ones `node` recorded (the folder pushed this file, unchanged since), with
/// its ctime and mtime both before `before`: the backup that recorded the node started more than
/// `index::RACY_NS` later, so a same-tick rewrite after it read the file would show (see `racy_before`). Without a
/// bound (a snapshot without a backup summary, such as a tree edit), never.
#[cfg(unix)]
fn own(node: &rustic_core::repofile::Node, md: &std::fs::Metadata, before: Option<i64>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let ctime = jiff::Timestamp::new(md.ctime(), i32::try_from(md.ctime_nsec()).unwrap_or(0)).ok();
    let r = index::Rec::of(md, node);
    ctime.is_some() && ctime == node.meta.ctime && md.ino() == node.meta.inode && before_racy(r.ctime_ns, r.mtime_ns, before)
}

/// Whether a file's ctime and mtime are both before the racy bound `before` (none: never).
fn before_racy(ctime_ns: i64, mtime_ns: i64, before: Option<i64>) -> bool {
    before.is_some_and(|b| ctime_ns < b && mtime_ns < b)
}
#[cfg(not(unix))]
fn own(_: &rustic_core::repofile::Node, _: &std::fs::Metadata, _: Option<i64>) -> bool {
    false
}

/// Whether a file's inode and ctime are the ones `node` recorded (the own rule without its racy bound).
#[cfg(unix)]
fn own_ids(node: &rustic_core::repofile::Node, md: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    let ctime = jiff::Timestamp::new(md.ctime(), i32::try_from(md.ctime_nsec()).unwrap_or(0)).ok();
    ctime.is_some() && ctime == node.meta.ctime && md.ino() == node.meta.inode
}
#[cfg(not(unix))]
fn own_ids(_: &rustic_core::repofile::Node, _: &std::fs::Metadata) -> bool {
    false
}

/// The own rule's bound for nodes of snapshot `snap`: its backup's start, less the racy window; None for a snapshot
/// without a backup summary.
fn racy_before(snap: &SnapshotFile) -> Option<i64> {
    let start = snap.summary.as_ref()?.backup_start.timestamp().as_nanosecond();
    i64::try_from(start).ok().map(|t| t - index::RACY_NS)
}

/// The paths HEAD changed between the folder's base and `target`, relative to the volume's folder: None without a
/// usable base.
fn changed_since_base(s: &Session, repo: &Repo, dir: &Path, target: &SnapshotFile) -> Result<Option<(std::collections::BTreeSet<PathBuf>, Vec<PathBuf>)>> {
    let Some(f) = folder_state(s.c, dir).filter(|f| !is_partial(f) && !f.base.is_empty()) else { return Ok(None) };
    let Ok(bsnap) = snapshot(repo, &f.base) else { return Ok(None) };
    // (a base whose root isn't in the index this command loaded (HEAD's list) isn't usable either. A pull into a folder
    //  with files refuses before this (base-not-in-head); here, for an empty folder, nothing is trusted)
    if repo.get_tree(&bsnap.tree).is_err() {
        return Ok(None);
    }
    // (the diff's paths start with the volume's folder; the restore's are relative to it)
    let rel = |p: PathBuf| p.strip_prefix(VOL.trim_start_matches('/')).or_else(|_| p.strip_prefix(VOL)).map(Path::to_path_buf).unwrap_or(p);
    let (mut changed, mut gone) = (std::collections::BTreeSet::new(), vec![]);
    for c in repo.diff_trees(Some(bsnap.tree), target.tree).map_err(|e| said!(e, "{e}"))? {
        match c {
            rustic_core::TreeChange::Added(p) | rustic_core::TreeChange::Modified(p) => { changed.insert(rel(p)); }
            rustic_core::TreeChange::Renamed { from, to } => { changed.insert(rel(to)); gone.push(rel(from)); }
            rustic_core::TreeChange::Removed(p) => gone.push(rel(p)),
        }
    }
    Ok(Some((changed, gone)))
}

/// `changed_since_base` for a sub-path folder (or, with an empty prefix, the whole volume's): what changed in the subtree at /<prefix> between the snapshot the folder
/// last matched of it (`pb`) and `target`, as paths relative to the subtree (the restore's paths). None without such a
/// snapshot (a first pull, another path's folder), or where either has no directory there: nothing is trusted then.
fn changed_since_subtree(repo: &Repo, prefix: &str, pb: Option<&str>, target: &SnapshotFile) -> Result<Option<(std::collections::BTreeSet<PathBuf>, Vec<PathBuf>)>> {
    let Some(pb) = pb else { return Ok(None) };
    let Ok(bsnap) = snapshot(repo, pb) else { return Ok(None) };
    let root = format!("{VOL}/{prefix}");
    let root = root.trim_end_matches('/');
    let sub = |sn: &SnapshotFile| repo.node_from_snapshot_and_path(sn, root).ok().filter(|n| n.is_dir()).and_then(|n| n.subtree);
    let (Some(b), Some(t)) = (sub(&bsnap), sub(target)) else { return Ok(None) };
    let (mut changed, mut gone) = (std::collections::BTreeSet::new(), vec![]);
    for c in repo.diff_trees(Some(b), t).map_err(|e| said!(e, "{e}"))? {
        match c {
            rustic_core::TreeChange::Added(p) | rustic_core::TreeChange::Modified(p) => { changed.insert(p); }
            rustic_core::TreeChange::Renamed { from, to } => { changed.insert(to); gone.push(from); }
            rustic_core::TreeChange::Removed(p) => gone.push(p),
        }
    }
    Ok(Some((changed, gone)))
}

/// Test-only fault hooks for the local index's live tests (feature `test-index-hooks`, never in a release build):
/// `SBCLOUD_TEST_HOOK=<point>:<path>` scribbles over the start of file `<path>` (relative to the folder), keeping
/// its size and mtime, when the pull reaches `<point>`: `after-trust` (the trust decisions are made, nothing is
/// recorded yet), `before-stat` (the restore wrote the file; its record is next), `between-stats` (its bytes were
/// read back; the second stat is next), `before-verified-stat` (a file the restore only verified is stat'ed, to be
/// recorded from that read without waiting), `before-probe` (the filesystem's clock is about to be read, before the
/// verifying reads), `in-trust` (the planner asks whether an existing file is trusted; unless it is, it is stat'ed and
/// read next), `before-wait` (the proof's racy wait starts), `after-commit` (the restore's pending
/// rows are committed; the proof is next), `in-backup-trust` (a backup asks the local index whether a file is the one a
/// pull wrote; the file is read after, unless it matches), `after-skip-plan` (a push planned its skipped files; the
/// backup is next). With `SBCLOUD_TEST_HOOK_REMOVE=1` the file (or folder) is removed instead.
#[cfg(feature = "test-index-hooks")]
fn test_hook(point: &str, dir: &Path, path: Option<&Path>) {
    let Ok(spec) = std::env::var("SBCLOUD_TEST_HOOK") else { return };
    let Some((p, target)) = spec.split_once(':') else { return };
    if p != point || path.is_some_and(|x| x != Path::new(target)) {
        return;
    }
    // (SBCLOUD_TEST_HOOK_PAUSE=<path>: it only waits there, as `test_pause` does)
    if std::env::var_os("SBCLOUD_TEST_HOOK_PAUSE").is_some() {
        return test_pause("SBCLOUD_TEST_HOOK_PAUSE");
    }
    let f = dir.join(target);
    // (SBCLOUD_TEST_HOOK_DELAY_MS=<ms>: the change lands that long after this point, from another thread, while the
    //  pull goes on: a change made during the proof's wait)
    let delay = std::env::var("SBCLOUD_TEST_HOOK_DELAY_MS").ok().and_then(|v| v.parse::<u64>().ok());
    let act = move || {
        // (SBCLOUD_TEST_HOOK_REMOVE=1: remove the file instead: one that vanishes between the backup's listing and its
        //  read, #1082)
        if std::env::var("SBCLOUD_TEST_HOOK_REMOVE").is_ok_and(|v| v == "1") {
            if f.is_dir() {
                let _ = std::fs::remove_dir_all(&f);
            } else {
                let _ = std::fs::remove_file(&f);
            }
            return;
        }
        // (SBCLOUD_TEST_HOOK_MTIME=<seconds>: change only the file's mtime, to that, instead)
        if let Some(secs) = std::env::var("SBCLOUD_TEST_HOOK_MTIME").ok().and_then(|v| v.parse::<u64>().ok()) {
            if let Ok(h) = std::fs::OpenOptions::new().write(true).open(&f) {
                let _ = h.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs));
            }
            return;
        }
        let Ok(md) = std::fs::metadata(&f) else { return };
        let n = usize::try_from(md.len().min(4)).unwrap_or(0);
        if let Ok(h) = std::fs::OpenOptions::new().write(true).open(&f) {
            use std::os::unix::fs::FileExt;
            let _ = h.write_at(&b"XXXX"[..n], 0);
            if let Ok(t) = md.modified() {
                let _ = h.set_modified(t);
            }
        }
    };
    // (SBCLOUD_TEST_HOOK_SLEEP_MS=<ms>: after the change, this point holds that long before the pull goes on)
    let hold = std::env::var("SBCLOUD_TEST_HOOK_SLEEP_MS").ok().and_then(|v| v.parse::<u64>().ok());
    match delay {
        Some(ms) => {
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(ms));
                act();
            });
        }
        None => act(),
    }
    if let Some(ms) = hold {
        std::thread::sleep(std::time::Duration::from_millis(ms));
    }
}
#[cfg(not(feature = "test-index-hooks"))]
fn test_hook(_: &str, _: &Path, _: Option<&Path>) {}

/// After planning a restore of `need` bytes into `at`: a real pull that clearly won't fit stops here, before it
/// changes anything (#898, #969: the plan is made dry, so the planner hasn't yet made a folder or, with --delete,
/// removed anything); a plan says so and goes on.
/// A pull refused before it changed anything (the space check): the caller can put back what it marked (#987).
#[derive(Debug)]
struct NothingChanged(String);
impl std::fmt::Display for NothingChanged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for NothingChanged {}

fn space_or_refuse(at: &Path, need: u64, dry: bool, out: &mut Out) -> Result<()> {
    match fits(at, need) {
        Ok(()) => Ok(()),
        Err(why) if dry => {
            out.say(format!("plan: this would be refused: {why}"));
            out.put("too_big", &why);
            Ok(())
        }
        Err(why) => {
            out.put("too_big", &why);
            Err(NothingChanged(why).into())
        }
    }
}

/// Go's os.ModeSetuid | os.ModeSetgid, as restic (and rustic) record a node's mode.
const GO_MODE_SETID: u32 = (1 << 23) | (1 << 22);
const GO_MODE_SETUID: u32 = 1 << 23;
const GO_MODE_SETGID: u32 = 1 << 22;
const GO_MODE_STICKY: u32 = 1 << 20;
const GO_MODE_DIR: u32 = 1 << 31;

/// A node's recorded mode (Go's encoding, as restic and rustic record it) as the unix permission and special bits, what
/// `mode & 0o7777` of the file's own mode gives: the permissions, and Go's setuid, setgid and sticky bits mapped to
/// theirs. Nothing else in the recorded value counts.
fn unix_mode_bits(go: u32) -> u32 {
    let mut m = go & 0o777;
    if go & GO_MODE_SETUID != 0 {
        m |= 0o4000;
    }
    if go & GO_MODE_SETGID != 0 {
        m |= 0o2000;
    }
    if go & GO_MODE_STICKY != 0 {
        m |= 0o1000;
    }
    m
}

/// What a local entry's `mode & 0o7777` is compared with for a recorded mode: its unix bits, without the setuid and
/// setgid bits when running as root, since a pull as root doesn't restore them (#910). So an entry a pull as root left
/// without them is unchanged, and an unchanged sync pushes nothing that would drop them from the volume.
fn recorded_mode_bits(go: u32) -> u32 {
    if running_as_root() { unix_mode_bits(go) & !0o6000 } else { unix_mode_bits(go) }
}

/// A directory's mode (`mode & 0o7777` of its own) in Go's encoding, as a backup records it.
fn go_dir_mode(unix: u32) -> u32 {
    let mut g = GO_MODE_DIR | (unix & 0o777);
    if unix & 0o4000 != 0 {
        g |= GO_MODE_SETUID;
    }
    if unix & 0o2000 != 0 {
        g |= GO_MODE_SETGID;
    }
    if unix & 0o1000 != 0 {
        g |= GO_MODE_STICKY;
    }
    g
}

/// Whether this process runs as root (effective uid 0).
fn running_as_root() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: geteuid has no preconditions and can't fail.
        unsafe { libc::geteuid() == 0 }
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// Restore `target` (its listing `ls`) into `dest`, and with `dry`, only plan it. `whole`: the folder's canonical
/// path when this restores the whole volume into a folder (the only case the fast path applies to).
///
/// By default every existing file is read and compared. With --fast-pull on unix, the folder's local index is
/// opened (or, when it's missing or unusable, the pull says so, reads every file, and starts a new one), files the
/// trust rule accepts aren't read, and every file the pull proves equal to the target is recorded: a trusted file
/// whose metadata needed no change as it is, a file it read or wrote only if a stat, a read-back of its bytes and
/// another stat all agree. A pull without --fast-pull takes the same path with no trust rule: it reads every existing
/// file, and records what it proves (#783). Returns the plan's counts and bytes, and the folder-wide `restored_before`
/// stamp to record: `Some` only on a system without the local index (not unix); on unix none, so files are trusted
/// only per file, by their index records (#780).
#[allow(clippy::too_many_arguments)]
/// `sub`: the path pulled and what the folder last matched of it (see `changed_since_subtree`); None: the whole volume, and
/// what the folder state says.
/// `first_write` is called after the planning, just before anything is changed, and can still refuse.
fn restore_folder(s: &Session, repo: &Repo, whole: Option<&Path>, sub: Option<(&str, Option<&str>)>, space_at: &Path, target: &SnapshotFile, ls: impl Iterator<Item = rustic_core::RusticResult<(PathBuf, rustic_core::repofile::Node)>> + Clone, dest: &Destination, ropts: &mut RestoreOptions, dry: bool, extra_setid: usize, first_write: &dyn Fn() -> Result<()>, out: &mut Out) -> Result<(serde_json::Value, u64, Option<jiff::Timestamp>)> {
    // (every pull and sync restores through here: never a failed push's snapshot, whichever way it was reached)
    refuse_incomplete(s, target)?;
    progress::phase("plan");
    // (#910: as root, no file is restored setuid or setgid: anyone who can write the volume (any of the account's
    //  devices, or a browser tab) could otherwise place a binary that root then restores with those bits. Cleared in the
    //  listing itself, so the plan, the restore and the local index all see the mode as restored, and said)
    // (owners are never restored, on this path too: a single file pulled alone, or a system without the local index,
    //  was restored with its recorded owner when run as root)
    ropts.no_ownership = true;
    // (holes restored as holes (#1082, as CoCalc's rustic backups do): a zero range is punched, not written, so a large
    //  sparse file doesn't restore at its full size. On Linux a filesystem that can't punch a hole fails the restore
    //  rather than writing the zeros dense; elsewhere the zeros are written where no hole can be made)
    ropts.sparse = Some(if cfg!(target_os = "linux") { rustic_core::SparseRestore::ByContentRequired } else { rustic_core::SparseRestore::ByContent });
    let root = running_as_root();
    // (`extra_setid`: entries restored outside the listing whose bits are left out too, a sub-path folder's own, #1001)
    let setid = if root { ls.clone().filter(|r| r.as_ref().is_ok_and(|(_, n)| n.meta.mode.is_some_and(|m| m & GO_MODE_SETID != 0))).count() + extra_setid } else { 0 };
    if setid > 0 {
        out.say(format!("restoring as root: the setuid and setgid bits of {setid} file(s) are not restored"));
        out.put("setid_cleared", setid);
    }
    // (a folder in it that is synced by itself, or was, keeps its own tag, and gets none that a version has: see `is_tag`)
    let at = dest.place().to_path_buf();
    let ls = ls.map(move |r| {
        r.map(|(p, mut n)| {
            if n.is_dir() {
                n.meta.extended_attributes.retain(|a| !is_tag(&a.name));
                n.meta.extended_attributes.append(&mut serde_json::from_value(as_attributes(tags_of(&at.join(&p)))).unwrap_or_default());
            }
            if root {
                n.meta.mode = n.meta.mode.map(|m| m & !GO_MODE_SETID);
            }
            (p, n)
        })
    });
    let fast = FAST_PULL.load(std::sync::atomic::Ordering::Relaxed) && cfg!(unix);
    // (every whole-folder pull on unix records the local index, with or without --fast-pull (#783): the next backup
    //  trusts its files per file, never by a folder-wide time. A path inside the volume, or another system, doesn't)
    let Some(dir) = whole.filter(|_| cfg!(unix)) else {
        ropts.verify_existing = true;
        // (planned dry, then checked, then the planner's changes made: see space_or_refuse)
        let plan = repo.prepare_restore(ropts, ls.clone(), dest, true).map_err(|e| dest.said("", e))?;
        let r = (restore_counts(&plan), plan.restore_size);
        space_or_refuse(space_at, plan.restore_size.saturating_add(plan.anew_size), dry, out)?;
        if !dry {
            test_pause("SBCLOUD_TEST_PAUSE_PLANNED");
            first_write()?;
            if let Some(e) = test_fail("SBCLOUD_TEST_FAIL_APPLY") {
                return Err(e);
            }
            plan.apply_pending(dest, ropts).map_err(|e| restore_error(dest, "", e))?;
            repo.restore(plan, ropts, ls, dest).map_err(|e| restore_error(dest, "restore: ", e))?;
            // (no local index on this system: the folder-wide stamp for the next backup)
            if whole.is_some() {
                return Ok((r.0, r.1, Some(pull_done())));
            }
        }
        return Ok((r.0, r.1, None));
    };
    let state_dir = state_path(s.c).parent().map(Path::to_path_buf).unwrap_or_default();
    // (the state directory private before the index in it is opened: one an older CLI left open to the group would make
    //  the index refuse it, and every pull read everything and every sync push again)
    let _ = private_dir(&state_dir);
    let ipath = index::path_for(&state_dir, &s.c.name, dir);
    let has_files = std::fs::read_dir(dir).map(|mut d| d.next().is_some()).unwrap_or(false);
    let (ix, why) = match index::Index::open(&ipath) {
        Ok(ix) => (Some(ix), None),
        Err(why) => (None, Some(why)),
    };
    let base = match sub {
        Some((prefix, pb)) => changed_since_subtree(repo, prefix, pb, target)?,
        None => changed_since_base(s, repo, dir, target)?,
    };
    // (only --fast-pull trusts files without reading them; a plain pull reads every existing one, as before)
    let rule = match (&ix, &base) {
        (Some(_), Some((changed, _))) if fast => Some(TrustRule { changed: changed.clone(), own_before: racy_before(target) }),
        _ => None,
    };
    if fast && rule.is_none() && has_files {
        let why = why.unwrap_or_else(|| "this folder has no usable recorded base (never synced here, or its base is gone)".into());
        out.say(format!("verifying every existing file's content: {why}"));
        out.put("verify_all", &why);
    }
    let damaged = std::cell::Cell::new(false);
    ropts.verify_existing = false;
    // (before any verifying read, on the filesystem's clock: a file the planner reads and finds equal is recorded
    //  without being read again only if its stat is still the one from just before that read, and its ctime and mtime
    //  are both older than this by the racy window (see index::proven_by_read). None: every such file is read back)
    let t0 = if dry { None } else { fs_now(dir, &state_dir) };
    let plan = match (&rule, &ix) {
        // (planned dry, then checked, then the planner's changes made: see space_or_refuse)
        (Some(r), Some(ix)) => repo.prepare_restore_trusting(ropts, ls.clone(), dest, true, &mut |p, n, md| {
            test_hook("in-trust", dir, Some(p));
            r.trusts(ix, &damaged, p, n, md)
        }),
        _ => repo.prepare_restore_trusting(ropts, ls.clone(), dest, true, &mut |p, _, _| {
            test_hook("in-trust", dir, Some(p));
            false
        }),
    }
    .map_err(|e| dest.said("", e))?;
    if damaged.get() {
        let why = "the local index is damaged: the files it couldn't vouch for are read, and it is rebuilt";
        out.say(why);
        out.put("verify_all", why);
    }
    let r = (restore_counts(&plan), plan.restore_size);
    space_or_refuse(space_at, plan.restore_size.saturating_add(plan.anew_size), dry, out)?;
    if dry {
        return Ok((r.0, r.1, None));
    }
    test_pause("SBCLOUD_TEST_PAUSE_PLANNED");
    first_write()?;
    if let Some(e) = test_fail("SBCLOUD_TEST_FAIL_APPLY") {
        return Err(e);
    }
    plan.apply_pending(dest, ropts).map_err(|e| restore_error(dest, "", e))?;
    // (a damaged or missing index is replaced by a new one, filled by this pull)
    let mut ix = match ix.filter(|_| !damaged.get()) {
        Some(ix) => ix,
        None => match index::Index::create(&ipath) {
            Ok(ix) => ix,
            Err(why) => {
                // (no index can be kept here, for example an unsafe or symlinked state directory: this pull has
                //  read every file already, and restores without recording; the next one reads every file again)
                out.say(format!("not keeping a local index: {why}; every pull into this folder reads every file"));
                out.put("index_unusable", &why);
                repo.restore(plan, ropts, ls, dest).map_err(|e| restore_error(dest, "restore: ", e))?;
                // (and no folder-wide stamp either: the next backup reads every file it can't vouch for)
                return Ok((r.0, r.1, None));
            }
        },
    };
    // (an owner by name can't be compared, and sb cloud never restores owners: files belong to whoever pulls)
    ropts.no_ownership = true;
    test_hook("after-trust", dir, None);
    let own_before = racy_before(target);
    ix.clear_pending()?;
    let mut failed: Option<anyhow::Error> = None;
    let mut on_file = |path: &Path, node: &rustic_core::repofile::Node, touch: rustic_core::FileTouch| {
        if failed.is_some() {
            return;
        }
        let local = dir.join(path);
        let res = (|| -> Result<()> {
            if touch != rustic_core::FileTouch::Untouched {
                // (proved after the restore, once its writes are older than the racy window: see prove_pending. A file
                //  only read and found equal carries t0 and its stat from before that read, so it can be recorded
                //  without a second read)
                ix.remove(path)?;
                let pending = match (touch, t0) {
                    (rustic_core::FileTouch::Verified(pre), Some((t0, dev))) => verified_pending(t0, dev, &pre, node)?,
                    _ => serde_json::to_vec(node)?,
                };
                ix.add_pending(path, &pending)?;
                return Ok(());
            }
            let stamp = index::now_ns();
            let Ok(a) = std::fs::symlink_metadata(&local) else { return Ok(ix.remove(path)?) };
            // (Some(true): record its stat now; Some(false): its record stands as it is; None: no record)
            #[cfg(unix)]
            let act = if matches!(ix.get(path), Ok(Some(r)) if r.vouches(&index::Rec::of(&a, node))) {
                // (trusted, and left untouched, by a record that still vouches: written again, it would only cost a
                //  row write per file on every pull)
                Some(false)
            } else {
                // (trusted by the target's own inode and ctime, so recorded now; else unproved: no record)
                own(node, &a, own_before).then_some(true)
            };
            #[cfg(not(unix))]
            let act: Option<bool> = None;
            match act {
                #[cfg(unix)]
                Some(true) => ix.put(path, index::Rec { recorded_ns: stamp, ..index::Rec::of(&a, node) })?,
                Some(_) => {}
                None => {
                    // (not read, and nothing vouches for it, as for an empty file the planner accepts unread: proved
                    //  like a file the restore read, so it is recorded only if its bytes are the node's)
                    ix.remove(path)?;
                    ix.add_pending(path, &serde_json::to_vec(node)?)?;
                }
            }
            Ok(())
        })();
        if let Err(e) = res {
            failed = Some(e);
        }
    };
    repo.restore_recording(plan, ropts, ls, dest, &mut on_file).map_err(|e| restore_error(dest, "restore: ", e))?;
    // (the restore is done; recording what it proved can still fail on a damaged index: then the index is dropped and
    //  the pull completes, and the next backup, with nothing to vouch, reads every file)
    let recorded = match failed {
        Some(e) => Err(e),
        None => (|| -> Result<()> {
            if let Some((_, gone)) = &base {
                for p in gone {
                    ix.remove(p)?;
                }
            }
            ix.commit()?;
            test_hook("after-commit", dir, None);
            prove_pending(repo, dir, &state_dir, dest, &mut ix)
        })(),
    };
    if let Err(e) = recorded {
        drop(ix);
        for ext in ["", "-wal", "-shm"] {
            let mut p = ipath.clone().into_os_string();
            p.push(ext);
            let _ = std::fs::remove_file(PathBuf::from(p));
        }
        let why = format!("the local index couldn't be updated ({e}): it was removed, and the next sync reads every file");
        out.say(&why);
        out.put("index_dropped", &why);
    }
    // (no folder-wide stamp: a pulled folder's files are trusted only per file, by the records just proved (#780,
    //  #783); without a readable index the next backup reads them all)
    Ok((r.0, r.1, None))
}

/// Prove the files the restore read or wrote, and record those whose bytes are their node's. Their last change (the
/// restore's metadata pass) is recent, so the proof waits until it is older than the racy window: then each file is
/// stat'ed (the record's stamp taken just before), read back, and stat'ed again, and recorded only if the bytes are
/// the node's and the two stats agree. A change after the stamp shows in ctime (a later tick than the recorded one).
/// One read-back per file the pull wrote (O(changes)), and at most one wait of the racy window per pull.
/// A pending row for a file the restore only read and found equal: `W`, then `t0`, the device the clock probe was on,
/// the file's inode, ctime, mtime and size from just before that read (8 bytes each, little-endian), then the node's
/// JSON.
fn verified_pending(t0: i64, dev: u64, pre: &rustic_core::FileStat, node: &rustic_core::repofile::Node) -> Result<Vec<u8>> {
    let mut v = vec![b'W'];
    v.extend_from_slice(&t0.to_le_bytes());
    v.extend_from_slice(&dev.to_le_bytes());
    v.extend_from_slice(&pre.ino.to_le_bytes());
    v.extend_from_slice(&pre.ctime_ns.to_le_bytes());
    v.extend_from_slice(&pre.mtime_ns.to_le_bytes());
    v.extend_from_slice(&pre.size.to_le_bytes());
    v.extend(serde_json::to_vec(node)?);
    Ok(v)
}

/// A pending row's node, and for a verified file its t0 and pre-read stat (see `verified_pending`); a plain row is the
/// node's JSON.
fn parse_pending(b: &[u8]) -> Result<(Option<(i64, u64, rustic_core::FileStat)>, rustic_core::repofile::Node)> {
    match b {
        [b'W', rest @ ..] if rest.len() >= 48 => {
            let n = |i: usize| -> Result<[u8; 8]> { Ok(rest[i * 8..i * 8 + 8].try_into()?) };
            let t0 = i64::from_le_bytes(n(0)?);
            let dev = u64::from_le_bytes(n(1)?);
            let pre = rustic_core::FileStat {
                ino: u64::from_le_bytes(n(2)?),
                ctime_ns: i64::from_le_bytes(n(3)?),
                mtime_ns: i64::from_le_bytes(n(4)?),
                size: u64::from_le_bytes(n(5)?),
            };
            Ok((Some((t0, dev, pre)), serde_json::from_slice(&rest[48..])?))
        }
        _ => Ok((None, serde_json::from_slice(b)?)),
    }
}

/// The filesystem's clock for `dir`, and the device it was read on: the ctime of a probe file created and removed at
/// once. The timestamps a filesystem sets are on its own clock, which on NFS or SMB is the server's, not this
/// machine's (#871 HOLD: with the server's clock behind, an edit after a verifying read looked older than a `t0` from
/// this machine). The probe is made in the state directory when that is on the folder's own device, so nothing
/// appears in the folder; otherwise in the folder itself. Either way its name is random, and it is recorded in the
/// state directory before it is created, so a probe a crash leaves behind is removed later by that exact name, and
/// nothing else ever is (#877 HOLD: a name pattern deleted a person's own file). None if no probe can be made (a
/// read-only folder, say): then every verified file is read back.
#[cfg(unix)]
fn fs_now(dir: &Path, state_dir: &Path) -> Option<(i64, u64)> {
    test_hook("before-probe", dir, None);
    probe_clock(dir, state_dir)
}
#[cfg(not(unix))]
fn fs_now(_: &Path, _: &Path) -> Option<(i64, u64)> {
    None
}

/// `fs_now` without its test hook (the proof's second reading).
#[cfg(unix)]
fn probe_clock(dir: &Path, state_dir: &Path) -> Option<(i64, u64)> {
    use std::os::unix::fs::MetadataExt;
    clean_probes(state_dir);
    let dev = std::fs::metadata(dir).ok()?.dev();
    let at = if std::fs::metadata(state_dir).is_ok_and(|m| m.dev() == dev) { state_dir } else { dir };
    let mut rand = [0_u8; 24];
    std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").ok()?, &mut rand).ok()?;
    let p = at.join(format!(".sb-cloud-clock-{}-{:016x}", std::process::id(), u64::from_le_bytes(rand[..8].try_into().ok()?)));
    // (test hook: SBCLOUD_TEST_PROBE_NAME fixes the probe's name, so a row can put a file there first)
    #[cfg(feature = "test-index-hooks")]
    let p = std::env::var_os("SBCLOUD_TEST_PROBE_NAME").map(|n| at.join(n)).unwrap_or(p);
    // (a secret only the probe and its record hold, not in the name: an inode number can be reused once the probe is
    //  gone, so a file made later under the same name may have the probe's device and inode (#896))
    let secret: String = rand[8..].iter().map(|b| format!("{b:02x}")).collect();
    // (recorded first: one small file per probe under the state directory's probes/, holding the probe's path; that
    //  directory only if it is a real one of this user's, never a symlink (#973): otherwise no probe is made)
    let list = ProbeDir::open(state_dir, true)?;
    let entry = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(p.file_name()?)).ok()?;
    list.write(&entry, &probe_record(&p, None)).ok()?;
    // (a probe made in the folder itself would move the folder's mtime: kept as it was (#987))
    let md = keeping_dir_mtime(at, || {
        let md = make_probe(&p, &list, &entry, &secret);
        // (only a probe this call created is removed: a file already at the name (the create failed with
        //  AlreadyExists) isn't ours (#914))
        if !md.as_ref().is_err_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists) {
            let _ = std::fs::remove_file(&p);
        }
        md
    });
    list.unlink(&entry);
    let md = md.ok()?;
    // (test hooks: SBCLOUD_TEST_PROBE_OTHER_DEV=1 records another device for the probe, as for a folder on a mount
    //  the probe isn't on; SBCLOUD_TEST_PROBE_KEEP=1 leaves the probe and its record behind, as a crash would)
    #[cfg(feature = "test-index-hooks")]
    if std::env::var_os("SBCLOUD_TEST_PROBE_KEEP").is_some() {
        let _ = make_probe(&p, &list, &entry, &secret);
    }
    #[cfg(feature = "test-index-hooks")]
    let dev = if std::env::var_os("SBCLOUD_TEST_PROBE_OTHER_DEV").is_some() { dev ^ 1 } else { dev };
    #[cfg(feature = "test-index-hooks")]
    let md_dev = if std::env::var_os("SBCLOUD_TEST_PROBE_OTHER_DEV").is_some() { md.dev() ^ 1 } else { md.dev() };
    #[cfg(not(feature = "test-index-hooks"))]
    let md_dev = md.dev();
    (md_dev == dev).then(|| (md.ctime().saturating_mul(1_000_000_000).saturating_add(md.ctime_nsec()), dev))
}
#[cfg(not(unix))]
fn probe_clock(_: &Path, _: &Path) -> Option<(i64, u64)> {
    None
}

/// Create the probe `p` exclusively, holding `secret`, and complete its record `entry` (written before, with the path
/// alone) so it names this very file: its device, its inode and the secret. The probe's metadata, read after the
/// write, so its ctime is the filesystem's clock.
#[cfg(unix)]
fn make_probe(p: &Path, list: &ProbeDir, entry: &std::ffi::CStr, secret: &str) -> std::io::Result<std::fs::Metadata> {
    use std::os::unix::fs::MetadataExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(p)?;
    std::io::Write::write_all(&mut f, secret.as_bytes())?; // scrub-gate: probe-file
    let m = f.metadata()?;
    let _ = list.write(entry, &probe_record(p, Some((m.dev(), m.ino(), secret))));
    Ok(m)
}

/// The state directory's probes/ (the clock probes' records), held open: a real directory of this user's, opened
/// without following a symlink, so every record is read, written and removed through this one handle and nothing
/// outside it is ever touched (#973: with probes/ a symlink to another folder, cleanup removed aged files there).
#[cfg(unix)]
struct ProbeDir(std::os::fd::OwnedFd);

#[cfg(unix)]
impl ProbeDir {
    /// `state_dir`'s probes/, made first (0700) with `create`. None if it is missing, isn't a directory, is a symlink,
    /// belongs to someone else, or others can write to it (group or other write bit).
    fn open(state_dir: &Path, create: bool) -> Option<Self> {
        use std::os::fd::AsRawFd;
        use std::os::unix::ffi::OsStrExt;
        let path = state_dir.join("probes");
        if create {
            let mut b = std::fs::DirBuilder::new();
            std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
            let _ = b.create(&path);
        }
        let c = std::ffi::CString::new(path.as_os_str().as_bytes()).ok()?;
        // SAFETY: a NUL-terminated path; the descriptor is owned below.
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        let dir = Self(own_opened_fd(fd)?);
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a valid descriptor and a stat buffer of the right type.
        let ok = unsafe { libc::fstat(dir.0.as_raw_fd(), &mut st) } == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
            // SAFETY: geteuid has no preconditions.
            && st.st_uid == unsafe { libc::geteuid() }
            && (st.st_mode & 0o022) == 0;
        ok.then_some(dir)
    }
    /// The entry `name` itself, not followed.
    fn stat(&self, name: &std::ffi::CStr) -> Option<libc::stat> {
        use std::os::fd::AsRawFd;
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a valid directory descriptor, a NUL-terminated name, and a stat buffer of the right type.
        ((unsafe { libc::fstatat(self.0.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }) == 0).then_some(st)
    }
    /// Up to `max` bytes of the regular file `name` (never followed, never blocking on a FIFO).
    fn read(&self, name: &std::ffi::CStr, max: u64) -> Option<Vec<u8>> {
        use std::os::fd::AsRawFd;
        // SAFETY: as above; the descriptor is owned by the File below.
        let fd = unsafe { libc::openat(self.0.as_raw_fd(), name.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        let f = std::fs::File::from(own_opened_fd(fd)?);
        if !f.metadata().is_ok_and(|m| m.is_file()) {
            return None;
        }
        let mut out = vec![];
        std::io::Read::read_to_end(&mut std::io::Read::take(f, max), &mut out).ok()?;
        Some(out)
    }
    /// Write `bytes` as the whole of `name` (created 0600 if missing; a symlink there fails).
    fn write(&self, name: &std::ffi::CStr, bytes: &[u8]) -> std::io::Result<()> {
        use std::os::fd::AsRawFd;
        // SAFETY: as above; the descriptor is owned by the File below.
        let fd = unsafe {
            libc::openat(self.0.as_raw_fd(), name.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_NOFOLLOW | libc::O_CLOEXEC, 0o600 as libc::c_uint)
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let mut f = std::fs::File::from(own_opened_fd(fd).ok_or_else(|| std::io::Error::other("openat returned a standard stream's descriptor number"))?);
        std::io::Write::write_all(&mut f, bytes) // scrub-gate: state-file
    }
    fn unlink(&self, name: &std::ffi::CStr) {
        use std::os::fd::AsRawFd;
        // SAFETY: a valid directory descriptor and a NUL-terminated name.
        let _ = unsafe { libc::unlinkat(self.0.as_raw_fd(), name.as_ptr(), 0) };
    }
    /// The entries' names (not . or ..).
    fn names(&self) -> Vec<std::ffi::CString> {
        use std::os::fd::AsRawFd;
        let mut out = vec![];
        // SAFETY: dup of a valid descriptor; fdopendir takes ownership of the copy, closedir releases it.
        unsafe {
            let fd = libc::dup(self.0.as_raw_fd());
            if fd < 0 {
                return out;
            }
            let d = libc::fdopendir(fd);
            if d.is_null() {
                libc::close(fd);
                return out;
            }
            loop {
                let e = libc::readdir(d);
                if e.is_null() {
                    break;
                }
                let name = std::ffi::CStr::from_ptr((*e).d_name.as_ptr());
                if name.to_bytes() != b"." && name.to_bytes() != b".." {
                    out.push(name.to_owned());
                }
            }
            libc::closedir(d);
        }
        out
    }
}

/// A probe's record: its absolute path, then (once the probe exists) its device, its inode and the secret it holds,
/// NUL-separated.
#[cfg(unix)]
fn probe_record(p: &Path, id: Option<(u64, u64, &str)>) -> Vec<u8> {
    let mut v = p.as_os_str().as_encoded_bytes().to_vec();
    if let Some((dev, ino, secret)) = id {
        v.extend_from_slice(format!("\0{dev}\0{ino}\0{secret}").as_bytes());
    }
    v
}

/// Remove the probe at `path` if it is still the very file its record names: a regular file on device `dev` with
/// inode `ino`, holding exactly `secret`. Every check and the unlink are made against one handle on its directory,
/// opened without following a symlink (#903: separate path lookups let someone who can write that directory rename
/// another file over the name, or swap the directory, between the check and the unlink), and the inode is checked
/// again right before the unlink.
#[cfg(unix)]
fn remove_probe(path: &Path, dev: u64, ino: u64, secret: &[u8]) {
    use std::os::fd::{AsRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else { return };
    let (Ok(cparent), Ok(cname)) = (std::ffi::CString::new(parent.as_os_str().as_bytes()), std::ffi::CString::new(name.as_bytes())) else { return };
    // SAFETY: a NUL-terminated path; the descriptor is owned below.
    let dfd = unsafe { libc::open(cparent.as_ptr(), libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    if dfd < 0 {
        return;
    }
    let Some(dir) = own_opened_fd(dfd) else { return };
    // (the entry itself, not followed: a regular file with the recorded device and inode)
    let same = |dir: &OwnedFd| -> bool {
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: a valid directory descriptor, a NUL-terminated name, and a stat buffer of the right type.
        (unsafe { libc::fstatat(dir.as_raw_fd(), cname.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) }) == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFREG
            && st.st_dev as u64 == dev
            && st.st_ino as u64 == ino
    };
    if !same(&dir) {
        return;
    }
    // SAFETY: as above; the descriptor is owned by the File below.
    let fd = unsafe { libc::openat(dir.as_raw_fd(), cname.as_ptr(), libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC) };
    if fd < 0 {
        return;
    }
    let Some(f) = own_opened_fd(fd).map(std::fs::File::from) else { return };
    {
        use std::os::unix::fs::MetadataExt;
        if !f.metadata().is_ok_and(|m| m.is_file() && m.dev() == dev && m.ino() == ino) {
            return;
        }
    }
    let mut got = Vec::with_capacity(secret.len() + 1);
    if std::io::Read::read_to_end(&mut std::io::Read::take(f, secret.len() as u64 + 1), &mut got).is_err() || got != secret {
        return;
    }
    // (test hook: SBCLOUD_TEST_PROBE_SWAP=1 renames `<name>.swap` over the probe here, between the checks and the
    //  unlink, as someone writing the directory could)
    #[cfg(feature = "test-index-hooks")]
    if std::env::var_os("SBCLOUD_TEST_PROBE_SWAP").is_some() {
        let mut swap = name.to_os_string();
        swap.push(".swap");
        let _ = std::fs::rename(parent.join(swap), path);
    }
    if same(&dir) {
        // SAFETY: a valid directory descriptor and a NUL-terminated name.
        let _ = unsafe { libc::unlinkat(dir.as_raw_fd(), cname.as_ptr(), 0) };
    }
}

/// Remove the clock probes this CLI recorded under `state_dir`'s probes/ and a crash left behind. A recorded file is
/// removed only if the record is complete (an absolute path whose file name is the record's own name, a device, an
/// inode and a secret) and the file is still that very file: a regular file on that device with that inode, holding
/// exactly the secret (#877 TESTS HOLD: a file put in a probe's place, or a record naming another path, is never
/// touched; #896: nor a file made later under the probe's name that got its inode back). A record without a secret
/// (an older CLI's) removes nothing. The record goes
/// either way. Nothing is ever removed by a name pattern. Records younger than a minute are left alone: they may be
/// another process's probe in flight.
#[cfg(unix)]
fn clean_probes(state_dir: &Path) {
    // (only a real probes/ directory of this user's: never through a symlink (#973))
    let Some(list) = ProbeDir::open(state_dir, false) else { return };
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(60);
    #[cfg(feature = "test-index-hooks")]
    let old = if std::env::var_os("SBCLOUD_TEST_PROBE_AGE_0").is_some() { std::time::SystemTime::now() } else { old };
    let old = old.duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    for name in list.names() {
        // (only regular files, by their own times: a FIFO or anything else there is left alone, never opened (#973))
        let Some(st) = list.stat(&name) else { continue };
        if (st.st_mode & libc::S_IFMT) != libc::S_IFREG || st.st_mtime as i64 > old {
            continue;
        }
        if let Some(bytes) = list.read(&name, 8192) {
            let mut parts = bytes.split(|&b| b == 0);
            let path = parts.next().map(|p| PathBuf::from(<std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(p.to_vec())));
            let num = |x: Option<&[u8]>| x.and_then(|x| std::str::from_utf8(x).ok()).and_then(|x| x.parse::<u64>().ok());
            let (dev, ino) = (num(parts.next()), num(parts.next()));
            let secret = parts.next().filter(|x| x.len() == 32 && x.iter().all(u8::is_ascii_hexdigit));
            if let (Some(path), Some(dev), Some(ino), Some(secret)) = (path, dev, ino, secret) {
                if path.is_absolute() && path.file_name().map(std::os::unix::ffi::OsStrExt::as_bytes) == Some(name.to_bytes()) {
                    remove_probe(&path, dev, ino, secret);
                }
            }
        }
        // (the record goes, if it is still the regular file looked at)
        if list.stat(&name).is_some_and(|now| now.st_ino == st.st_ino && now.st_dev == st.st_dev) {
            list.unlink(&name);
        }
    }
}

/// Whether `md` is on device `dev`.
fn same_device(md: &std::fs::Metadata, dev: u64) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::MetadataExt::dev(md) == dev
    }
    #[cfg(not(unix))]
    {
        let _ = (md, dev);
        false
    }
}

fn prove_pending(repo: &Repo, dir: &Path, state_dir: &Path, dest: &LocalDestination, ix: &mut index::Index) -> Result<()> {
    let path_of = |key: Vec<u8>| -> PathBuf {
        #[cfg(unix)]
        return PathBuf::from(<std::ffi::OsString as std::os::unix::ffi::OsStringExt>::from_vec(key));
        #[cfg(not(unix))]
        return PathBuf::from(String::from_utf8_lossy(&key).to_string());
    };
    // (a file the restore only read and found equal: if its stat is still the one from just before that read, and its
    //  ctime and mtime are older than t0 (the filesystem's clock, taken before the read) by the racy window, nothing
    //  changed it since, and that read proves it: recorded with t0 as its proof time, without being read again (#824;
    //  index::proven_by_read). The wait below doesn't make this check any stronger (an edit after the read changes the
    //  stat whenever it comes), so these are done first, without waiting, and an unchanged pull doesn't wait at all)
    // (only a file on the clock probe's device: another filesystem, a mount inside the folder, may run on another
    //  server's clock (#883))
    let kept_now = |ix: &mut index::Index, path: &Path, verified_at: Option<(i64, u64, rustic_core::FileStat)>, node: &rustic_core::repofile::Node| -> Result<bool> {
        let Some((t0, dev, pre)) = verified_at else { return Ok(false) };
        let rec = std::fs::symlink_metadata(dir.join(path)).ok().filter(|a| a.is_file() && same_device(a, dev)).map(|a| index::Rec::of(&a, node));
        match rec.filter(|r| r.size == node.meta.size && index::proven_by_read(&pre, r, t0)) {
            Some(rec) => {
                ix.put(path, index::Rec { recorded_ns: t0, ..rec })?;
                Ok(true)
            }
            None => Ok(false),
        }
    };
    let (mut kept, mut reread) = (0_u64, 0_u64);
    let mut after = Vec::new();
    loop {
        let chunk = ix.pending_after(&after, 1000)?;
        let Some(last) = chunk.last() else { break };
        after = last.0.clone();
        for (key, node) in chunk {
            let (verified_at, node) = parse_pending(&node)?;
            let path = path_of(key.clone());
            if verified_at.is_some() {
                test_hook("before-verified-stat", dir, Some(&path));
            }
            if kept_now(ix, &path, verified_at, &node)? {
                ix.remove_pending(&key)?;
                kept += 1;
            }
        }
    }
    // (the rest, written by the pull or changed since its read: read back after the wait, so a record made now has a
    //  proof time past their new ctimes by the racy window)
    let mut after = Vec::new();
    let mut waited = false;
    let mut stamp_at: Option<Option<(i64, u64)>> = None;
    loop {
        let chunk = ix.pending_after(&after, 1000)?;
        let Some(last) = chunk.last() else { break };
        after = last.0.clone();
        if !waited {
            test_hook("before-wait", dir, None);
            std::thread::sleep(std::time::Duration::from_nanos(u64::try_from(index::RACY_NS).unwrap_or(0) + 100_000_000));
            waited = true;
        }
        // (the record's proof time is the filesystem's clock, read once after the wait and before any of these stats, so
        //  a rewrite between the two stats in the same timestamp tick, on a filesystem whose clock lags this machine's,
        //  can't pass the racy rule later (#877 Codex item 3, #828). A file on another device than the probe (a mount
        //  inside the folder), or a folder where no probe can be made, gets this machine's clock, as before)
        if stamp_at.is_none() {
            stamp_at = Some(probe_clock(dir, state_dir));
        }
        for (key, node) in chunk {
            let (_, node) = parse_pending(&node)?;
            let path = path_of(key);
            let local = dir.join(&path);
            test_hook("before-stat", dir, Some(&path));
            let fs_stamp = stamp_at.flatten();
            let proved = std::fs::symlink_metadata(&local).ok().filter(std::fs::Metadata::is_file).and_then(|a| {
                let stamp = match fs_stamp {
                    Some((t, dev)) if same_device(&a, dev) => t,
                    _ => index::now_ns(),
                };
                reread += 1;
                let same = repo.file_matches_node(dest, &path, &node).unwrap_or(false);
                test_hook("between-stats", dir, Some(&path));
                let b = std::fs::symlink_metadata(&local).ok()?;
                (same && index::Rec::of(&b, &node) == index::Rec::of(&a, &node)).then(|| index::Rec { recorded_ns: stamp, ..index::Rec::of(&a, &node) })
            });
            match proved {
                Some(rec) => ix.put(&path, rec)?,
                None => ix.remove(&path)?,
            }
        }
    }
    ix.clear_pending()?;
    ix.commit()?;
    trace(&format!("proof: {kept} recorded from the verifying read, {reread} read back{}", if waited { "" } else { ", no wait" }));
    Ok(())
}

/// The restore's file counts, for --json: `unchanged` were trusted on size and mtime (not read), `verified` were read
/// and matched, `modify` were (partly) rewritten, `restore` were written new.
fn restore_counts(plan: &rustic_core::RestorePlan) -> serde_json::Value {
    let f = &plan.stats.files;
    serde_json::json!({"restore": f.restore, "unchanged": f.unchanged, "verified": f.verified, "modify": f.modify})
}

/// Restore snapshot `id` completely into `dir` (deleting what isn't in it) and record it as the folder's base.
fn pull_snapshot(s: &Session, repo: &Repo, id: &str, here: &MadeDir, out: &mut Out) -> Result<()> {
    let dir = here.path.as_path();
    let snap = snapshot(repo, id)?;
    // (a malformed skipped-files record refuses before anything is changed, #1093)
    skip_record(&snap)?;
    dest_root(dir)?;
    let node = repo.node_from_snapshot_and_path(&snap, VOL).map_err(|e| said!(e, "{e}"))?;
    let mut ls_opts = LsOptions::default();
    ls_opts.recursive = true;
    let ls = repo.ls(&node, &ls_opts).map_err(|e| said!(e, "{e}"))?;
    still_there(s.c, here, "", None, "to-restore")?;
    check_case_collisions(repo, &node, dir, true)?;
    let dest = Destination::new(dest_root(dir)?, false)?;
    let mut ropts = RestoreOptions::default();
    ropts.delete = true;
    let left_out = places::left_out(dir, true, ls.clone().filter_map(|r| r.ok()).map(|e| e.0))?;
    let ls = ls.filter(move |r| !r.as_ref().is_ok_and(|(p, _)| left_out.contains(p)));
    let first_write = || {
        still_there(s.c, here, "", None, "to-write")?;
        places::still(dir)?;
        #[cfg(feature = "test-index-hooks")]
        test_pause("SBCLOUD_TEST_PAUSE_FIRST_WRITE");
        Ok(())
    };
    let (counts, _, stamp) = restore_folder(s, repo, Some(dir), None, dir, &snap, ls, &dest, &mut ropts, false, 0, &first_write, out)?;
    out.put("restore_files", counts);
    say_not_set(&dest, NotSet::default(), out);
    report_stale(&snap, "", out)?;
    places::stayed_while_written(dir)?;
    record_of(s.c, here, "", None, FolderState { base: id.to_string(), restored_before: stamp.map(|t| t.to_string()), ..Default::default() })?;
    out.put("pulled", id);
    Ok(())
}

/// Refuse a snapshot that isn't on the volume: a removed one's file may linger in this machine's cache.
fn stored(s: &Session, id: &str) -> Result<()> {
    if !repair::snapshot_exists(s, id)? {
        bail!("snapshot {} isn't in the volume (removed from history?)", short(id));
    }
    Ok(())
}

/// A revision: HEAD, HEAD~N (along parents), base:DIR, or a full/short snapshot id.
fn resolve_rev(s: &Session, rev: &str) -> Result<String> {
    with_trees!(s, repo => {
    if let Some(d) = rev.strip_prefix("base:") {
        let d = if d.is_empty() { "." } else { d };
        let d = std::fs::canonicalize(d).at("can't look at", Path::new(d))?;
        settle(s, &d, false, false, true)?;
        let id = match sparse_of(s, &d)? {
            Some((_, pb)) => pb,
            None => base_of(s.c, &d).ok_or_else(|| anyhow!("{} has never been synced", d.display()))?,
        };
        if id != NO_BASE {
            s.not_forgotten(&id)?;
            stored(s, &id)?;
            refuse_incomplete(s, &snapshot(repo, &id)?)?;
        }
        return Ok(id);
    }
    let (head_part, back) = match rev.split_once('~') {
        Some((h, n)) => (h, n.parse::<usize>().map_err(|_| anyhow!("bad revision {rev}"))?),
        None => (rev, 0),
    };
    let id = if head_part == "HEAD" {
        s.head()?.head.clone().ok_or_else(|| anyhow!("nothing pushed yet"))?.snapshot
    } else {
        // (a snapshot id or a prefix of one, in hex: rustic's other forms, `latest` among them, would pick by time
        //  among every snapshot stored, a failed push's included)
        if head_part.is_empty() || !head_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("bad revision {rev}: use HEAD, HEAD~N, base:DIR or a snapshot id");
        }
        let id = repo.get_snapshot_from_str(head_part, |_| true).map_err(|e| said!(e, "{e}"))?.id.to_hex().to_string();
        s.not_forgotten(&id)?;
        stored(s, &id)?;
        id
    };
    s.not_forgotten(&id)?;
    // (~N: along HEAD's visible history, as `log` lists it)
    let mut cur = snapshot(repo, &id)?;
    for _ in 0..back {
        let (next, gap) = history_step(s, repo, &cur)?;
        cur = next.ok_or_else(|| if gap { anyhow!("{rev}: history is shorter {HISTORY_REMOVED}") } else { anyhow!("{rev}: history is shorter") })?;
    }
    // (the snapshot the revision ends at, however it was reached (HEAD, ~N, an id, base:), must be a complete one,
    //  #1094 Codex)
    refuse_incomplete(s, &cur)?;
    Ok(cur.id.to_hex().to_string())
    })
}

/// `base:.`, or None when there is none: a folder never synced here, or its base was removed from history or the volume. One that
/// can't be read is an error.
fn base_here(s: &Session) -> Result<Option<String>> {
    let Ok(d) = std::fs::canonicalize(".") else { return Ok(None) };
    settle(s, &d, false, false, true)?;
    let Some(id) = sparse_of(s, &d)?.map(|(_, pb)| pb).or_else(|| base_of(s.c, &d)) else { return Ok(None) };
    if id != NO_BASE && (s.forgotten()?.contains(&id) || !repair::snapshot_exists(s, &id)?) {
        return Ok(None);
    }
    resolve_rev(s, "base:.").map(Some)
}

fn diff(s: &Session, from: Option<&str>, to: Option<&str>, out: &mut Out) -> Result<()> {
    let to = resolve_rev(s, to.unwrap_or("HEAD"))?;
    let from = match from {
        Some(f) => resolve_rev(s, f)?,
        None => base_here(s)?.map_or_else(|| resolve_rev(s, "HEAD~1"), Ok)?,
    };
    with_trees!(s, repo => {
    let (a, b) = (snapshot(repo, &from)?.tree, snapshot(repo, &to)?.tree);
    let changes = repo.diff_trees(Some(a), b).map_err(|e| said!(e, "{e}"))?;
    out.say(format!("{} -> {}: {} change(s)", short(&from), short(&to), changes.len()));
    let mut rows = vec![];
    for c in changes {
        let (kind, line) = match &c {
            rustic_core::TreeChange::Added(p) => ("added", format!("+ {}", strip_vol(p))),
            rustic_core::TreeChange::Removed(p) => ("removed", format!("- {}", strip_vol(p))),
            rustic_core::TreeChange::Modified(p) => ("modified", format!("M {}", strip_vol(p))),
            rustic_core::TreeChange::Renamed { from, to } => ("renamed", format!("R {} -> {}", strip_vol(from), strip_vol(to))),
        };
        out.say(format!("  {line}"));
        rows.push(serde_json::json!({"kind": kind, "change": line}));
    }
    out.put("from", from);
    out.put("to", to);
    out.put("changes", rows);
    Ok(())
    })
}

fn bases(s: &Session, out: &mut Out) -> Result<()> {
    let rows: Vec<serde_json::Value> = rt().block_on(async {
        let mut rows = vec![];
        let list = s.op.list("bases/").await.map_err(|e| said!(e, "{e}"))?;
        for e in list {
            if !e.path().ends_with(".json") { continue; }
            if let Ok(b) = s.op.read(e.path()).await {
                if let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&b.to_vec()) {
                    v["client"] = serde_json::Value::String(e.name().trim_end_matches(".json").to_string());
                    rows.push(v);
                }
            }
        }
        Ok::<_, anyhow::Error>(rows)
    })?;
    for r in &rows {
        out.say(format!("{}  base {}  {}  t={}", &r["client"].as_str().unwrap_or("?")[..8.min(r["client"].as_str().unwrap_or("?").len())],
            short(r["base"].as_str().unwrap_or("?")), r["host"].as_str().unwrap_or("?"), r["time"]));
    }
    out.put("bases", rows);
    Ok(())
}

/// The log lines `SBCLOUD_LOG` turns on, on stderr: every one passed through the credentials' redaction, and none from the
/// request signer (reqsign, any target under it) below info, whose debug and trace lines print the key id, the secret
/// and the session token (#1009 Codex). And, whatever is turned on: the library's word that a backup passed over a tree of its
/// parent is kept (see [`UNREAD_PARENT`]).
struct ScrubLogger(log::LevelFilter);

/// What the library logged last when a backup couldn't load a tree of its parent, for whatever reason: a read that failed, damaged
/// data (in the store or the local cache), a tree no index file names. It has no other sign of it, and goes on as if nothing were there.
/// (This hangs on the module, the level and two words of a log line in the library: rows lk2, lk3 and lk6 are red when a new commit changes them)
static UNREAD_PARENT: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

fn take_unread_parent() -> Option<String> {
    UNREAD_PARENT.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// Installs the logger, once, with the lines up to `lf` shown. False: there is another one, and [`UNREAD_PARENT`] is never set.
fn logger_on(lf: log::LevelFilter) -> bool {
    static ON: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ON.get_or_init(|| {
        let on = log::set_boxed_logger(Box::new(ScrubLogger(lf))).is_ok();
        if on {
            // (warnings always arrive: one of them is needed)
            log::set_max_level(lf.max(log::LevelFilter::Warn));
        }
        on
    })
}

impl log::Log for ScrubLogger {
    fn enabled(&self, m: &log::Metadata) -> bool {
        m.level() <= self.0 && !(m.target().starts_with("reqsign") && m.level() > log::Level::Info)
    }
    fn log(&self, r: &log::Record) {
        // (its other warnings there are none of this: a file that is a folder now, or one whose contents are read again because the
        //  index lacks some of them, "missing blobs in index for unchanged file": the push is right then, and only says "new" of it)
        if r.level() == log::Level::Warn && r.target() == "rustic_core::archiver::parent" {
            let m = r.args().to_string();
            if m.contains("parent tree") {
                *UNREAD_PARENT.lock().unwrap_or_else(|e| e.into_inner()) = Some(m);
            }
        }
        if self.enabled(r.metadata()) {
            let line = redact::scrub(&format!("{} [{}] {}: {}", jiff::Timestamp::now(), r.level(), r.target(), named_in(&r.args().to_string())));
            say_err(&format!("{line}"));
        }
    }
    fn flush(&self) {}
}

fn main() {
    // (first, before anything can panic: a panic's message and where, through the scrubber like every other line; if
    //  the scrubber is held, by a panic inside it, a fixed line without the message rather than a deadlock)
    std::panic::set_hook(Box::new(|info| {
        let _ = writeln!(std::io::stderr(), "{}", redact::scrub_or(&panic_text(info), PANIC_WITHHELD)); // scrub-gate: panic-hook
    }));
    trace("start");
    // (local debugging only: rustic_core's and opendal's own log lines, with times; each scrubbed of the credentials,
    //  and the request signer's capped at info, since its debug lines hold them)
    let lf = std::env::var("SBCLOUD_LOG").map_or(log::LevelFilter::Off, |level| {
        match level.as_str() { "debug" => log::LevelFilter::Debug, "trace" => log::LevelFilter::Trace, _ => log::LevelFilter::Info }
    });
    logger_on(lf);
    let cli = Cli::parse();
    // (sb cloud ships for unix only: the local index that per-file trust needs is unix-only. Elsewhere every pull reads
    //  every file, and an edit made during a pull that keeps size and mtime can still be taken for the pull's write)
    let fast = match fast_pull_on(cli.fast_pull, cli.no_fast_pull, std::env::var("SBCLOUD_FAST_PULL").ok().as_deref()) {
        Ok(f) => f,
        Err(why) => {
            say_err(&format!("sb-cloud: {why}"));
            std::process::exit(2);
        }
    };
    if cli.fast_sync && !cfg!(unix) {
        say_err(&format!("sb-cloud: --fast-sync needs unix (its local index)"));
        std::process::exit(2);
    }
    if let Err(why) = host_from_env() {
        say_err(&format!("sb-cloud: {why}"));
        std::process::exit(2);
    }
    // (before anything is opened, and while there is one thread)
    #[cfg(target_os = "linux")]
    if let Cmd::Push { dir, last_save: Some(_), disk_wait: Some(wait), .. } = &cli.cmd {
        let out = Out { json: cli.json, obj: Default::default(), opened: false };
        limit::split(std::time::Duration::from_secs(u64::from(*wait)), instead(&out, 1, |o| {
            o.put("error", "ended");
            (vec![format!("sb-cloud: {}: {ENDED}. HEAD isn't moved; nothing was committed", dir.display())], None)
        }));
    }
    FAST_PULL.store(fast, std::sync::atomic::Ordering::Relaxed);
    FAST_SYNC.store(cli.fast_sync, std::sync::atomic::Ordering::Relaxed);
    NO_SPACE_CHECK.store(cli.no_space_check, std::sync::atomic::Ordering::Relaxed);
    if cli.progress {
        progress::enable();
    }
    let mut out = Out { json: cli.json, obj: Default::default(), opened: false };
    let is_cat = matches!(cli.cmd, Cmd::Cat { .. });
    let deleting = matches!(cli.cmd, Cmd::Forget { .. } | Cmd::Prune { .. } | Cmd::Squash { .. });
    let code = (|| -> Result<i32> {
        // (no configuration, credentials or repository: only the preset's rules)
        if let Cmd::Forget { show_policy: Some(name), .. } = &cli.cmd {
            let p = retention::Policy::preset(name).expect("a value_parser preset");
            let grace_hours = retention::parse_duration(DEFAULT_GRACE).map_err(|e| anyhow!(e))? / 3600;
            // (v2: exactly these keys; a reader refuses any other set or version. v1, at ba7dae8 only, had
            //  "no_lock_age": true where v2 has "cli_flags")
            out.put("v", 2);
            out.put("policy", name);
            for (k, v) in [("last", p.last), ("hourly", p.hourly), ("daily", p.daily), ("weekly", p.weekly),
                           ("monthly", p.monthly)] {
                out.put(k, v);
            }
            out.put("grace_hours", grace_hours);
            // (what this binary accepts, so a caller can check the flags it passes; not part of the preset)
            out.put("cli_flags", ["--no-lock-age"]);
            out.say(format!("{name}: last {}, hourly {}, daily {}, weekly {}, monthly {}; unreferenced objects kept \
                             {grace_hours} h by default", p.last, p.hourly, p.daily, p.weekly, p.monthly));
            return Ok(0);
        }
        let mut c = conf()?;
        // (a deleting command names its volume: it must be the one the environment names, if any)
        if let Cmd::Forget { name, .. } | Cmd::Prune { name, .. } | Cmd::Squash { name, .. } = &cli.cmd {
            let usage = |msg: &str| -> anyhow::Error { prune::Stop { class: "usage", msg: msg.into(), by: None }.into() };
            if c.vid.is_some() {
                return Err(usage("this is a browser volume (SBCLOUD_VID): forget, prune and squash work on named volumes"));
            }
            if name.is_empty() || !name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '-' || ch == '_') {
                return Err(usage("NAME must be letters, digits, - or _"));
            }
            if std::env::var("SBCLOUD_NAME").is_ok_and(|e| &e != name) {
                return Err(usage("NAME and SBCLOUD_NAME name different volumes; nothing was done"));
            }
            c.name = name.clone();
        }
        let level = match &cli.cmd {
            Cmd::Init | Cmd::Status { dir: None, .. } | Cmd::Bases | Cmd::RepairHead { .. } => None,
            Cmd::Forget { .. } | Cmd::Prune { .. } | Cmd::Squash { .. } => None,
            // (putting a path back checks its files' blobs against the index, so it needs Full; listing the Trash
            //  or planning only reads trees)
            Cmd::Restore { path: Some(_), plan: false } => Some(Level::Full),
            Cmd::Ls { .. } | Cmd::Log { .. } | Cmd::Diff { .. } | Cmd::Rm { .. } | Cmd::Restore { .. } => Some(Level::Trees),
            Cmd::Status { .. } | Cmd::Push { keep_both: false, .. } => Some(Level::Ids),
            Cmd::Push { .. } | Cmd::Pull { .. } | Cmd::Sync { .. } | Cmd::Cat { .. } => Some(Level::Full),
        };
        if let Cmd::Push { dir, .. } = &cli.cmd {
            // (before HEAD is read)
            know_own(&c, dir);
        }
        let s = Session::new(&c, level)?;
        let c = &s;
        // (a writer never starts from a HEAD with no index list (an older client's): what it would name can't be
        //  told from a listing. Refused before anything is written; reads list instead; `repair-head --apply`
        //  migrates the volume)
        let writes = matches!(&cli.cmd, Cmd::Push { plan: false, .. } | Cmd::Sync { plan: false, .. } | Cmd::Rm { plan: false, .. }
            | Cmd::Restore { path: Some(_), plan: false });
        if writes {
            // (the session reads HEAD once: a HEAD problem found here is the command's error, exit 5)
            if let HeadRef { head: Some(h), .. } = c.head()? {
                if legacy_head(h) {
                    // (a HEAD naming a snapshot the volume doesn't have is the deeper problem: exit 5, as ever)
                    if let Ok(false) = repair::snapshot_exists(c, &h.snapshot) {
                        return Err(HeadProblem(format!("HEAD (generation {}) names snapshot {}, which isn't in the volume",
                            h.generation, short(&h.snapshot))).into());
                    }
                    // (and so is one that names a failed push's snapshot)
                    refuse_incomplete_ids(c, Some(&h.snapshot), None)?;
                    return Err(prune::stop_err("head-without-index-list", "HEAD names no index list (written by an older client): \
                        nothing was written. The volume's owner or the hub migrates it with `sb-cloud repair-head --apply`, \
                        while no writer runs"));
                }
            }
        }
        if let Cmd::RepairHead { apply, verify, snapshot, expect_head, expect_covering_id } = &cli.cmd {
            return repair::repair_head(c, *apply, *verify, snapshot.as_deref(), expect_head.as_deref(), expect_covering_id.as_deref(), &mut out);
        }
        match &cli.cmd {
            Cmd::Forget { policy, keep_last, keep_hourly, keep_daily, keep_weekly, keep_monthly, prune, max_unused, d, .. } => {
                let mut p = policy.as_deref().and_then(retention::Policy::preset).unwrap_or_default();
                for (v, slot) in [(keep_last, &mut p.last), (keep_hourly, &mut p.hourly), (keep_daily, &mut p.daily),
                                  (keep_weekly, &mut p.weekly), (keep_monthly, &mut p.monthly)] {
                    if let Some(v) = v { *slot = *v; }
                }
                if p.is_empty() {
                    return Err(prune::Stop { class: "usage", msg: "forget needs --policy or a --keep-* rule that keeps something (squash keeps only HEAD)".into(), by: None }.into());
                }
                let o = prune::Opts { apply: d.apply, prune: *prune, ages: d.ages()?, max_unused: max_unused.clone(), allow_orphaned_history: d.allow_orphaned_history, reclaim: false };
                return prune::run(c, retention::Keep::Policy(p), &o, &mut out);
            }
            Cmd::Prune { max_unused, reclaim, d, .. } => {
                let o = prune::Opts { apply: d.apply, prune: true, ages: d.ages()?, max_unused: max_unused.clone(), allow_orphaned_history: d.allow_orphaned_history, reclaim: *reclaim };
                return prune::run(c, retention::Keep::History, &o, &mut out);
            }
            Cmd::Squash { prune, d, .. } => {
                let o = prune::Opts { apply: d.apply, prune: *prune, ages: d.ages()?, max_unused: "0%".into(), allow_orphaned_history: d.allow_orphaned_history, reclaim: false };
                return prune::run(c, retention::Keep::Squash, &o, &mut out);
            }
            _ => {}
        }
        let r = (|| -> Result<i32> {
            // (push's size limit: its backups skip the files over it (see `plan_skips`); a keep-both merge commits a
            //  tree its backup's skipped-files record can't follow, so there a skip fails the push)
            if let Cmd::Push { skip_larger_than, fail_on_skip, keep_both, .. } = &cli.cmd {
                let default = if cfg!(target_os = "linux") { DEFAULT_SKIP_LIMIT } else { u64::MAX };
                SKIP_LIMIT.store(skip_larger_than.unwrap_or(default), std::sync::atomic::Ordering::Relaxed);
                FAIL_ON_SKIP.store(*fail_on_skip || *keep_both, std::sync::atomic::Ordering::Relaxed);
            }
            if let Cmd::Push { last_save: Some(id), disk_wait: Some(wait), .. } = &cli.cmd {
                let _ = LAST_SAVE.set(LastSave { id: id.clone(), wait: std::time::Duration::from_secs(u64::from(*wait)) });
            }
            if let Cmd::Push { fail_on_empty: true, .. } | Cmd::Sync { fail_on_empty: true, .. } = &cli.cmd {
                FAIL_ON_EMPTY.store(true, std::sync::atomic::Ordering::Relaxed);
            }
            if let Cmd::Push { delete_from_head: Some(n), .. } = &cli.cmd {
                let _ = DELETE_FROM_HEAD.set(*n);
            }
            Ok(match &cli.cmd {
            Cmd::Init => { init(c, &mut out)?; 0 }
            Cmd::Push { dir, plan, force: _, hash, keep_both: true, .. } => match keep_both(c, dir, *plan, *hash, &mut out)? {
                Ok(()) => 0,
                Err(stale) => stale_exit(stale, &mut out),
            },
            Cmd::Push { dir, plan, force, hash, .. } => match push(c, dir, None, *plan, *force, *hash, &mut out)? {
                Ok(()) => 0,
                Err(stale) => stale_exit(stale, &mut out),
            },
            Cmd::Pull { path, to, delete, plan, rev } => { pull(c, path.as_deref(), to.as_deref(), *delete, *plan, rev.as_deref(), &mut out)?; 0 }
            Cmd::Sync { dir, plan, hash, delete_gone, .. } => match sync(c, dir, *plan, *hash, *delete_gone, &mut out)? {
                Ok(()) => 0,
                Err(Both(why, m)) => {
                    say_err(&format!("sb-cloud: {m}"));
                    out.put("error", "both-changed");
                    if let Some(why) = why { out.put("stale_reason", why); }
                    4
                }
            },
            Cmd::Status { dir, hash } => if status(c, dir.as_deref(), *hash, &mut out)? { 0 } else { 4 },
            Cmd::Log { all: true, n, .. } => { log_all(c, *n, &mut out)?; 0 }
            Cmd::Log { path: None, n, .. } => { log(c, *n, &mut out)?; 0 }
            Cmd::Log { path: Some(p), n, .. } => { file_log(c, p, *n, &mut out)?; 0 }
            Cmd::Ls { path, recursive, rev } => { ls(c, path.as_deref(), *recursive, rev.as_deref(), &mut out)?; 0 }
            Cmd::Cat { path, range, rev } => { cat(c, path, range.as_deref(), rev.as_deref())?; 0 }
            Cmd::Rm { path, plan } => match rm(c, path, *plan, &mut out)? {
                Ok(()) => 0,
                Err(stale) => stale_exit(stale, &mut out),
            },
            Cmd::Bases => { bases(c, &mut out)?; 0 }
            Cmd::Diff { from, to } => { diff(c, from.as_deref(), to.as_deref(), &mut out)?; 0 }
            Cmd::Restore { path, plan } => match restore(c, path.as_deref(), *plan, &mut out)? {
                Ok(()) => 0,
                Err(stale) => stale_exit(stale, &mut out),
            },
            Cmd::RepairHead { .. } | Cmd::Forget { .. } | Cmd::Prune { .. } | Cmd::Squash { .. } => unreachable!("handled above"),
        }) })();
        // (a command that failed or stopped (exit 3, 4) on a HEAD naming a snapshot the volume doesn't have: that is a
        //  HEAD problem, exit 5)
        if match &r { Err(e) => e.downcast_ref::<HeadProblem>().is_none(), Ok(code) => *code != 0 } {
            head_replaced(c)?;
        }
        r
    })();
    let code = match code {
        Ok(c) => c,
        Err(e) => {
            let dir = if let Cmd::Push { dir, last_save: Some(_), .. } = &cli.cmd { Some(&**dir) } else { None };
            let (code, said, line) = ended_by(&e, dir, deleting, &mut out);
            say_err(&said);
            line.into_iter().for_each(|l| out.say(l));
            code
        }
    };
    let mut code = code;
    out.put_last();
    put_unseen(&mut out).into_iter().for_each(|l| say_err(&l));
    let head = ended_with(&out);
    // (what can't be written out any more, on a full disk say, isn't all said: no success)
    let said = if is_cat {
        let mut scrubbed_out = std::io::stdout().lock(); // scrub-gate: exit-flush
        scrubbed_out.flush()
    } else {
        out.done()
    };
    let unsaid = UNSAID.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Err(e) = unsaid.map_or(said, Err) {
        say_err(&format!("sb-cloud: writing the output failed: {e}"));
        if code == 0 { code = 1; }
    }
    // (--progress: the final line, with the HEAD the command ended with; after the output, so that it has the program's own exit code)
    progress::done(code, head);
    #[cfg(target_os = "linux")]
    limit::done(code);
    leave(code)
}

/// The HEAD that the answer names: its generation and its version.
fn ended_with(out: &Out) -> Option<(u64, String)> {
    let h = out.obj.get("head")?;
    Some((h.get("generation")?.as_u64()?, h.get("snapshot")?.as_str()?.to_string()))
}

/// Ends the program with `code`, and nothing else first. The usual exit runs what libraries left to do at the end, while the threads of
/// the network client still run: the TLS library clears its random generators then, and a thread that is just using one aborts the
/// program (SIGABRT, 134 to a shell), though all was done and said. Nothing here needs that: every file is written and
/// closed or synced before, and `main` has written out what was printed.
fn leave(code: i32) -> ! {
    #[cfg(unix)]
    // SAFETY: _exit ends the process at once; it takes no pointer and has no precondition.
    unsafe {
        libc::_exit(code)
    }
    #[cfg(not(unix))]
    std::process::exit(code)
}

#[cfg(test)]
mod path_tests {
    #[test]
    fn plain_paths_escape_control_characters() {
        assert_eq!(super::plain_path("a/b c.txt"), "a/b c.txt");
        assert_eq!(super::plain_path("x\ny\r\u{1b}[2J"), "x\\ny\\r\\u{1b}[2J");
        assert_eq!(super::plain_path("caf\u{e9}"), "caf\u{e9}");
    }

    use super::*;

    #[test]
    fn sbcloud_host_is_checked_and_never_falls_back_when_invalid() {
        // (one test owns the variable: tests run in parallel threads of one process)
        for (v, ok) in [("vm-123", true), ("vm_1.example", true), (&"a".repeat(64)[..], true), ("", false), (".hidden", false),
                        ("a b", false), ("../x", false), ("a/b", false), (&"a".repeat(65)[..], false), ("vm\n1", false), ("é", false)] {
            unsafe { std::env::set_var("SBCLOUD_HOST", v) };
            assert_eq!(host_from_env().is_ok(), ok, "{v:?}");
            if ok {
                assert_eq!(host(), v);
            }
        }
        unsafe { std::env::remove_var("SBCLOUD_HOST") };
        assert_eq!(host_from_env(), Ok(None));
        assert!(!host().is_empty());
    }

    #[test]
    #[cfg(unix)]
    fn fast_pull_is_on_by_default_and_flags_win_over_the_environment() {
        assert_eq!(fast_pull_on(false, false, None), Ok(true));
        assert_eq!(fast_pull_on(false, false, Some("1")), Ok(true));
        for off in ["0", "false", "no", "off", " 0 ", "FALSE", "Off", "NO"] {
            assert_eq!(fast_pull_on(false, false, Some(off)), Ok(false), "{off:?}");
        }
        assert_eq!(fast_pull_on(false, true, None), Ok(false));
        assert_eq!(fast_pull_on(true, false, Some("0")), Ok(true));
        assert_eq!(fast_pull_on(false, true, Some("1")), Ok(false));
        assert!(fast_pull_on(true, true, None).is_err());
    }

    #[test]
    fn credential_files_parse_and_refuse_header_breaking_bytes() {
        // (no short values: they are redacted from here on in all of this process's output, other tests' too)
        let base = "access_key_id=PARSEDKEYID01\nsecret_access_key=PARSEDSECRET01\ns3_endpoint=https://e.example\n";
        let c = parse_creds(base).unwrap();
        assert!(!c.contains_key("session_token"));
        let c = parse_creds(&format!("{base}session_token = \"PARSEDTOKEN01\"\r\n")).unwrap();
        assert_eq!(c["session_token"], "PARSEDTOKEN01");
        assert!(!parse_creds(&format!("{base}session_token=\n")).unwrap().contains_key("session_token"));
        for bad in ["session_token=TO\rK", "session_token=TO\0K", "session_token=T\tOK", "secret_access_key=S\u{7f}K", "session_token=TÖK"] {
            let e = parse_creds(&format!("{base}{bad}\n")).expect_err(bad).to_string();
            assert!(e.contains("non-printable") && !e.contains("TO") && !e.contains("TÖK"), "{e}");
        }
        assert!(parse_creds("access_key_id=PARSEDKEYID01\n").is_err());
    }

    #[test]
    fn a_folders_own_xattrs_sync_in_the_user_namespace_only() {
        let a = |n: &str, v: &str| (n.to_string(), v.as_bytes().to_vec());
        let head = vec![a("security.selinux", "label"), a("system.posix_acl_access", "acl"), a("user.xdg.tags", "old")];
        let local = vec![a("user.xdg.tags", "new"), a("user.other", "x")];
        // (an access ACL that can't be read is left out; the other namespaces are kept as they are)
        assert_eq!(
            merged_folder_xattrs(head, local, Some(0o700)),
            vec![a("security.selinux", "label"), a("user.other", "x"), a("user.xdg.tags", "new")]
        );
        assert!(is_user_xattr("user.a") && !is_user_xattr("system.posix_acl_access") && !is_user_xattr("security.selinux"));
    }

    fn acl(entries: &[(u16, u16, u32)]) -> Vec<u8> {
        let mut b = 2u32.to_le_bytes().to_vec();
        for (t, p, i) in entries {
            b.extend_from_slice(&t.to_le_bytes());
            b.extend_from_slice(&p.to_le_bytes());
            b.extend_from_slice(&i.to_le_bytes());
        }
        b
    }

    #[test]
    fn an_access_acl_takes_the_mode_as_chmod_sets_it() {
        const U: u32 = u32::MAX;
        // (u:1234:r-x with a mask, at 0750; chmod u-w gives 0550: owner r-x, mask r-x, others ---, the named user and
        //  the owning group kept as they were)
        let before = acl(&[(1, 7, U), (2, 5, 1234), (4, 5, U), (0x10, 5, U), (0x20, 0, U)]);
        assert_eq!(acl_with_mode(&before, 0o550).unwrap(), acl(&[(1, 5, U), (2, 5, 1234), (4, 5, U), (0x10, 5, U), (0x20, 0, U)]));
        // (chmod 700: the mask closes, the named user's entry stays as written)
        assert_eq!(acl_with_mode(&before, 0o700).unwrap(), acl(&[(1, 7, U), (2, 5, 1234), (4, 5, U), (0x10, 0, U), (0x20, 0, U)]));
        // (without a mask, the owning group's entry takes the group bits)
        let plain = acl(&[(1, 7, U), (4, 5, U), (0x20, 5, U)]);
        assert_eq!(acl_with_mode(&plain, 0o710).unwrap(), acl(&[(1, 7, U), (4, 1, U), (0x20, 0, U)]));
        // (unreadable: none)
        assert!(acl_with_mode(b"acl", 0o700).is_none());
        assert!(acl_with_mode(&acl(&[(1, 7, U)])[..7], 0o700).is_none());
        // (not a valid ACL, as the kernel judges it: none)
        for bad in [
            acl(&[(1, 7, U)]),                                                   // owner only
            acl(&[(1, 7, U), (4, 5, U)]),                                        // no other entry
            acl(&[(4, 5, U), (1, 7, U), (0x20, 5, U)]),                          // out of order
            acl(&[(1, 7, U), (2, 5, 1234), (4, 5, U), (0x20, 0, U)]),           // a named user, no mask
            acl(&[(1, 7, U), (2, 5, 9), (2, 5, 9), (4, 5, U), (0x10, 5, U), (0x20, 0, U)]), // a duplicate named user
            acl(&[(1, 7, U), (1, 7, U), (4, 5, U), (0x20, 0, U)]),               // two owner entries
            acl(&[(1, 7, U), (4, 5, U), (0x40, 5, U), (0x20, 0, U)]),            // an unknown tag
        ] {
            assert!(acl_with_mode(&bad, 0o700).is_none(), "{bad:?}");
        }
        // (merged: HEAD's ACL rewritten for the folder's mode)
        let m = merged_folder_xattrs(vec![("system.posix_acl_access".into(), before)], vec![], Some(0o550));
        assert_eq!(m, vec![("system.posix_acl_access".to_string(), acl(&[(1, 5, U), (2, 5, 1234), (4, 5, U), (0x10, 5, U), (0x20, 0, U)]))]);
    }

    #[test]
    fn make_dirs_reports_only_the_directories_it_made() {
        let d = std::env::temp_dir().join(format!("sbc-make-dirs-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        let make_dirs = |t: &Path| { let mut v = vec![]; super::make_dirs(t, usize::MAX, &mut v).map(|_| v) };
        let paths = |v: Vec<MadeDir>| v.into_iter().map(|m| m.path).collect::<Vec<_>>();
        assert_eq!(paths(make_dirs(&d.join("a/b/c")).unwrap()), [d.join("a"), d.join("a/b"), d.join("a/b/c")]);
        assert_eq!(paths(make_dirs(&d.join("a/b/c/e")).unwrap()), [d.join("a/b/c/e")]);
        assert!(make_dirs(&d.join("a/b")).unwrap().is_empty());
        // (no more than the last levels that were new: one above them that is gone by now isn't made)
        let (mut v, deep) = (vec![], d.join("x/y/z"));
        assert!(super::make_dirs(&deep, 2, &mut v).is_err() && v.is_empty() && !d.join("x").exists());
        assert!(super::make_dirs(&deep, 3, &mut v).is_ok() && v.len() == 3);
        std::fs::write(d.join("f"), "x").unwrap();
        assert!(make_dirs(&d.join("f/g")).is_err());
        // (a made directory replaced since is left; the others go, innermost first)
        let made = make_dirs(&d.join("p/q/r")).unwrap();
        std::fs::remove_dir(d.join("p/q/r")).unwrap();
        std::fs::create_dir(d.join("p/q/r")).unwrap();
        made.iter().rev().for_each(remove_made_dir);
        assert!(d.join("p/q/r").is_dir());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn recorded_modes_map_through_go_encoding() {
        // (Go's bits: dir 1<<31, setuid 1<<23, setgid 1<<22, sticky 1<<20)
        assert_eq!(unix_mode_bits((1 << 31) | 0o755), 0o755);
        assert_eq!(unix_mode_bits((1 << 31) | (1 << 22) | (1 << 20) | 0o775), 0o3775);
        assert_eq!(unix_mode_bits((1 << 23) | 0o755), 0o4755);
        // (a value with the kernel's own special or type bits isn't Go's: they don't count)
        assert_eq!(unix_mode_bits(0o47755), 0o755);
        assert_eq!(unix_mode_bits(0o42775), 0o775);
        for m in [0o700, 0o755, 0o1777, 0o2775, 0o4755, 0o6555] {
            assert_eq!(go_dir_mode(m) & (1 << 31), 1 << 31);
            assert_eq!(unix_mode_bits(go_dir_mode(m)), m, "{m:o}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn utime_parts_normalizes_times_before_1970() {
        let t: jiff::Timestamp = "1969-12-31T23:59:59.25Z".parse().unwrap();
        let p = utime_parts(t);
        assert_eq!((p.tv_sec as i64, p.tv_nsec as i64), (-1, 250_000_000));
        let t: jiff::Timestamp = "2026-12-15T00:00:00.5Z".parse().unwrap();
        let p = utime_parts(t);
        assert_eq!((p.tv_sec as i64, p.tv_nsec as i64), (t.as_second(), 500_000_000));
    }

    #[test]
    fn base64_is_standard_and_padded() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"\xff\xfe\xfd\x00"), "//79AA==");
    }

    /// How the names in a command that a message advises are quoted (rows spp9 and spp10 have a shell read some of them back).
    #[cfg(unix)]
    #[test]
    fn advised_names_are_quoted_for_a_shell() {
        use std::os::unix::ffi::OsStrExt;
        for (name, shown) in [("d", "d"), ("a/b-c_1.txt", "a/b-c_1.txt"), ("--delete", "--delete"), ("my folder", "'my folder'"), ("it's", r"'it'\''s'"), ("a\"b", "'a\"b'"),
            ("$(echo no)", "'$(echo no)'"), ("`echo no`", "'`echo no`'"), ("$HOME", "'$HOME'"), (r"a\b", r"'a\b'"), ("a;b&c|d", "'a;b&c|d'"), ("~", "'~'"), ("*", "'*'"), ("#x", "'#x'"),
            ("!x", "'!x'"), ("=ls", "'=ls'"), ("", "''"), ("é ü", "'é ü'"), ("a\nb", r"$'a\012b'"), ("a\tb'c\\d", r"$'a\011b\'c\\d'"), ("\u{1b}[31m7", r"$'\033[31m7'"), ("é\n", r"$'\303\251\012'")] {
            assert_eq!(word(name.as_ref()), shown);
        }
        assert_eq!(path_word("--delete"), "/--delete");
        assert_eq!(path_word("a b"), "'/a b'");
        let raw = std::ffi::OsStr::from_bytes(b"a\xff'\x017");
        assert_eq!(word(raw), r"$'a\377\'\0017'");
        assert_eq!(dir_cmd("push", Path::new("-x")), "sb-cloud push ./-x");
        assert_eq!(dir_cmd("sync", Path::new("/h/my folder")), "sb-cloud sync '/h/my folder'");
        assert_eq!(pull_cmd(Some("--delete"), "NEW"), "sb-cloud pull /--delete --to NEW");
        assert_eq!(pull_cmd(Some(""), "DIR"), "sb-cloud pull --to DIR");
        assert_eq!(pull_cmd(None, &dir_word(Path::new("/h/it's"))), r"sb-cloud pull --to '/h/it'\''s'");
    }

    /// The place for a new folder that a message names isn't there, and is beside the folder, not in it.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_folder_is_told_by_all_three() {
        let id = "0123456789abcdef".repeat(2);
        assert!(is_tag(&tag_name(&id)));
        for other in ["user.sb-cloud.".to_string(), tag_name(&id[1..]), tag_name(&format!("{id}0")), tag_name(&id.to_uppercase()), format!("trusted.sb-cloud.{id}"), format!("user.x.{id}")] {
            assert!(!is_tag(&other), "{other}");
        }
        let mut is = DirId { inode: 7, born_ns: 9, tag: "new".into(), or_tag: None };
        assert!(is.is((7, Some(9)), "new", &[]));
        for (at, tag) in [((8, Some(9)), "new"), ((7, Some(8)), "new"), ((7, None), "new"), ((7, Some(u64::MAX)), "new"), ((7, Some(9)), "old"), ((7, Some(9)), "")] {
            assert!(!is.is(at, tag, &[]), "{at:?} {tag}");
        }
        is.or_tag = Some("old".into());
        assert!(is.is((7, Some(9)), "old", &[]) && is.is((7, Some(9)), "new", &[]) && !is.is((8, Some(9)), "old", &[]) && is.is((7, Some(9)), "noted", &["noted".into()]) && !is.is((7, Some(9)), "other", &["noted".into()]));
        // (a mark's, where the folder had no tag: the time it was made and the very mount. A folder that was made anew on that mount can have the same number)
        let told = |tags, mount| Told { inode: 7, born: Some(9), tags, mount };
        let now = |born, tag, mount| Now { inode: 7, born, tag, mount };
        assert!(same_one(&told(None, Some("b:1")), &now(Some(9), None, Some("b:1"))) && same_one(&told(None, Some("b:1")), &now(Some(9), Some("x"), Some("b:1"))));
        assert!(!same_one(&told(None, Some("b:1")), &now(Some(8), None, Some("b:1"))) && !same_one(&told(None, Some("b:1")), &now(None, None, Some("b:1"))));
        assert!(!same_one(&Told { born: None, ..told(None, Some("b:1")) }, &now(Some(9), None, Some("b:1"))) && !same_one(&Told { born: None, ..told(None, Some("b:1")) }, &now(None, None, Some("b:1"))));
        assert!(!same_one(&told(None, Some("b:1")), &now(Some(9), None, Some("b:2"))) && !same_one(&told(None, None), &now(Some(9), None, None)));
        assert!(same_one(&told(Some(vec!["t"]), None), &now(Some(9), Some("t"), None)) && !same_one(&told(Some(vec!["t"]), Some("b:1")), &now(Some(9), None, Some("b:1"))));
        assert!(!same_one(&told(Some(vec![]), None), &now(Some(9), None, None)) && !same_one(&Told::default(), &Now::default()));
        // (an entry of an earlier version has neither field, and one written now is read as it was)
        let old: FolderState = serde_json::from_str(r#"{"base":"b","client":"c"}"#).unwrap();
        assert!(old.folder.is_none() && !old.old_tag && old.not.is_none());
        let now = FolderState { folder: Some(is.clone()), old_tag: true, not: Some(NotBy::Another), ..old };
        let read: FolderState = serde_json::from_str(&serde_json::to_string(&now).unwrap()).unwrap();
        assert!(read.folder == Some(is) && read.old_tag && read.not.is_none());
    }

    #[test]
    fn advised_places_are_free() {
        let d = std::env::temp_dir().join(format!("sbc-beside-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("OLD/d")).unwrap();
        assert_eq!(beside(&d.join("S"), "NEW"), d.join("NEW"));
        assert_eq!(beside(&d.join("OLD"), "OLD"), d.join("OLD-2"));
        std::fs::write(d.join("OLD-2"), "").unwrap();
        assert_eq!(beside(&d.join("OLD"), "OLD"), d.join("OLD-3"));
        assert_eq!(beside(Path::new("/"), "NEW"), free(Path::new("/"), "NEW"));
        assert_eq!(pull_new(Some("a"), &d.join("S"), "NEW"), format!("`{}`", pull_cmd(Some("a"), &dir_word(&d.join("NEW")))));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(d.join("OLD"), std::fs::Permissions::from_mode(0o555)).unwrap();
            let said = pull_new(None, &d.join("OLD/S"), "NEW");
            assert_eq!(said.contains("or another place where nothing is yet"), unsafe { libc::geteuid() } != 0, "{said}");
            std::fs::set_permissions(d.join("OLD"), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// No other text puts a name into a command by itself.
    #[test]
    fn advised_commands_are_made_in_one_place() {
        use clap::CommandFactory;
        let verbs: Vec<String> = Cli::command().get_subcommands().map(|c| c.get_name().to_string()).chain(["{verb}".into()]).collect();
        let mut found = vec![];
        for src in [include_str!("main.rs"), include_str!("access.rs"), include_str!("index.rs"), include_str!("keyring.rs"), include_str!("limit.rs"), include_str!("marker.rs"), include_str!("places.rs"), include_str!("progress.rs"),
            include_str!("prune.rs"), include_str!("refusal.rs"), include_str!("repair.rs"), include_str!("retention.rs")] {
            // (a text goes on in the next line after a backslash)
            let mut text = String::new();
            for line in src.lines() {
                match line.strip_suffix('\\') {
                    Some(l) => text.push_str(if text.ends_with('\n') || text.is_empty() { l } else { l.trim_start() }),
                    None => { text.push_str(if text.ends_with('\n') || text.is_empty() { line } else { line.trim_start() }); text.push('\n'); }
                }
            }
            for (at, _) in text.match_indices("sb-cloud ").map(|(i, m)| (i + m.len(), m)).chain(text.match_indices('`').map(|(i, m)| (i + 1, m))) {
                let cmd = text[at..].split(['`', '"', '\n']).next().unwrap();
                if cmd.contains('{') && verbs.iter().any(|v| cmd.strip_prefix(v.as_str()).is_some_and(|r| r.starts_with([' ', '{']))) {
                    found.push(cmd.to_string());
                }
            }
        }
        assert_eq!(found, ["{verb} {name}", "pull {path}--to {to}"]);
    }

    #[test]
    fn norm_rel_drops_dots_and_refuses_parents() {
        assert_eq!(norm_rel(".").unwrap(), "");
        assert_eq!(norm_rel("./").unwrap(), "");
        assert_eq!(norm_rel("/").unwrap(), "");
        assert_eq!(norm_rel("").unwrap(), "");
        assert_eq!(norm_rel("./d//x/").unwrap(), "d/x");
        assert_eq!(norm_rel("/d/./x").unwrap(), "d/x");
        assert!(norm_rel("d/..").is_err());
        assert!(norm_rel("../x").is_err());
        assert!(norm_rel("a/../b").is_err());
        assert_eq!(norm_rel("a..b/.x").unwrap(), "a..b/.x");
    }

    #[test]
    fn the_own_rule_needs_both_times_before_the_racy_bound() {
        let b = 10 * index::RACY_NS;
        assert!(before_racy(b - 1, b - 1, Some(b)));
        assert!(!before_racy(b, b - 1, Some(b)));
        assert!(!before_racy(b - 1, b, Some(b)));
        assert!(!before_racy(b + 5, b + 5, Some(b)));
        // (no bound: a snapshot without a backup summary never vouches by its nodes' own inodes and ctimes)
        assert!(!before_racy(0, 0, None));
    }

    #[test]
    fn the_shortcut_never_proves_a_file_changed_in_the_same_tick_as_its_proof() {
        // (a coarse-ctime filesystem: a same-size rewrite in the same tick keeps ctime and mtime, so the stat is
        //  identical; only the racy window tells it apart)
        let t = 100 * index::RACY_NS;
        let stat = |c: i64, m: i64| index::Rec { ino: 9, ctime_ns: c, size: 4, mtime_ns: m, content: [3; 32], recorded_ns: 0 };
        let rec = |s: index::Rec| index::Rec { recorded_ns: t, ..s };
        // by record: old enough
        let old = stat(t - 3 * index::RACY_NS, t - 4 * index::RACY_NS);
        assert!(file_unchanged(Some(&rec(old)), &old, false, None));
        // by record: the same tick as the proof (within the window): not proven, though the stat is identical
        let same_tick = stat(t - index::RACY_NS / 4, t - index::RACY_NS / 4);
        assert!(!file_unchanged(Some(&rec(same_tick)), &same_tick, false, None));
        // by own ids: old enough before the base backup, yes; in its racy window, no; no backup summary, never
        let bound = Some(t - index::RACY_NS);
        assert!(file_unchanged(None, &old, true, bound));
        let late = stat(t - index::RACY_NS / 2, t - 5 * index::RACY_NS);
        assert!(!file_unchanged(None, &late, true, bound));
        assert!(!file_unchanged(None, &old, true, None));
        // neither: no record, not its own
        assert!(!file_unchanged(None, &old, false, bound));
    }

    #[test]
    fn strip_vol_joins_names_with_slashes() {
        assert_eq!(strip_vol(Path::new("volume/d/a")), "/d/a");
        assert_eq!(strip_vol(Path::new("/volume/d/a")), "/d/a");
        assert_eq!(strip_vol(&Path::new("volume").join("d").join("a")), "/d/a");
        assert_eq!(strip_vol(Path::new("volumes/x")), "/volumes/x");
        assert_eq!(strip_vol(Path::new("volume")), "/");
    }
}

#[cfg(test)]
mod report_tests {
    use super::*;
    use progress::{Class, Entry, Report, REPORT_CAP};

    fn report(kind: ReportKind, paths: &[&str], class: Class) -> FileReport {
        let mut r = Report::default();
        for p in paths {
            r.add(Entry { path: Some(p.to_string()), class });
        }
        FileReport { kind, report: r.sorted(), dir: "/home/user".into() }
    }

    /// The output a failed command writes: main's handling of the error, then `done`.
    fn output(json: bool, r: FileReport) -> String {
        let mut out = Out { json, obj: Default::default(), opened: false };
        let e: anyhow::Error = r.into();
        out.put("error", redact::scrub(&e.to_string()));
        e.downcast_ref::<FileReport>().expect("a FileReport").put(&mut out);
        let mut w = Vec::new();
        out.done_to(&mut w).unwrap();
        String::from_utf8(w).unwrap()
    }

    /// Every object key in `v`, at any depth.
    fn keys(v: &serde_json::Value, into: &mut Vec<String>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, x) in m {
                    into.push(k.clone());
                    keys(x, into);
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| keys(x, into)),
            _ => {}
        }
    }

    #[test]
    fn the_json_report_lists_paths_as_values_never_keys() {
        let paths = ["a/b", "c d/e.txt", "path_like_a_key", "zq9"];
        for (kind, list, total, class) in [
            (ReportKind::Unreadable, "unreadable", "unreadable_total", Class::Permission),
            (ReportKind::Skipped, "skipped", "skipped_total", Class::TooLarge),
        ] {
            let s = output(true, report(kind, &paths, class));
            let v: serde_json::Value = serde_json::from_str(&s).expect("one JSON object");
            let mut ks = vec![];
            keys(&v, &mut ks);
            ks.sort();
            ks.dedup();
            let mut want = vec!["error", list, total, "path", "class"];
            want.sort();
            assert_eq!(ks, want, "{s}");
            assert_eq!(v[total], 4);
            let got: Vec<(&str, &str)> = v[list].as_array().unwrap().iter()
                .map(|e| (e["path"].as_str().unwrap(), e["class"].as_str().unwrap())).collect();
            assert_eq!(got, paths.iter().map(|p| (*p, class.as_str())).collect::<Vec<_>>());
            // (the message names no file: it goes to stderr and the stored error record)
            assert!(paths.iter().all(|p| !v["error"].as_str().unwrap().contains(p)), "{s}");
        }
    }

    #[test]
    fn the_json_report_keeps_the_first_entries_and_the_total() {
        let names: Vec<String> = (0..REPORT_CAP + 7).map(|i| format!("f{i:04}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let s = output(true, report(ReportKind::Unreadable, &refs, Class::Io));
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["unreadable"].as_array().unwrap().len(), REPORT_CAP);
        assert_eq!(v["unreadable_total"], REPORT_CAP as u64 + 7);
    }

    #[test]
    fn the_plain_summary_names_ten_and_counts_the_rest() {
        let names: Vec<String> = (0..13).map(|i| format!("f{i:02}")).collect();
        let refs: Vec<&str> = names.iter().map(String::as_str).collect();
        let r = report(ReportKind::Unreadable, &refs, Class::Vanished);
        let s = r.summary();
        assert!(s.starts_with("13 file(s) could not be read: f00 (vanished), f01 (vanished)"), "{s}");
        assert!(s.contains("f09 (vanished)") && !s.contains("f10") && s.ends_with(", and 3 more"), "{s}");
        // (plain output: no JSON, the summary only)
        assert_eq!(output(false, r), "");
        let one = report(ReportKind::Skipped, &["big"], Class::TooLarge).summary();
        assert_eq!(one, "1 file(s) are too large: big (too-large)");
    }

    #[test]
    fn a_path_holding_a_credential_is_scrubbed_in_every_form() {
        crate::redact::register("FAKEKEYREPORT77");
        // (a raw copy, one next to characters JSON escapes, and one percent-encoded)
        let paths = ["d/FAKEKEYREPORT77", "q\"\\/FAKEKEYREPORT77", "e/FAKEKEY%52EPORT77"];
        let s = output(true, report(ReportKind::Unreadable, &paths, Class::Permission));
        assert!(!s.contains("FAKEKEYREPORT77") && !s.contains("%52EPORT77") && s.contains("[redacted]"), "{s}");
        let v: serde_json::Value = serde_json::from_str(&s).unwrap();
        assert_eq!(v["unreadable_total"], 3);
        let sum = report(ReportKind::Unreadable, &paths, Class::Permission).summary();
        assert!(!sum.contains("FAKEKEYREPORT77") && sum.contains("[redacted]"), "{sum}");
    }

    #[test]
    fn sizes_parse_with_binary_suffixes() {
        assert_eq!(parse_size("0"), Ok(0));
        assert_eq!(parse_size("1500"), Ok(1500));
        assert_eq!(parse_size("2K"), Ok(2048));
        assert_eq!(parse_size("2k"), Ok(2048));
        assert_eq!(parse_size("3M"), Ok(3 << 20));
        assert_eq!(parse_size("3MB"), Ok(3 << 20));
        assert_eq!(parse_size("3MiB"), Ok(3 << 20));
        assert_eq!(parse_size("1G"), Ok(1 << 30));
        assert_eq!(parse_size("1T"), Ok(1 << 40));
        for bad in ["", "M", "1.5G", "-1", "1X", "1 G B", "99999999999T"] {
            assert!(parse_size(bad).is_err(), "{bad:?} must be refused");
        }
    }

    // (not on macOS: APFS refuses a file name that isn't UTF-8, so the test's setup can't create one)
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn larger_than_lists_regular_files_over_the_limit_only() {
        let d = std::env::temp_dir().join(format!("sbcloud-larger-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("s/t")).unwrap();
        std::fs::write(d.join("small"), vec![0u8; 10]).unwrap();
        std::fs::write(d.join("edge"), vec![0u8; 100]).unwrap();
        std::fs::write(d.join("big"), vec![0u8; 101]).unwrap();
        std::fs::write(d.join("s/t/big2"), vec![0u8; 500]).unwrap();
        // (a symlink to a big file is not followed)
        std::os::unix::fs::symlink(d.join("big"), d.join("link")).unwrap();
        // (a name that isn't UTF-8 keeps its exact bytes, so the backup's source matches it)
        use std::os::unix::ffi::OsStrExt;
        let odd = std::ffi::OsStr::from_bytes(b"s/odd\xff");
        std::fs::write(d.join(odd), vec![0u8; 200]).unwrap();
        let r = larger_than(&d, 100);
        let _ = std::fs::remove_dir_all(&d);
        assert!(r.files.iter().any(|(p, n)| p.as_os_str() == odd && *n == 200));
        let r = Big { files: r.files.into_iter().filter(|(p, _)| p.as_os_str() != odd).collect() };
        assert_eq!(r.files, vec![(PathBuf::from("big"), 101), (PathBuf::from("s/t/big2"), 500)]);
    }

    fn skips(n: usize) -> Skips {
        let node = rustic_core::repofile::Node::new_node(std::ffi::OsStr::new("x"), rustic_core::repofile::NodeType::File, Default::default());
        Skips { limit: 1000, files: (0..n).map(|i| Skipped { rel: format!("d/f{i:04}"), path: PathBuf::from(format!("d/f{i:04}")), size: 2000 + i as u64, head: (i % 2 == 0).then(|| node.clone()) }).collect() }
    }

    fn snap_with(description: Option<String>) -> SnapshotFile {
        let mut s = SnapshotFile::default();
        s.description = description;
        s
    }

    #[test]
    fn a_command_stopped_twice_says_both() {
        // (a stop with a class of its own, and then the folder was replaced: --json has the class, `refused` and why it stopped)
        let e = prune::stop_err("base-not-in-head", "the base isn't in HEAD").context(NoFiles::Swapped("/d".into()));
        assert_eq!(e.downcast_ref::<prune::Stop>().map(|s| s.class), Some("base-not-in-head"));
        let mut out = Out { json: true, obj: Default::default(), opened: false };
        put_stopped(&e, &mut out);
        assert_eq!((out.obj["refused"].as_str(), out.obj["stopped_by"].as_str()), (Some("empty-folder"), Some("the base isn't in HEAD")));
    }

    #[test]
    fn the_skipped_files_record_round_trips_capped_and_a_malformed_one_is_an_error() {
        let k = skips(SKIP_RECORD_CAP + 3);
        let d = k.description();
        assert!(d.starts_with(SKIP_MARKER));
        let r = skip_record(&snap_with(Some(d))).unwrap().expect("a record");
        assert_eq!(r.count, SKIP_RECORD_CAP as u64 + 3);
        assert_eq!(r.kept_count, (SKIP_RECORD_CAP as u64 + 3).div_ceil(2));
        assert_eq!(r.files.len(), SKIP_RECORD_CAP);
        assert_eq!(r.files[0], SkipRecordFile { path: "d/f0000".into(), size: 2000, kept: true });
        assert_eq!(r.files[1].kept, false);
        // (none, or another description: no record)
        assert!(skip_record(&snap_with(None)).unwrap().is_none());
        assert!(skip_record(&snap_with(Some("a note".into()))).unwrap().is_none());
        // (the marker with anything that isn't a valid record: an error, never "nothing skipped")
        for bad in ["", "{", "{}", r#"{"max_file_bytes":1,"count":0,"kept_count":0,"files":[{"path":"a","size":2,"kept":true}]}"#,
                    r#"{"max_file_bytes":1,"count":1,"kept_count":2,"files":[]}"#,
                    r#"{"max_file_bytes":1,"count":1,"kept_count":1,"files":[],"extra":1}"#,
                    // (contradictory counts: fewer listed than min(count, cap), more kept listed than counted, or more
                    //  left out listed than counted)
                    r#"{"max_file_bytes":1,"count":2,"kept_count":1,"files":[{"path":"a","size":2,"kept":true}]}"#,
                    r#"{"max_file_bytes":1,"count":1,"kept_count":0,"files":[{"path":"a","size":2,"kept":true}]}"#,
                    r#"{"max_file_bytes":1,"count":1,"kept_count":1,"files":[{"path":"a","size":2,"kept":false}]}"#] {
            assert!(skip_record(&snap_with(Some(format!("{SKIP_MARKER}{bad}")))).is_err(), "{bad:?} must be refused");
        }
    }

    fn stale_out(snap: &SnapshotFile, rel: &str) -> serde_json::Value {
        let mut out = Out { json: true, obj: Default::default(), opened: false };
        report_stale(snap, rel, &mut out).unwrap();
        let mut w = Vec::new();
        out.done_to(&mut w).unwrap();
        serde_json::from_slice(&w).unwrap()
    }

    #[test]
    fn a_pull_reports_the_kept_files_as_stale_values_never_keys() {
        let snap = snap_with(Some(skips(5).description()));
        let v = stale_out(&snap, "");
        assert_eq!(v["stale_total"], 3);
        let paths: Vec<&str> = v["stale"].as_array().unwrap().iter().map(|e| e["path"].as_str().unwrap()).collect();
        assert_eq!(paths, ["d/f0000", "d/f0002", "d/f0004"]);
        assert!(v["stale"].as_array().unwrap().iter().all(|e| e["class"] == "too-large"));
        let mut ks = vec![];
        keys(&v, &mut ks);
        ks.sort();
        ks.dedup();
        assert_eq!(ks, ["class", "path", "stale", "stale_total"]);
        // (a sub-path pull: only the files under it; none: nothing at all)
        assert_eq!(stale_out(&snap, "d/f0002")["stale_total"], 1);
        assert_eq!(stale_out(&snap, "d")["stale_total"], 3);
        assert_eq!(stale_out(&snap, "e"), serde_json::json!({}));
        assert_eq!(stale_out(&snap, "d/f000"), serde_json::json!({}));
        assert_eq!(stale_out(&snap_with(None), ""), serde_json::json!({}));
    }

    #[test]
    fn a_sub_path_pull_says_incomplete_when_the_record_leaves_out_kept_files() {
        // (103 skipped, the even ones kept: d/f0100 and d/f0102 are kept but not in the record's first 100)
        let snap = snap_with(Some(skips(SKIP_RECORD_CAP + 3).description()));
        for rel in ["d/f0100", "d", "e"] {
            assert_eq!(stale_out(&snap, rel)["stale_incomplete"], true, "{rel}");
        }
        assert_eq!(stale_out(&snap, "d/f0100").get("stale_total"), None);
        assert_eq!(stale_out(&snap, "d")["stale_total"], 50);
        // (a whole pull counts them all; nothing incomplete)
        let whole = stale_out(&snap, "");
        assert_eq!(whole["stale_total"], 52);
        assert_eq!(whole.get("stale_incomplete"), None);
        // (a record that lists every kept file: never incomplete, even when it leaves out files that weren't kept)
        let mut k = skips(SKIP_RECORD_CAP + 2);
        k.files[SKIP_RECORD_CAP].head = None;
        assert_eq!(stale_out(&snap_with(Some(k.description())), "d/f0100"), serde_json::json!({}));
    }

    #[test]
    fn a_stale_path_holding_a_credential_is_scrubbed() {
        crate::redact::register("FAKEKEYSTALE55");
        let mut k = skips(1);
        k.files[0].rel = "x/FAKEKEYSTALE55".into();
        let s = stale_out(&snap_with(Some(k.description())), "").to_string();
        assert!(!s.contains("FAKEKEYSTALE55") && s.contains("[redacted]"), "{s}");
        let (list, _) = k.report();
        assert!(!serde_json::Value::Array(list).to_string().contains("FAKEKEYSTALE55"));
    }

    #[test]
    fn a_kept_file_the_push_refuses_is_recorded_with_its_class() {
        let _g = progress::TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner());
        progress::collect_start(Path::new("/f"), VOL);
        let e = refuse_kept("/f/big".into());
        assert_eq!(e.context_value("path"), Some("/f/big"));
        let _ = kept_vanished(Path::new("/f/gone"));
        let _ = kept_replaced(Path::new("/f/dir"));
        assert_eq!(progress::refused("/f/big"), Some(Class::TooLarge));
        assert_eq!(progress::refused("/f/gone"), Some(Class::Vanished));
        assert_eq!(progress::refused("/f/dir"), Some(Class::NotAFile));
        assert_eq!(progress::refused("/f/other"), None);
    }
}

#[cfg(test)]
mod skip_iter_tests {
    use super::*;
    use rustic_core::repofile::{Node, NodeType};

    fn node(name: &str, t: NodeType, size: u64) -> Node {
        let mut n = Node::new_node(std::ffi::OsStr::new(name), t, Default::default());
        n.meta.size = size;
        n
    }

    fn link() -> NodeType {
        NodeType::from_link(Path::new("elsewhere"))
    }

    fn entry(p: &str, t: NodeType) -> rustic_core::RusticResult<rustic_core::ReadSourceEntry<()>> {
        let name = Path::new(p).file_name().unwrap().to_str().unwrap();
        Ok(rustic_core::ReadSourceEntry { path: PathBuf::from(p), node: node(name, t, 1), open: Some(()) })
    }

    /// (path, "kept" | "read" | "dir" | "root" | "vanished" | "replaced") for each item
    fn walk(entries: Vec<rustic_core::RusticResult<rustic_core::ReadSourceEntry<()>>>, skip: &[(&str, bool)], root_node: bool) -> Vec<(String, &'static str)> {
        let skip: BTreeMap<PathBuf, Option<Node>> = skip.iter().map(|(p, kept)| {
            let name = Path::new(p).file_name().unwrap().to_str().unwrap();
            (PathBuf::from(p), kept.then(|| node(name, NodeType::File, 999)))
        }).collect();
        let rn = root_node.then(|| node("volume", NodeType::Dir, 0));
        SkipIter::new(entries.into_iter(), PathBuf::from("/r"), rn, Box::new(|| None), std::sync::Arc::new(skip)).map(|i| match i {
            Ok(e) => {
                let kind = match &e.open {
                    Some(SkipOpen::Refuse(_)) => { assert_eq!(e.node.meta.size, 999, "HEAD's node"); "kept" }
                    Some(SkipOpen::Read(())) => "read",
                    None if e.path == Path::new("/r") => "root",
                    None => "dir",
                };
                (e.path.to_string_lossy().into_owned(), kind)
            }
            Err(e) => {
                // (which refusal, by the marker its message carries for people; the class is recorded by path)
                let log = e.display_log();
                let kind = if log.contains(KEPT_VANISHED) {
                    "vanished"
                } else if log.contains(KEPT_REPLACED) {
                    "replaced"
                } else {
                    panic!("unexpected error {log}")
                };
                (e.context_value("path").unwrap().to_string(), kind)
            }
        }).collect()
    }

    #[test]
    fn kept_files_the_walk_no_longer_yields_keep_heads_node_in_their_place() {
        let mut dir = entry("/r/a", NodeType::Dir).unwrap();
        dir.open = None;
        let got = walk(vec![Ok(dir), entry("/r/a/x", NodeType::File), entry("/r/b", NodeType::File), entry("/r/c", NodeType::File)],
            &[("/r/a/big", true), ("/r/b", true), ("/r/gone/f", true), ("/r/new", false), ("/r/z", true)], true);
        assert_eq!(got, vec![
            ("/r".into(), "root"),
            ("/r/a".into(), "dir"),
            ("/r/a/big".into(), "kept"),   // (removed after the plan: HEAD's node, in path order)
            ("/r/a/x".into(), "read"),
            ("/r/b".into(), "kept"),       // (still there: HEAD's node)
            ("/r/c".into(), "read"),
            ("/r/gone/f".into(), "vanished"), // (its folder is gone too: an error, the strict backup refuses)
            ("/r/z".into(), "kept"),       // (after the last entry, at the root)
        ]);
    }

    #[test]
    fn a_kept_path_that_is_now_a_folder_or_a_link_is_an_error_never_committed_as_kept() {
        // (a folder at a kept file's path: an error in its place, with everything below it left out; the strict
        //  backup refuses, so the folder is never committed while HEAD's file is reported kept)
        let mut dir = entry("/r/k", NodeType::Dir).unwrap();
        dir.open = None;
        let got = walk(vec![Ok(dir), entry("/r/k/f", NodeType::File), entry("/r/m", NodeType::File)], &[("/r/k", true)], false);
        assert_eq!(got, vec![("/r/k".into(), "replaced"), ("/r/m".into(), "read")]);
        // (a link, or anything else but a regular file, at a kept file's path: the same)
        let got = walk(vec![entry("/r/k", link()), entry("/r/m", NodeType::File)], &[("/r/k", true)], false);
        assert_eq!(got, vec![("/r/k".into(), "replaced"), ("/r/m".into(), "read")]);
        // (a file HEAD lacks (left out) that is a link now: just the new link, which the report doesn't call kept)
        let got = walk(vec![entry("/r/k", link())], &[("/r/k", false)], false);
        assert_eq!(got, vec![("/r/k".into(), "read")]);
    }

    #[test]
    fn a_kept_file_whose_folder_became_a_link_is_an_error_never_a_second_entry() {
        // (the walk yields the link `d`; `d/big` starts with `/r/d` but `d` is no open folder: placing HEAD's node
        //  there would make a second entry named `d`, a folder, beside the link)
        let got = walk(vec![entry("/r/d", link()), entry("/r/e", NodeType::File)], &[("/r/d/big", true)], true);
        assert_eq!(got, vec![("/r".into(), "root"), ("/r/d".into(), "read"), ("/r/d/big".into(), "vanished"), ("/r/e".into(), "read")]);
        // (the same at the end of the walk, and with a file of that name)
        let got = walk(vec![entry("/r/d", link())], &[("/r/d/big", true)], false);
        assert_eq!(got, vec![("/r/d".into(), "read"), ("/r/d/big".into(), "vanished")]);
        let got = walk(vec![entry("/r/d", NodeType::File)], &[("/r/d/big", true)], false);
        assert_eq!(got, vec![("/r/d".into(), "read"), ("/r/d/big".into(), "vanished")]);
        // (a folder still open deeper down: the kept file goes into its own folder, an ancestor of the open one)
        let mut a = entry("/r/a", NodeType::Dir).unwrap();
        a.open = None;
        let mut b = entry("/r/a/b", NodeType::Dir).unwrap();
        b.open = None;
        let got = walk(vec![Ok(a), Ok(b), entry("/r/a/b/x", NodeType::File), entry("/r/z", NodeType::File)], &[("/r/a/c", true)], false);
        assert_eq!(got, vec![("/r/a".into(), "dir"), ("/r/a/b".into(), "dir"), ("/r/a/b/x".into(), "read"), ("/r/a/c".into(), "kept"), ("/r/z".into(), "read")]);
    }

    #[test]
    fn an_empty_or_all_skipped_folder_still_yields_the_volume_root() {
        assert_eq!(walk(vec![], &[], true), vec![("/r".into(), "root")]);
        assert_eq!(walk(vec![entry("/r/f", NodeType::File)], &[("/r/f", false)], true), vec![("/r".into(), "root")]);
    }
}

/// Backups, pulls and the merge check against a repository in memory (no network, no credentials): the races are
/// played at the `before-archive` point, between a backup's planning and its walk.
#[cfg(test)]
mod disk_full_tests {
    use super::*;

    /// A disk without room is told from every other error, however it was wrapped, and the local index's vague texts count only when
    /// the disk has none.
    #[test]
    fn only_a_disk_without_room_is_one() {
        let os = |n: i32| anyhow::Error::from(std::io::Error::from_raw_os_error(n)).context("can't write the record").context("the push");
        #[cfg(unix)]
        for n in [libc::ENOSPC, libc::EDQUOT] {
            assert!(no_space(&os(n)), "{n}");
            assert!(no_space(&anyhow!("backup: {}", std::io::Error::from_raw_os_error(n))), "{n}, as text");
        }
        #[cfg(unix)]
        for n in [libc::EACCES, libc::EIO, libc::EROFS, libc::ENOENT, libc::EFBIG] {
            assert!(!no_space(&os(n)), "{n}");
            assert!(!no_space(&anyhow!("backup: {}", std::io::Error::from_raw_os_error(n))), "{n}, as text");
        }
        assert!(no_space(&anyhow!("the local index: database or disk is full")));
        assert!(!no_space(&anyhow!("someone pushed first")));
        // (this machine's disk has room, or no row here would run)
        assert!(!none_free(Path::new(".")));
        // (and one that can't be asked isn't full)
        assert!(!none_free(Path::new("no/such/place")));
    }
}

#[cfg(test)]
mod repo_tests {
    use super::*;
    use rustic_core::{BytesList, FileType, Id, ReadBackend, RusticResult, WriteBackend};

    /// A repository's files in memory.
    #[derive(Debug, Default)]
    struct Mem(std::sync::RwLock<BTreeMap<(String, String), (Id, bytes::Bytes)>>);

    thread_local! {
        /// Set: this thread's deletes are refused, as every repository but forget's, prune's and squash's refuses them
        /// (`prune::Guarded`), and as a VM's create-only credentials do.
        static MEM_REFUSES_DELETES: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    }

    fn key(tpe: FileType, id: &Id) -> (String, String) {
        (tpe.dirname().to_string(), id.to_hex().to_string())
    }

    fn missing(id: &Id) -> Box<rustic_core::RusticError> {
        rustic_core::RusticError::new(rustic_core::ErrorKind::Backend, "no such file {id}").attach_context("id", id.to_string())
    }

    impl ReadBackend for Mem {
        fn location(&self) -> String {
            "memory".into()
        }
        fn list_with_size(&self, tpe: FileType) -> RusticResult<Vec<(Id, u32)>> {
            Ok(self.0.read().unwrap().iter().filter(|((t, _), _)| t == tpe.dirname()).map(|(_, (id, b))| (*id, b.len() as u32)).collect())
        }
        fn read_full(&self, tpe: FileType, id: &Id) -> RusticResult<bytes::Bytes> {
            self.0.read().unwrap().get(&key(tpe, id)).map(|(_, b)| b.clone()).ok_or_else(|| missing(id))
        }
        fn read_partial(&self, tpe: FileType, id: &Id, _cacheable: bool, offset: u32, length: u32) -> RusticResult<bytes::Bytes> {
            let b = self.read_full(tpe, id)?;
            Ok(b.slice(offset as usize..(offset + length) as usize))
        }
        fn warmup_path(&self, tpe: FileType, id: &Id) -> String {
            format!("{}/{}", tpe.dirname(), id.to_hex().as_str())
        }
    }

    impl WriteBackend for Mem {
        fn create(&self) -> RusticResult<()> {
            Ok(())
        }
        fn write_bytes(&self, tpe: FileType, id: &Id, _cacheable: bool, content: BytesList) -> RusticResult<()> {
            let mut v = Vec::new();
            for b in content.slice() {
                v.extend_from_slice(b);
            }
            self.0.write().unwrap().insert(key(tpe, id), (*id, v.into()));
            Ok(())
        }
        fn remove(&self, tpe: FileType, id: &Id, _cacheable: bool) -> RusticResult<()> {
            if MEM_REFUSES_DELETES.with(std::cell::Cell::get) {
                return Err(rustic_core::RusticError::new(rustic_core::ErrorKind::Backend, "Deletes are refused here (test)."));
            }
            // (as create-only storage, the CLI's (#1044): every removal refused, with its code)
            if CREATE_ONLY.load(std::sync::atomic::Ordering::SeqCst) {
                return Err(s3::create_only_refusal(&id.to_hex()));
            }
            self.0.write().unwrap().remove(&key(tpe, id)).map(|_| ()).ok_or_else(|| missing(id))
        }
    }

    /// Mem refuses removals while set (tests holding serial() only).
    static CREATE_ONLY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    /// A new volume's config caps both pack kinds' targets at 8 MiB: the number itself, so changing it is a decision.
    #[test]
    fn a_new_volume_caps_its_packs() {
        let be: std::sync::Arc<dyn rustic_core::WriteBackend> = std::sync::Arc::new(Mem::default());
        let repo = Repository::new(&RepositoryOptions::default().no_cache(true), &rustic_core::RepositoryBackends::new(be, None)).unwrap();
        // (the function init creates with)
        let repo = create_volume(repo, &Credentials::password("unit-pw")).unwrap();
        let c = repo.config();
        assert_eq!(c.datapack_size_limit, Some(8_388_608));
        assert_eq!(c.treepack_size_limit, Some(8_388_608));
    }

    /// The cap is what ends a data pack: with the starting target raised to 256 MiB (as a volume of many TB would have
    /// grown to), the largest pack of 80 MB of new data is 8 MiB plus at most one 8 MiB chunk and the header; the same
    /// push without the cap makes a larger one (so the check can tell). Data only: the tree limit's enforcement is
    /// rustic's same code, not exercised here.
    #[test]
    fn the_cap_ends_a_data_pack_whose_target_is_larger() {
        struct Gone(PathBuf);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = std::env::temp_dir().join(format!("sbcloud-unit-packcap-{}", std::process::id()));
        let _gone = Gone(dir.clone());
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // (random, so nothing compresses or repeats)
        let mut data = vec![0u8; 80_000_000];
        std::io::Read::read_exact(&mut std::fs::File::open("/dev/urandom").unwrap(), &mut data).unwrap();
        std::fs::write(dir.join("big"), &data).unwrap();
        drop(data);
        let largest = |config: ConfigOptions| {
            let be = std::sync::Arc::new(Mem::default());
            let backends = rustic_core::RepositoryBackends::new(be.clone(), None);
            let repo = Repository::new(&RepositoryOptions::default().no_cache(true), &backends).unwrap()
                .init(&Credentials::password("unit-pw"), &KeyOptions::default(), &config.set_datapack_size(bytesize::ByteSize::mib(256))).unwrap()
                .to_indexed_ids().unwrap();
            let paths = PathList::from_string(dir.to_str().unwrap()).unwrap().sanitize().unwrap();
            repo.backup(&BackupOptions::default(), &paths, SnapshotFile::default()).unwrap();
            let packs = be.list_with_size(FileType::Pack).unwrap();
            assert!(packs.iter().map(|(_, n)| u64::from(*n)).sum::<u64>() > 80_000_000, "the data was stored");
            packs.iter().map(|(_, n)| *n).max().unwrap()
        };
        let (capped, uncapped) = (largest(new_volume_config()), largest(ConfigOptions::default().set_datapack_size_limit(bytesize::ByteSize::gib(1))));
        // (a pack open for 5 minutes ends too, whatever its size: a push that slow makes either check fail)
        let bound = 17 * 1024 * 1024;
        assert!((8_388_608..=bound).contains(&capped), "the largest pack is {capped} bytes with the cap (or the push took over 5 minutes)");
        assert!(uncapped > bound, "without the cap the largest pack is only {uncapped} bytes: this test can't tell (or the push took over 5 minutes)");
    }

    /// A volume in memory: its repository and a folder state of its own.
    struct Vol {
        be: std::sync::Arc<Mem>,
        key: rustic_core::repofile::MasterKey,
        c: Conf,
        tmp: PathBuf,
    }

    /// The error init's re-read is for, from rustic itself: a second create of a volume that is there fails, and the
    /// store, read again, holds the config, so it's "already there"; the first create's config is untouched. On an
    /// empty store there is none to find, and the same error stays an error.
    #[test]
    fn a_second_real_create_fails_and_the_store_shows_the_volume() {
        fn open(be: &std::sync::Arc<Mem>) -> Repository<()> {
            let backends = rustic_core::RepositoryBackends::new(be.clone(), None);
            Repository::new_with_progress(&RepositoryOptions::default().no_cache(true), &backends, progress::JsonBars).unwrap()
        }
        let there = |be: &std::sync::Arc<Mem>| open(be).config_id().map(|c| c.is_some()).map_err(|e| said!(e, "{e}"));
        let create = |be: &std::sync::Arc<Mem>| {
            let key = Credentials::Masterkey(rustic_core::repofile::MasterKey::new());
            open(be).init(&key, &rustic_core::KeyOptions::default(), &rustic_core::ConfigOptions::default()).map(|_| ()).map_err(|e| said!(e, "{e}"))
        };
        let be = std::sync::Arc::new(Mem::default());
        assert!(!there(&be).unwrap(), "an empty store holds no config");
        create(&be).unwrap();
        let before = open(&be).config_id().unwrap().map(|c| format!("{c:?}"));
        let second = create(&be).expect_err("rustic created a second repository over the first");
        assert!(there(&be).unwrap());
        assert!(failed_create(there(&be), second).is_ok(), "a volume that is there wasn't reported so");
        assert_eq!(open(&be).config_id().unwrap().map(|c| format!("{c:?}")), before, "the first config was replaced");
        let second = create(&be).unwrap_err();
        assert!(failed_create(there(&std::sync::Arc::new(Mem::default())), second).is_err(), "an empty store was taken for a volume");
    }

    /// push's size limit for one test, cleared again when it ends.
    struct Limit;
    impl Limit {
        fn set(limit: u64, fail: bool) -> Limit {
            SKIP_LIMIT.store(limit, std::sync::atomic::Ordering::Relaxed);
            FAIL_ON_SKIP.store(fail, std::sync::atomic::Ordering::Relaxed);
            Limit
        }
    }
    impl Drop for Limit {
        fn drop(&mut self) {
            SKIP_LIMIT.store(u64::MAX, std::sync::atomic::Ordering::Relaxed);
            FAIL_ON_SKIP.store(false, std::sync::atomic::Ordering::Relaxed);
            UNIT_HOOK.with(|h| *h.borrow_mut() = None);
        }
    }

    fn serial() -> std::sync::MutexGuard<'static, ()> {
        progress::TEST_SERIAL.lock().unwrap_or_else(|e| e.into_inner())
    }

    impl Vol {
        fn new(name: &str) -> Vol {
            let be = std::sync::Arc::new(Mem::default());
            let key = rustic_core::repofile::MasterKey::new();
            let backends = rustic_core::RepositoryBackends::new(be.clone(), None);
            Repository::new_with_progress(&RepositoryOptions::default().no_cache(true), &backends, progress::JsonBars).unwrap()
                .init(&Credentials::Masterkey(key.clone()), &rustic_core::KeyOptions::default(), &rustic_core::ConfigOptions::default()).unwrap();
            let creds = [("access_key_id", "unit-access-id"), ("secret_access_key", "unit-secret-key"), ("s3_endpoint", "http://127.0.0.1:9")]
                .into_iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
            let c = Conf { name: format!("unit-{name}"), vid: None, bucket: "unit".into(), creds, renewed: None, password: String::new() };
            let tmp = std::env::temp_dir().join(format!("sbcloud-unit-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&tmp);
            std::fs::create_dir_all(&tmp).unwrap();
            Vol { be, key, c, tmp }
        }
        /// The repository, opened now (so it reads every snapshot and tree written so far).
        fn repo(&self) -> Repo {
            let backends = rustic_core::RepositoryBackends::new(self.be.clone(), None);
            Repository::new_with_progress(&RepositoryOptions::default().no_cache(true), &backends, progress::JsonBars).unwrap()
                .open(&Credentials::Masterkey(self.key.clone())).unwrap().to_indexed().unwrap()
        }
        fn session(&self, head: Option<&str>, repo: Option<Repo>) -> Session<'_> {
            let s = Session { c: &self.c, op: self.c.op().unwrap(), head_job: std::sync::Mutex::new(None),
                repo_job: std::sync::Mutex::new(None), head: Default::default(), repo: Default::default(), ids: Default::default(),
                trees: Default::default(), forgotten: Default::default(), stored: Default::default(), uncached: Default::default(), marks: Default::default() };
            let head = head.map(|id| Head { snapshot: id.into(), generation: 1, host: "unit".into(), time: 0, index: vec![], index_missing: false, last_save: None });
            let _ = s.head.set(HeadRef { head, etag: None });
            if let Some(r) = repo {
                let _ = s.repo.set(r);
            }
            s
        }
        fn snapshots(&self) -> usize {
            self.be.list_with_size(FileType::Snapshot).unwrap().len()
        }
        /// A backup of `dir` (a whole folder) with `parent`.
        fn backup(&self, dir: &Path, parent: Option<&str>) -> Result<SnapshotFile> {
            let repo = self.repo();
            let s = self.session(parent, None);
            backup_at_in(&s, &repo, dir, VOL, parent, false, false, false)
        }
        /// The snapshot's entries below /volume, as (path, "file" | "dir" | "link"), in order.
        fn entries(&self, id: &str) -> Vec<(String, &'static str)> {
            let repo = self.repo();
            let snap = snapshot(&repo, id).unwrap();
            let node = repo.node_from_snapshot_and_path(&snap, VOL).expect("the snapshot has /volume");
            assert!(node.is_dir());
            let mut o = LsOptions::default();
            o.recursive = true;
            repo.ls(&node, &o).unwrap().map(|i| {
                let (p, n) = i.unwrap();
                (p.to_string_lossy().into_owned(), if n.is_dir() { "dir" } else if n.is_symlink() { "link" } else { "file" })
            }).collect()
        }
    }

    impl Drop for Vol {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.tmp);
        }
    }

    /// At the backup's `before-archive` point (on this thread): `f(folder)`.
    fn before_archive(f: impl Fn(&Path) + 'static) {
        UNIT_HOOK.with(|h| *h.borrow_mut() = Some(Box::new(move |point, dir| if point == "before-archive" { f(dir) })));
    }

    fn id(s: &SnapshotFile) -> String {
        s.id.to_hex().to_string()
    }

    #[cfg(unix)]
    #[test]
    fn a_kept_file_replaced_by_a_link_or_a_folder_fails_the_push_with_nothing_saved() {
        let _serial = serial();
        for folder in [false, true] {
            let v = Vol::new(&format!("replaced-{folder}"));
            let dir = v.tmp.join("f");
            std::fs::create_dir_all(dir.join("d")).unwrap();
            std::fs::write(dir.join("d/big"), b"12345").unwrap();
            std::fs::write(dir.join("d/small"), b"1").unwrap();
            let s1 = id(&v.backup(&dir, None).unwrap());
            // (it grows past the limit: planned as kept at HEAD's version; then replaced before the walk)
            std::fs::write(dir.join("d/big"), b"1234567890").unwrap();
            let _limit = Limit::set(4, false);
            before_archive(move |d| {
                let big = d.join("d/big");
                std::fs::remove_file(&big).unwrap();
                if folder {
                    std::fs::create_dir(&big).unwrap();
                    std::fs::write(big.join("inside"), b"x").unwrap();
                } else {
                    std::os::unix::fs::symlink("small", &big).unwrap();
                }
            });
            let n = v.snapshots();
            let e = v.backup(&dir, Some(&s1)).expect_err("a replaced kept file must fail the push");
            let r = e.downcast_ref::<FileReport>().expect("a per-file report");
            assert_eq!(r.report.entries, vec![progress::Entry { path: Some("d/big".into()), class: progress::Class::NotAFile }]);
            assert_eq!(v.snapshots(), n, "nothing saved");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_kept_files_folder_replaced_by_a_link_fails_the_push_with_nothing_saved() {
        let _serial = serial();
        let v = Vol::new("parent-link");
        let dir = v.tmp.join("f");
        std::fs::create_dir_all(dir.join("d")).unwrap();
        std::fs::create_dir_all(dir.join("e")).unwrap();
        std::fs::write(dir.join("d/big"), b"12345").unwrap();
        let s1 = id(&v.backup(&dir, None).unwrap());
        std::fs::write(dir.join("d/big"), b"1234567890").unwrap();
        let _limit = Limit::set(4, false);
        before_archive(|d| {
            std::fs::remove_dir_all(d.join("d")).unwrap();
            std::os::unix::fs::symlink("e", d.join("d")).unwrap();
        });
        let n = v.snapshots();
        let e = v.backup(&dir, Some(&s1)).expect_err("a kept file whose folder became a link must fail the push");
        let r = e.downcast_ref::<FileReport>().expect("a per-file report");
        assert_eq!(r.report.entries, vec![progress::Entry { path: Some("d/big".into()), class: progress::Class::Vanished }]);
        assert_eq!(v.snapshots(), n, "nothing saved (no snapshot with two entries named d)");
    }

    #[test]
    fn a_base_whose_root_head_does_not_list_is_outside_and_refused_with_its_class() {
        let _serial = serial();
        let v = Vol::new("base-outside");
        let dir = v.tmp.join("f");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("x"), b"one").unwrap();
        let ix0: std::collections::BTreeSet<String> = v.repo().list_index_ids().unwrap().into_iter().collect();
        let s1 = id(&v.backup(&dir, None).unwrap());
        let ix1: std::collections::BTreeSet<String> = v.repo().list_index_ids().unwrap().into_iter().collect();
        std::fs::write(dir.join("x"), b"two").unwrap();
        let s2 = id(&v.backup(&dir, Some(&s1)).unwrap());
        // (HEAD put back at s1: its list names push 1's index files only)
        let head_list: Vec<String> = ix1.iter().cloned().collect();
        assert!(ix1.len() > ix0.len());
        let backends = rustic_core::RepositoryBackends::new(v.be.clone(), None);
        let at_s1 = Repository::new_with_progress(&RepositoryOptions::default().no_cache(true), &backends, progress::JsonBars).unwrap()
            .open(&Credentials::Masterkey(v.key.clone())).unwrap().to_indexed_from_ids(&head_list).unwrap();
        let sn = |r: &Repo, id: &str| snapshot(r, id).unwrap();
        assert!(!root_outside_index(&at_s1, &sn(&at_s1, &s1)).unwrap(), "HEAD's own snapshot is inside its list");
        assert!(root_outside_index(&at_s1, &sn(&at_s1, &s2)).unwrap(), "a base pushed after the list was taken is outside it (the fork's error text pinned)");
        assert!(!root_outside_index(&v.repo(), &sn(&v.repo(), &s2)).unwrap(), "with every index file loaded it is inside");
        let e = base_not_in_head(&dir, None, None, &s2, &s1);
        let stop = e.downcast_ref::<prune::Stop>().expect("a classed stop");
        assert_eq!(stop.class, "base-not-in-head");
        let m = e.to_string();
        let (lossless, force) = (m.find("pull --to").expect("the lossless way out is named"), m.find("--force").expect("--force is named"));
        assert!(lossless < force && m.contains("DISCARDING"), "the lossless way out first, --force's cost said: {m}");
    }

    #[test]
    fn a_first_push_whose_last_file_vanishes_before_the_walk_is_a_readable_empty_volume() {
        let _serial = serial();
        let v = Vol::new("vanish-first");
        let dir = v.tmp.join("f");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("only"), b"x").unwrap();
        before_archive(|d| std::fs::remove_file(d.join("only")).unwrap());
        let _limit = Limit::set(u64::MAX, false);
        let s1 = v.backup(&dir, None).unwrap();
        assert_eq!(v.entries(&id(&s1)), vec![]);
        assert_eq!(v.snapshots(), 1);
    }

    #[cfg(unix)]
    #[test]
    fn a_trusted_push_whose_last_file_vanishes_before_the_walk_is_a_readable_empty_volume() {
        let _serial = serial();
        let v = Vol::new("vanish-trusted");
        let dir = v.tmp.join("f");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("only"), b"x").unwrap();
        let s1 = id(&v.backup(&dir, None).unwrap());
        // (the folder matches HEAD and has a local index: the backup takes the per-file trust path)
        set_base(&v.c, &dir, &s1).unwrap();
        let state_dir = state_path(&v.c).parent().unwrap().to_path_buf();
        index::Index::create(&index::path_for(&state_dir, &v.c.name, &dir)).unwrap();
        assert!(restored_by_index(&v.session(None, None), &dir, VOL).is_some());
        before_archive(|d| std::fs::remove_file(d.join("only")).unwrap());
        let _limit = Limit::set(u64::MAX, false);
        // (with deletes refused, as on a VM and under the guarded backend: the push never needs one)
        MEM_REFUSES_DELETES.with(|r| r.set(true));
        let s2 = v.backup(&dir, Some(&s1));
        MEM_REFUSES_DELETES.with(|r| r.set(false));
        let s2 = s2.expect("the push succeeds without deleting anything");
        assert_eq!(v.entries(&id(&s2)), vec![]);
        // (the first try's snapshot, with no /volume, is left as an orphan for forget: s1, it and s2)
        assert_eq!(v.snapshots(), 3);
    }

    /// (#1044 with #1093) the same empty walk on storage that refuses removals: the push still commits a readable empty
    /// volume, and the first try's snapshot, with no /volume, is left behind.
    #[cfg(unix)]
    #[test]
    fn an_empty_walk_on_create_only_storage_commits_and_leaves_the_first_try() {
        empty_walk_with(&CREATE_ONLY, "vanish-create-only").expect("the push commits");
    }

    /// A trusted push whose only file vanishes before the walk, with `flag` set while it runs: the push's result; with
    /// it committed, the empty volume and the first try's snapshot left (3 snapshots).
    #[cfg(unix)]
    fn empty_walk_with(flag: &'static std::sync::atomic::AtomicBool, name: &str) -> Result<SnapshotFile> {
        let _serial = serial();
        let v = Vol::new(name);
        let dir = v.tmp.join("f");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("only"), b"x").unwrap();
        let s1 = id(&v.backup(&dir, None).unwrap());
        set_base(&v.c, &dir, &s1).unwrap();
        let state_dir = state_path(&v.c).parent().unwrap().to_path_buf();
        index::Index::create(&index::path_for(&state_dir, &v.c.name, &dir)).unwrap();
        before_archive(|d| std::fs::remove_file(d.join("only")).unwrap());
        let _limit = Limit::set(u64::MAX, false);
        struct Reset(&'static std::sync::atomic::AtomicBool);
        impl Drop for Reset {
            fn drop(&mut self) {
                self.0.store(false, std::sync::atomic::Ordering::SeqCst);
            }
        }
        let _reset = Reset(flag);
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        let s2 = v.backup(&dir, Some(&s1))?;
        assert_eq!(v.entries(&id(&s2)), vec![]);
        assert_eq!(v.snapshots(), 3, "the first try's snapshot is left");
        Ok(s2)
    }

    /// A snapshot of a folder holding `a`, with `description`.
    fn snapshot_described(v: &Vol, description: &str) -> String {
        let src = v.tmp.join("src");
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a"), b"from the snapshot").unwrap();
        let repo = v.repo();
        let mut opts = BackupOptions::default();
        opts.as_path = Some(PathBuf::from(VOL));
        let mut snap = SnapshotOptions::default().to_snapshot().unwrap();
        snap.description = Some(description.into());
        let paths = PathList::from_string(src.to_str().unwrap()).unwrap().sanitize().unwrap();
        id(&repo.backup(&opts, &paths, snap).unwrap())
    }

    #[test]
    fn a_malformed_skipped_files_record_refuses_a_pull_before_anything_changes() {
        let _serial = serial();
        let v = Vol::new("malformed");
        let sid = snapshot_described(&v, "SBCLOUD_SKIPPED_FILES {");
        for whole in [true, false] {
            let dest = v.tmp.join(format!("dest-{whole}"));
            std::fs::create_dir_all(&dest).unwrap();
            std::fs::write(dest.join("local"), b"mine").unwrap();
            let s = v.session(Some(&sid), Some(v.repo()));
            let mut out = Out { json: true, obj: Default::default(), opened: false };
            let r = if whole {
                pull(&s, None, Some(&dest), true, false, None, &mut out)
            } else {
                pull_snapshot(&s, &v.repo(), &sid, &hold_dir(&dest).unwrap(), &mut out)
            };
            let e = r.expect_err("a malformed record must refuse the pull");
            assert!(e.to_string().contains("malformed"), "{e}");
            assert_eq!(std::fs::read(dest.join("local")).unwrap(), b"mine", "the local file is untouched");
            assert!(!dest.join("a").exists(), "nothing restored");
            assert!(base_of(&v.c, &std::fs::canonicalize(&dest).unwrap()).is_none());
        }
    }

    #[test]
    fn after_a_merge_a_file_over_the_size_limit_counts_as_a_change_not_a_failure() {
        let _serial = serial();
        let v = Vol::new("merge-check");
        let dir = v.tmp.join("f");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("a"), b"1").unwrap();
        let ours = id(&v.backup(&dir, None).unwrap());
        let repo = v.repo();
        let s = v.session(None, None);
        assert!(!changed_since_backup(&s, &repo, &dir, &ours).unwrap());
        // (push --keep-both --skip-larger-than 4: a five-byte file appears after the merge was committed)
        let _limit = Limit::set(4, true);
        std::fs::write(dir.join("new"), b"12345").unwrap();
        assert!(changed_since_backup(&s, &repo, &dir, &ours).expect("a change, not a refusal that says nothing was committed"));
    }

    #[test]
    fn after_a_merge_a_new_or_deleted_directory_counts_as_a_change() {
        // (#1093: a directory made between our backup and the merge's restore, empty or holding only directories, is
        //  in no dry-backup count; restoring the merge would delete it)
        let _serial = serial();
        let v = Vol::new("merge-dirs");
        let dir = v.tmp.join("f");
        std::fs::create_dir_all(dir.join("old/inner")).unwrap();
        std::fs::write(dir.join("a"), b"1").unwrap();
        let ours = id(&v.backup(&dir, None).unwrap());
        let repo = v.repo();
        let s = v.session(None, None);
        assert!(!changed_since_backup(&s, &repo, &dir, &ours).unwrap());
        std::fs::create_dir_all(dir.join("late/nested")).unwrap();
        assert!(changed_since_backup(&s, &repo, &dir, &ours).unwrap(), "a new nested directory");
        // (with a concurrent edit of a file too)
        std::fs::write(dir.join("a"), b"2").unwrap();
        assert!(changed_since_backup(&s, &repo, &dir, &ours).unwrap(), "a new nested directory and an edit");
        std::fs::write(dir.join("a"), b"1").unwrap();
        std::fs::remove_dir_all(dir.join("late")).unwrap();
        // (a directory deleted since our backup)
        std::fs::remove_dir(dir.join("old/inner")).unwrap();
        assert!(changed_since_backup(&s, &repo, &dir, &ours).unwrap(), "a deleted directory");
    }

    // (not on macOS: APFS refuses a file name that isn't UTF-8, so the test's setup can't create one)
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    fn a_folder_whose_path_is_not_utf8_is_refused_never_read_as_another() {
        use std::os::unix::ffi::OsStrExt;
        let _serial = serial();
        let v = Vol::new("non-utf8");
        // (`x\xff`, and the folder its lossy form names, `x\u{fffd}`)
        let ours = v.tmp.join(std::ffi::OsStr::from_bytes(b"x\xff"));
        let other = v.tmp.join("x\u{fffd}");
        std::fs::create_dir_all(&ours).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(ours.join("wanted"), b"1").unwrap();
        std::fs::write(other.join("wrong"), b"12345").unwrap();
        let _limit = Limit::set(4, true);
        let e = v.backup(&ours, None).expect_err("an unsupported folder name must be refused");
        assert!(e.to_string().contains("UTF-8") && !e.to_string().contains(&*v.tmp.to_string_lossy()), "{e}");
        assert_eq!(v.snapshots(), 0);
        // (a pull into it is refused too, before anything changes)
        let sid = snapshot_described(&v, "a note");
        let s = v.session(Some(&sid), Some(v.repo()));
        let mut out = Out { json: true, obj: Default::default(), opened: false };
        assert!(pull(&s, None, Some(&ours), true, false, None, &mut out).is_err());
        assert!(!ours.join("a").exists() && !other.join("a").exists() && ours.join("wanted").exists());
    }

    #[test]
    fn a_file_given_as_the_folder_is_refused() {
        let _serial = serial();
        let v = Vol::new("file-root");
        let f = v.tmp.join("file");
        std::fs::write(&f, b"12345").unwrap();
        let _limit = Limit::set(4, true);
        let e = v.backup(&f, None).expect_err("a file isn't a folder");
        assert!(e.to_string().contains("isn't a folder"), "{e}");
        assert_eq!(v.snapshots(), 0);
    }

    #[test]
    fn a_push_refused_before_upload_leaves_no_marker_and_names_no_folder() {
        let _serial = serial();
        let v = Vol::new("marker");
        let dir = v.tmp.join("f");
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("big"), b"12345").unwrap();
        let _limit = Limit::set(4, true);
        let s = v.session(None, Some(v.repo()));
        let mut out = Out { json: true, obj: Default::default(), opened: false };
        let e = push(&s, &dir, None, false, false, false, &mut out).err().expect("--fail-on-skip refuses");
        let r = e.downcast_ref::<FileReport>().expect("a per-file report");
        assert_eq!(r.kind, ReportKind::Skipped);
        assert!(!e.to_string().contains(&*v.tmp.to_string_lossy()), "the message names no folder: {e}");
        assert!(!push_marker(&v.c, &std::fs::canonicalize(&dir).unwrap()).exists(), "no interrupted-upload marker");
        assert_eq!(v.snapshots(), 0);
    }

    #[test]
    fn each_folder_has_its_own_push_marker_and_the_first_to_push_takes_over_an_older_versions() {
        let _serial = serial();
        let v = Vol::new("markers");
        let (a, b) = (v.tmp.join("a"), v.tmp.join("b"));
        private_dir(v.c.key_cache().parent().unwrap()).unwrap();
        let old = v.c.key_cache().with_extension("pushing");
        assert!(!push_marker(&v.c, &a).exists());
        std::fs::write(&old, b"").unwrap();
        let (ma, mb) = (push_marker(&v.c, &a), push_marker(&v.c, &b));
        assert!(ma != mb && ma.exists() && !mb.exists() && !old.exists());
        // (a folder that has its own leaves the older one for another)
        std::fs::write(&ma, b"x").unwrap();
        std::fs::write(&old, b"").unwrap();
        assert_eq!(std::fs::read(push_marker(&v.c, &a)).unwrap(), b"x");
        assert!(old.exists() && push_marker(&v.c, &b).exists() && !old.exists());
        std::fs::remove_file(ma).unwrap();
        std::fs::remove_file(mb).unwrap();
    }
}

#[cfg(test)]
mod forget_flag_tests {
    use super::*;

    #[test]
    fn show_policy_needs_no_volume_and_excludes_running_forget() {
        let c = Cli::try_parse_from(["sb-cloud", "forget", "--show-policy", "home", "--json"]).unwrap();
        assert!(matches!(c.cmd, Cmd::Forget { show_policy: Some(ref p), .. } if p == "home"));
        assert!(c.json);
        // (a forget that would delete still names its volume)
        assert!(Cli::try_parse_from(["sb-cloud", "forget", "--policy", "home"]).is_err());
        // (it never combines with rules or a prune)
        assert!(Cli::try_parse_from(["sb-cloud", "forget", "--show-policy", "home", "--prune"]).is_err());
        assert!(Cli::try_parse_from(["sb-cloud", "forget", "--show-policy", "home", "--keep-last", "9"]).is_err());
        assert!(Cli::try_parse_from(["sb-cloud", "forget", "--show-policy", "yearly"]).is_err());
    }

    #[test]
    fn a_missing_index_field_and_an_empty_list_parse_apart_and_both_are_refused() {
        let head = |more: &str| parse_head(format!(r#"{{"snapshot":"{}","generation":1,"host":"h","time":0{more}}}"#, "a".repeat(64)).as_bytes()).unwrap();
        let missing = head("");
        let empty = head(r#","index":[]"#);
        let listed = head(r#","index":["x"]"#);
        assert!(missing.index_missing && missing.index.is_empty());
        assert!(!empty.index_missing && empty.index.is_empty());
        assert!(legacy_head(&missing) && legacy_head(&empty) && !legacy_head(&listed));
        // (HEAD always writes the field, so what this CLI writes reads back as a list, never as missing)
        assert!(!parse_head(&serde_json::to_vec(&empty).unwrap()).unwrap().index_missing);
    }

    #[test]
    fn the_publish_bound_is_the_default_grace_less_its_margin() {
        // (the push's bound and prune's default grace are one value: --grace's default parses to it)
        assert_eq!(retention::parse_duration(DEFAULT_GRACE).unwrap(), retention::GRACE_DEFAULT);
        assert!(PUBLISH_AGE_MARGIN >= 3600 && PUBLISH_AGE_MARGIN < retention::GRACE_DEFAULT / 2);
    }

    #[test]
    fn a_pack_a_writer_may_newly_name_is_never_one_a_default_prune_may_delete() {
        // (a writer newly names a pack only through an index file it loaded under ORPHAN_REUSE_MAX_AGE, and publishes
        //  only within GRACE_DEFAULT - PUBLISH_AGE_MARGIN of the oldest such pack (publish_refusal); a prune deletes
        //  only packs older than its grace, on the same server clock. So at the publish the pack is younger than any
        //  prune may delete, by a margin)
        assert!(ORPHAN_REUSE_MAX_AGE + PUBLISH_AGE_MARGIN < retention::GRACE_DEFAULT);
        let ages = retention::Ages { grace: retention::GRACE_DEFAULT, lock_age: 0, immediate: false, no_push_in_flight: false };
        let now = jiff::Timestamp::from_second(2_000_000_000).unwrap();
        for age in [ORPHAN_REUSE_MAX_AGE, retention::GRACE_DEFAULT - PUBLISH_AGE_MARGIN, retention::GRACE_DEFAULT] {
            let m = jiff::Timestamp::from_second(now.as_second() - age).unwrap();
            assert!(!ages.may_delete(Some(m), now), "a pack {age} s old may not be deleted by a default prune");
        }
        let m = jiff::Timestamp::from_second(now.as_second() - retention::GRACE_DEFAULT - 1).unwrap();
        assert!(ages.may_delete(Some(m), now), "past the grace it may");
    }

    #[test]
    fn an_addition_that_is_not_this_commands_own_is_refused() {
        let usable: std::collections::BTreeSet<String> = ["own".to_string()].into_iter().collect();
        let (own, other) = ("own".to_string(), "someone-else".to_string());
        assert_eq!(addition_not_ours(&[&own], &usable), None);
        assert_eq!(addition_not_ours(&[&own, &other], &usable), Some(&other));
        assert_eq!(addition_not_ours(&[], &usable), None);
    }

    #[test]
    fn the_new_head_list_never_names_a_written_file_left_out_of_the_load() {
        let base = vec!["h1".to_string(), "h2".to_string()];
        let listed: Vec<String> = ["h1", "h2", "own", "repair-loaded", "repair-rejected"].iter().map(|x| x.to_string()).collect();
        // (usable: the backup's own file and the repair file the load used; the rejected one isn't in it)
        let usable: std::collections::BTreeSet<String> = ["own", "repair-loaded", "gone"].iter().map(|x| x.to_string()).collect();
        let v = publish_list(&base, &usable, &listed);
        assert_eq!(v, vec!["h1", "h2", "own", "repair-loaded"]);
        assert!(!v.contains(&"repair-rejected".to_string()) && !v.contains(&"gone".to_string()));
        // (and the rejected set is what usable_written leaves out)
        reject_index(["repair-rejected-x".to_string()]);
        assert!(!usable_written().contains("repair-rejected-x"));
    }

    #[test]
    fn a_short_grace_or_immediate_needs_no_push_in_flight() {
        // (--immediate alone is refused: it says no writer can be mid-push only with --no-push-in-flight)
        assert!(Cli::try_parse_from(["sb-cloud", "prune", "v1", "--immediate"]).is_err());
        assert!(Cli::try_parse_from(["sb-cloud", "prune", "v1", "--no-push-in-flight"]).is_err());
        let ok = Cli::try_parse_from(["sb-cloud", "prune", "v1", "--immediate", "--no-push-in-flight"]).unwrap();
        let Cmd::Prune { d, .. } = ok.cmd else { panic!("prune") };
        assert!(d.ages().is_ok());
        // (a grace under the default: refused, unless no writer can be mid-push)
        let c = Cli::try_parse_from(["sb-cloud", "prune", "v1", "--grace", "1h"]).unwrap();
        let Cmd::Prune { d, .. } = c.cmd else { panic!("prune") };
        assert!(d.ages().unwrap_err().to_string().contains("--no-push-in-flight"));
        let c = Cli::try_parse_from(["sb-cloud", "prune", "v1", "--grace", "1h", "--immediate", "--no-push-in-flight"]).unwrap();
        let Cmd::Prune { d, .. } = c.cmd else { panic!("prune") };
        assert_eq!(d.ages().unwrap().grace, 3600);
        // (the default and longer: as before)
        let c = Cli::try_parse_from(["sb-cloud", "prune", "v1", "--grace", "72h"]).unwrap();
        let Cmd::Prune { d, .. } = c.cmd else { panic!("prune") };
        assert!(d.ages().is_ok());
    }

    #[test]
    fn no_lock_age_keeps_the_grace_and_excludes_a_lock_age() {
        let c = Cli::try_parse_from(["sb-cloud", "forget", "v1", "--policy", "home", "--no-lock-age", "--prune"]).unwrap();
        let Cmd::Forget { d, .. } = c.cmd else { panic!("forget") };
        let a = d.ages().unwrap();
        assert_eq!(a.lock_age, 0);
        assert_eq!(a.grace, retention::parse_duration(DEFAULT_GRACE).unwrap());
        assert_eq!(a.grace, 48 * 3600);
        assert!(a.threshold() >= 48 * 3600, "the grace still protects a push in flight");
        assert!(Cli::try_parse_from(["sb-cloud", "forget", "v1", "--policy", "home", "--no-lock-age", "--lock-age", "7d"]).is_err());
    }
}

#[cfg(test)]
mod new_volume_password_tests {
    use super::*;

    /// A new volume needs a password of 8 bytes or more (UTF-8, String::len: the scrubber's registration threshold),
    /// on both sides of the boundary; the refusal names the rule, never the password.
    /// The three ways init can go, each decided before any create: an existing volume is reported (no create call, a
    /// short password or not); a failed lookup creates nothing; an absent volume is checked against the minimum first.
    #[test]
    fn init_creates_only_an_absent_volume_with_a_long_enough_password() {
        assert_eq!(init_action(Ok(true), "sh0rt7x").unwrap(), InitAction::ReportExisting);
        assert_eq!(init_action(Ok(true), "long-enough-pw").unwrap(), InitAction::ReportExisting);
        assert!(init_action(Err(anyhow!("init: the store didn't answer")), "long-enough-pw").is_err());
        assert!(init_action(Err(anyhow!("init: the store didn't answer")), "sh0rt7x").is_err());
        let e = init_action(Ok(false), "sh0rt7x").unwrap_err().to_string();
        assert!(e.contains("at least 8 bytes"), "{e}");
        assert_eq!(init_action(Ok(false), "long-enough-pw").unwrap(), InitAction::Create);
    }

    /// A failed create is "already there" only when the store, read again, holds the config: never because of what
    /// the error says ("Config file already exists" quoted by a backend, a "does not exist"), and never when the
    /// re-read fails.
    #[test]
    fn a_failed_create_is_there_only_if_the_store_says_so() {
        assert!(failed_create(Ok(true), anyhow!("the bucket does not exist")).is_ok());
        let e = failed_create(Ok(false), anyhow!("backend: Config file already exists for `x`")).unwrap_err().to_string();
        assert!(e.contains("Config file already exists"), "the create's own error: {e}");
        // (the re-read fails too: init's error is the create's own, not the re-read's)
        let e = failed_create(Err(anyhow!("the re-read's error")), anyhow!("the create's error")).unwrap_err().to_string();
        assert_eq!(e, "the create's error");
    }

    #[test]
    fn a_repository_file_is_named_by_its_content() {
        let id = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        assert!(named_by_content(id, b"test"));
        assert!(!named_by_content(id, b"tesT") && !named_by_content(&id[..8], b"test"));
    }

    #[test]
    fn no_snapshot_is_asked_for_after_the_first_that_is_gone() {
        let failed = || Err(anyhow!("the store didn't answer"));
        // (the first is gone: the push stops for that, whatever a question for the second would have brought)
        let first = first_gone(["base", "new"], |i| if i == "base" { Ok(false) } else { failed() });
        assert_eq!(first.unwrap(), Some("base"));
        assert_eq!(first_gone(["base", "new"], |i| Ok(i == "base")).unwrap(), Some("new"));
        assert_eq!(first_gone(["base", "new"], |_| Ok(true)).unwrap(), None);
        assert!(first_gone(["base", "new"], |i| if i == "base" { Ok(true) } else { failed() }).is_err());
        assert!(first_gone(["base", "new"], |_| failed()).is_err());
    }

    #[test]
    fn why_a_command_ended_goes_by_its_own_error() {
        let asked = |message: &str| opendal::Error::new(opendal::ErrorKind::Unexpected, message.to_string());
        let (away, unsent) = (asked("send http request").set_temporary(), asked("signing http request"));
        let io = |errno| anyhow::Error::from(std::io::Error::from_raw_os_error(errno)).context("a folder");
        let refused = opendal::Error::new(opendal::ErrorKind::PermissionDenied, "refused");
        let unknown = HeadUnknown { text: "HEAD write".into(), by: refusal::Cause::by(&away) };
        // (each with no request given up for want of access, and after one was: an error of this machine is none of them)
        for (e, not, over) in [(said!(away, "HEAD: {away}"), Some("line"), Some("access")), (unknown.into(), Some("line"), Some("access")),
            (said!(unsent, "HEAD: {unsent}"), None, Some("access")), (said!(refused, "HEAD: {refused}"), Some("refused"), Some("refused")),
            (anyhow!("no folder missing"), None, None), (io(20), None, None), (io(13), None, None), (io(28), None, None),
            (Err::<(), _>(std::io::Error::from_raw_os_error(13)).at("can't open", Path::new("/d")).unwrap_err().into(), None, None)] {
            let by = refusal::of(&e);
            assert_eq!((ended_why(&e, &by, false), ended_why(&e, &by, true)), (not, over), "{e:#}");
        }
    }

    #[test]
    fn a_fifth_of_disk_wait_is_kept() {
        let s = |left, wait| for_the_folder(std::time::Duration::from_secs(left), std::time::Duration::from_secs(wait)).as_secs();
        assert_eq!([s(10, 10), s(9, 10), s(2, 10), s(1, 10), s(0, 10), s(50, 50), s(100, 100), s(600, 600), s(9, 600)], [8, 7, 0, 0, 0, 40, 90, 590, 0]);
    }

    #[test]
    fn only_a_refusal_says_that_head_was_not_written() {
        assert_eq!([400, 401, 403, 404, 409, 412, 429, NOT_SENT].map(may_be_written), [false; 8]);
        assert_eq!([NO_ANSWER, 200, 408, 499, 500, 502, 503, 504, 520, 524].map(may_be_written), [true; 10]);
    }

    #[test]
    fn a_new_volume_password_is_at_least_8_bytes() {
        assert!(new_volume_password_ok("12345678").is_ok());
        assert!(new_volume_password_ok("éééé").is_ok(), "four two-byte characters are 8 bytes");
        assert!(new_volume_password_ok("a longer passphrase").is_ok());
        for short in ["", "1234567", "ééé"] {
            let e = new_volume_password_ok(short).unwrap_err().to_string();
            assert!(e.contains("at least 8 bytes") && e.contains("nothing was created"), "{e}");
            if !short.is_empty() {
                assert!(!e.contains(short), "the refusal repeated the password: {e}");
            }
        }
    }
}
