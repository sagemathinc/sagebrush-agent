//! The S3 backend rustic_core reads and writes through. It follows rustic_backend's OpenDAL backend (the same fork,
//! Apache-2.0 OR MIT), narrowed to one service with our own HTTP client: https only (except the test-only loopback
//! feature), no redirect followed, system roots, no option that weakens TLS, and credentials only from the handle
//! (never from the environment, AWS config files or instance metadata).
//!
//! sb-cloud's own copy of the backup program's backup/src/s3.rs, with uploads for slow lines and access that is renewed. A repair in one of
//! the two is looked at for the other.

use std::{
    future::Future,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Condvar, Mutex, OnceLock,
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use log::trace;
use opendal::{
    blocking::Operator,
    layers::RetryLayer,
    options::{ListOptions, ReadOptions},
    HttpTransporter, OperationContext,
};
use opendal_http_transport_reqwest::ReqwestTransport;
use rustic_core::{BytesList, ErrorKind, FileType, Id, ReadBackend, RusticError, RusticResult, WriteBackend};
use tokio::runtime::Runtime;

use crate::config::Destination;
use crate::error::{Fail, Result};

/// One request (a pack can be large) may take this long.
const TIMEOUT: Duration = Duration::from_secs(600);
const RETRIES: usize = 5;
/// Pack uploads in flight at once, by default, and at most (32 by default since G13: no slower anywhere, +26% to a far
/// region, and the bytes bound below is what limits memory).
pub const UPLOADS_DEFAULT: usize = 32;
pub const UPLOADS_MAX: usize = 32;
/// The packs' bytes in flight at once, at most, whatever the home's size: rustic's data packs grow with the repository
/// (32 MiB + 32 x sqrt(repository bytes): about 33 MiB for 1 GiB, 64 MiB for 1 TiB, 133 MiB for 10 TiB), so a count
/// alone wouldn't bound them. 768 MiB: 16 of the largest packs measured (44 MiB) with room to spare; with the default
/// 32 uploads of such packs it is the bytes bound that holds them to about 17 at once.
/// A pack larger than this still goes, alone.
pub const IN_FLIGHT_BYTES: u64 = 768 << 20;
/// A request's own bound on the bytes in flight, in MiB: at least, at most.
pub const IN_FLIGHT_MIB_MIN: u64 = 64;
pub const IN_FLIGHT_MIB_MAX: u64 = 1024;

/// How packs go up where the line may be slow ([`UploadPlan::by_line`]). A store may cut an upload off after some minutes
/// (sb-store: 9), so what is on its way at once has to fit the line: START uploads at first, one more whenever a pack took
/// less than QUICK, half as many when one took longer than SLOW, and only one after a pack that failed when it had taken
/// LATE already, by the store's cut or at TIMEOUT. (A pack has all of TIMEOUT, as in every save: one of 64 MB, as older
/// volumes have them, takes 8 and a half minutes at 1 Mbit/s, and alone it gets through.) So about QUICK's worth of the
/// line is on its way, at most BY_LINE_BYTES. A pack that failed waits for a place and goes
/// again, TRIES times without any pack getting through in between.
const START: usize = 2;
const QUICK: Duration = Duration::from_secs(10);
const SLOW: Duration = Duration::from_secs(60);
const LATE: Duration = Duration::from_secs(8 * 60);
const TRIES: u32 = 8;
pub const BY_LINE_BYTES: u64 = 256 << 20;
pub const BY_LINE_UPLOADS: usize = 8;

/// The last words of a failed write whose request got no answer, or none in time; and of one that was never sent, since
/// no credentials were there for it. (The library passes on the text alone.)
pub const NOT_REACHED: &str = "the storage wasn't reached, or too slowly";
pub const NO_ACCESS: &str = "there was no access to the storage";

/// Why a request failed: its kind, and which of the two it was, if it was one. (After its last retry a failure that may
/// pass is called persistent.)
fn cause(e: &opendal::Error) -> String {
    if unsigned(e) {
        format!("{}: {NO_ACCESS}", e.kind())
    } else if e.is_temporary() || e.is_persistent() {
        format!("{}: {NOT_REACHED}", e.kind())
    } else {
        e.kind().to_string()
    }
}

/// Whether the request was never sent, as nothing could sign it.
pub fn unsigned(e: &opendal::Error) -> bool {
    e.message() == "signing http request"
}

fn runtime() -> &'static Runtime {
    static RT: OnceLock<Runtime> = OnceLock::new();
    RT.get_or_init(|| tokio::runtime::Builder::new_multi_thread().enable_all().build().expect("a tokio runtime"))
}

/// The HTTP client: no redirects (a redirect to another host is refused, design §2), https only unless the
/// test-only loopback endpoint was accepted, and reqwest's verified TLS with system roots.
pub fn http_client(plain_http: bool) -> Result<reqwest::Client> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .https_only(!plain_http)
        .timeout(TIMEOUT)
        .build()
        .map_err(|e| Fail::new("destination_refused", format!("couldn't build the HTTP client: {e}")))
}

/// How a process's pack uploads run: at most `uploads` at once, and none past `deadline` (the save's, when it has one).
#[derive(Clone, Copy, Debug)]
pub struct UploadPlan {
    pub uploads: usize,
    /// The packs' bytes in flight at most (IN_FLIGHT_BYTES by default; a request may set 64 MiB to 1 GiB).
    pub max_bytes: u64,
    pub deadline: Option<Instant>,
    /// Every write is create-only and nothing is ever removed: no client overwrites or deletes a repository object,
    /// and a retry after a lost answer is safe. The same-size rule holds only where a name is a content hash (the
    /// repository's packs, index files, snapshots and keys), never for the config. See [`write_new`].
    pub create_only: bool,
    /// As many uploads at once as the line carries, up to `uploads` (see [`START`]); else always `uploads`.
    pub by_line: bool,
}

impl Default for UploadPlan {
    fn default() -> Self {
        Self { uploads: UPLOADS_DEFAULT, max_bytes: IN_FLIGHT_BYTES, deadline: None, create_only: false, by_line: false }
    }
}

/// A write that never replaces an object: `If-None-Match: *`. If it fails, for whatever reason (the key is taken: 412,
/// or 409 under a bucket lock; or the request was stored but its answer lost), and `hashed` (its name is a content
/// hash) and an object is already there with exactly these bytes' length, that object is this write's own earlier
/// attempt (a PUT is stored whole or not at all): the write succeeded. Anything else (a name that isn't a content
/// hash, no object, or one of another size) fails with the first error.
async fn write_new(op: &opendal::Operator, path: &str, bytes: Vec<bytes::Bytes>, n: u64, hashed: bool) -> std::result::Result<u64, String> {
    match op.write_with(path, bytes).if_not_exists(true).await {
        Ok(_) => Ok(n),
        Err(e) => after_failed_create(op, path, n, hashed, &cause(&e)).await,
    }
}

/// The decision after a create-only write failed (`why`): for a content-named file, an object of exactly `n` bytes
/// at `path` is the write's own (see [`already_written`]); for any other (the config) the failure stands.
async fn after_failed_create(op: &opendal::Operator, path: &str, n: u64, hashed: bool, why: &str) -> std::result::Result<u64, String> {
    if hashed {
        already_written(op, path, n, why).await
    } else {
        Err(format!("writing `{path}` failed in the S3 backend: {why}"))
    }
}

/// Whether a file's name is a content hash (see [`write_new`]): every kind but the config, whose name is fixed.
fn content_named(tpe: FileType) -> bool {
    tpe != FileType::Config
}

/// After a create-only write failed (`why`): an object at `path` of exactly `n` bytes is the write's own (done); any
/// other outcome is the failure.
async fn already_written(op: &opendal::Operator, path: &str, n: u64, why: &str) -> std::result::Result<u64, String> {
    match op.stat(path).await {
        Ok(m) if m.content_length() == n => Ok(n),
        Ok(m) => Err(format!("writing `{path}` failed in the S3 backend: an object of another size ({} bytes, not {n}) \
                              is already there", m.content_length())),
        Err(_) => Err(format!("writing `{path}` failed in the S3 backend: {why}")),
    }
}

/// One try of a pack's PUT, by `once` (which doesn't retry): a failure that may pass is for the caller to repeat. One
/// whose answer was lost may be stored: the next try finds it there, and (create-only) takes it as its own.
async fn one_try(op: &opendal::Operator, once: &opendal::Operator, path: &str, bytes: Vec<bytes::Bytes>, n: u64, create_only: bool) -> std::result::Result<u64, Failed> {
    let e = match once.write_with(path, bytes).if_not_exists(create_only).await {
        Ok(_) => return Ok(n),
        Err(e) => e,
    };
    if e.is_temporary() {
        return Err(Failed { why: format!("writing `{path}` failed in the S3 backend: {}", cause(&e)), again: true });
    }
    if create_only {
        return after_failed_create(op, path, n, true, &cause(&e)).await.map_err(|why| Failed { why, again: false });
    }
    Err(Failed { why: format!("writing `{path}` failed in the S3 backend: {}", cause(&e)), again: false })
}

/// The pack PUTs in flight. A pack's write returns once its PUT has a slot (at most `max` at once: the packer waits for
/// one, so the bytes in flight stay bounded); every other write (index, snapshot, key, config) and every delete first
/// waits for all of them and fails if any failed. So an index or a snapshot is written only after every pack before it
/// is stored, and one failed or timed-out pack means no snapshot (the previous one stays the newest); its sibling
/// packs, stored or not, are only unreferenced data (the design's rows (a)-(c)).
#[derive(Debug)]
pub struct Uploads {
    st: Mutex<UpState>,
    cv: Condvar,
    max: usize,
    max_bytes: u64,
    deadline: Option<Instant>,
    by_line: bool,
    done: AtomicU64,
}

/// Why one try of an upload failed, and whether another may do.
#[derive(Clone, Debug)]
struct Failed {
    why: String,
    again: bool,
}

#[derive(Debug, Default)]
struct UpState {
    /// the packs taken from the packer and not stored yet
    in_flight: usize,
    /// those of them that are being sent (by_line: the others wait to go again)
    sending: usize,
    /// how many may be, and since when (a try that began before says nothing of it)
    limit: usize,
    since: Option<tokio::time::Instant>,
    /// packs stored so far
    stored: u64,
    bytes: u64,
    peak: usize,
    failed: Option<String>,
}

impl Uploads {
    pub fn new(plan: UploadPlan) -> Self {
        let max = plan.uploads.clamp(1, UPLOADS_MAX);
        let limit = if plan.by_line { START.min(max) } else { max };
        Self { st: Mutex::new(UpState { limit, ..UpState::default() }), cv: Condvar::new(), max, max_bytes: plan.max_bytes.max(1), deadline: plan.deadline, by_line: plan.by_line, done: AtomicU64::new(0) }
    }

    /// The bytes of the packs stored so far: only ever grows (a pack counts once its PUT succeeded).
    pub fn done_bytes(&self) -> u64 {
        self.done.load(Ordering::SeqCst)
    }

    /// The most uploads that were ever in flight at once.
    pub fn peak(&self) -> usize {
        self.st.lock().unwrap_or_else(|e| e.into_inner()).peak
    }

    fn past_deadline(&self) -> bool {
        self.deadline.is_some_and(|d| Instant::now() >= d)
    }

    /// A request's time: the per-request timeout, or less, what's left before the deadline.
    fn budget(&self) -> Duration {
        match self.deadline {
            Some(d) => d.saturating_duration_since(Instant::now()).min(TIMEOUT * (RETRIES as u32 + 1)),
            None => TIMEOUT * (RETRIES as u32 + 1),
        }
    }

    /// Wait for a slot for `n` bytes (a free count, and room under the byte bound unless nothing is in flight); an
    /// error once any upload has failed or the deadline has passed (nothing more is sent).
    fn acquire(&self, n: u64) -> std::result::Result<(), String> {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(f) = &st.failed {
                return Err(f.clone());
            }
            if self.past_deadline() {
                return Err("the save's deadline passed".to_string());
            }
            if st.in_flight == 0 || (st.in_flight < st.limit && st.bytes + n <= self.max_bytes) {
                st.in_flight += 1;
                st.bytes += n;
                st.peak = st.peak.max(st.in_flight);
                return Ok(());
            }
            st = match self.deadline {
                Some(d) => self.cv.wait_timeout(st, d.saturating_duration_since(Instant::now())).unwrap_or_else(|e| e.into_inner()).0,
                None => self.cv.wait(st).unwrap_or_else(|e| e.into_inner()),
            };
        }
    }

    fn finish(&self, n: u64, r: std::result::Result<u64, String>) {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        st.in_flight -= 1;
        st.bytes -= n;
        match r {
            Ok(n) => {
                self.done.fetch_add(n, Ordering::SeqCst);
            }
            Err(e) => {
                st.failed.get_or_insert(e);
            }
        }
        self.cv.notify_all();
    }

    /// Wait until no upload is in flight; an error if any failed (then nothing after it is written).
    pub fn drain(&self) -> std::result::Result<(), String> {
        let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        while st.in_flight > 0 {
            st = self.cv.wait(st).unwrap_or_else(|e| e.into_inner());
        }
        st.failed.clone().map_or(Ok(()), Err)
    }

    /// Start one upload of `n` bytes (after a slot): `put` resolves to its byte count, or fails; it's bounded by the
    /// budget.
    fn start<F>(self: &Arc<Self>, n: u64, put: F) -> std::result::Result<(), String>
    where
        F: Future<Output = std::result::Result<u64, String>> + Send + 'static,
    {
        self.acquire(n)?;
        let me = self.clone();
        runtime().spawn(async move {
            let r = me.clone().guarded(put).await;
            me.finish(n, r);
        });
        Ok(())
    }

    /// As [`Uploads::start`], for a line that may be slow: `put` makes one try. One that failed for a reason that may pass
    /// goes again, once it has a place among those that the line carries.
    fn start_by_line<P, F>(self: &Arc<Self>, n: u64, put: P) -> std::result::Result<(), String>
    where
        P: Fn() -> F + Send + 'static,
        F: Future<Output = std::result::Result<u64, Failed>> + Send + 'static,
    {
        self.acquire(n)?;
        let me = self.clone();
        runtime().spawn(async move {
            let r = me.clone().tries(put).await;
            me.finish(n, r);
        });
        Ok(())
    }

    async fn tries<P, F>(self: Arc<Self>, put: P) -> std::result::Result<u64, String>
    where
        P: Fn() -> F,
        F: Future<Output = std::result::Result<u64, Failed>>,
    {
        let (mut failed, mut seen) = (0, self.stored());
        loop {
            let began = self.place().await?;
            // (the save's own deadline, if it has one, holds for every try)
            let slow = || (Failed { why: format!("a pack wasn't through in {} minutes: {NOT_REACHED}", began.elapsed().as_secs() / 60), again: true }, true);
            let r = match self.clone().gated("a pack upload", tokio::time::timeout(TIMEOUT, put())).await {
                // (cut off by the store, or by a proxy on the way)
                Ok(Ok(Err(f))) if f.again && began.elapsed() >= LATE => Err(slow()),
                Ok(Ok(r)) => r.map_err(|f| (f, false)),
                Ok(Err(_)) => Err(slow()),
                Err(why) => Err((Failed { why, again: false }, false)),
            };
            self.learned(began, r.as_ref().map(|_| ()).map_err(|(_, late)| *late));
            let (f, late) = match r {
                Ok(n) => return Ok(n),
                Err(x) => x,
            };
            // (tries count from the last pack that got through, whichever it was. One that ran out of time counts for three)
            let now = self.stored();
            if now != seen {
                (failed, seen) = (0, now);
            }
            failed += if late { 3 } else { 1 };
            if !f.again || failed >= TRIES {
                return Err(f.why);
            }
            if !late {
                tokio::time::sleep(Duration::from_secs(1 << failed.min(6))).await;
            }
        }
    }

    fn stored(&self) -> u64 {
        self.st.lock().unwrap_or_else(|e| e.into_inner()).stored
    }

    /// Wait until one more may be sent: when that was. An error once another upload has failed for good.
    async fn place(&self) -> std::result::Result<tokio::time::Instant, String> {
        loop {
            {
                let mut st = self.st.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(f) = &st.failed {
                    return Err(f.clone());
                }
                if self.past_deadline() {
                    return Err("the save's deadline passed".to_string());
                }
                if st.sending < st.limit {
                    st.sending += 1;
                    return Ok(tokio::time::Instant::now());
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    /// What a try that began at `began` says of the line: it got through, failed, or (true) ran out of time.
    fn learned(&self, began: tokio::time::Instant, r: std::result::Result<(), bool>) {
        let (now, mut st) = (tokio::time::Instant::now(), self.st.lock().unwrap_or_else(|e| e.into_inner()));
        let (took, full) = (now - began, st.sending >= st.limit);
        st.sending -= 1;
        st.stored += u64::from(r.is_ok());
        let limit = match r {
            Err(true) => 1,
            // (several that were on their way together say it once)
            _ if st.since.is_some_and(|t| began < t) => st.limit,
            Err(false) => st.limit / 2,
            Ok(()) if took > SLOW => st.limit / 2,
            Ok(()) if took < QUICK && full => st.limit + 1,
            Ok(()) => st.limit,
        }
        .clamp(1, self.max);
        if limit < st.limit {
            st.since = Some(now);
        }
        st.limit = limit;
        self.cv.notify_all();
    }

    /// One upload as it runs on the runtime (`gated`): its result, or the deadline's error.
    async fn guarded<F>(self: Arc<Self>, put: F) -> std::result::Result<u64, String>
    where
        F: Future<Output = std::result::Result<u64, String>>,
    {
        self.gated("a pack upload", put).await.and_then(|r| r)
    }

    /// One request (with its retries) under the save's deadline: refused unsent if the deadline has passed by the time
    /// it is first polled (a queued task can start late), never polled again once it has passed (tokio's timeout polls
    /// its future before its timer, and a poll can be where a retry's request goes out), bounded by what is left of the
    /// budget, and a failure if it completes after the deadline, whatever its result (a pack's bytes then uncounted).
    async fn gated<F: Future>(self: Arc<Self>, what: &str, f: F) -> std::result::Result<F::Output, String> {
        if self.past_deadline() {
            return Err(format!("the save's deadline passed before {what} started"));
        }
        let me = self.clone();
        let mut f = Box::pin(f);
        let gate = std::future::poll_fn(move |cx| {
            if me.past_deadline() {
                return std::task::Poll::Ready(None);
            }
            f.as_mut().poll(cx).map(Some)
        });
        match tokio::time::timeout(self.budget(), gate).await {
            Ok(Some(_)) if self.past_deadline() => Err(format!("{what} finished after the save's deadline")),
            Ok(Some(r)) => Ok(r),
            Ok(None) | Err(_) => Err(format!("{what} ran past the save's deadline")),
        }
    }

    /// A write or delete other than a pack's (an index, a snapshot, a key, the config), after the barrier: run now, under
    /// the same deadline as the packs (an unchanged save that sends no pack meets only this one).
    fn now<F: Future>(self: &Arc<Self>, what: &str, f: F) -> std::result::Result<F::Output, String> {
        runtime().block_on(self.clone().gated(what, f))
    }
}

#[derive(Clone, Debug)]
pub struct S3Backend {
    operator: Operator,
    /// The same operator, async: a pack's PUT runs on the runtime while the packer goes on (Uploads).
    put: opendal::Operator,
    /// The same without the library's own retries: by_line, a try that failed gives its place up first.
    once: opendal::Operator,
    uploads: Arc<Uploads>,
    location: String,
    /// Writes are create-only and removals refused (UploadPlan::create_only).
    create_only: bool,
}

impl S3Backend {
    /// The upload counters of this backend (and of its clones).
    pub fn uploads(&self) -> &Arc<Uploads> {
        &self.uploads
    }

    pub fn new(d: &Destination, plan: UploadPlan) -> Result<Self> {
        Self::with(d, plan, |b| b)
    }

    /// As [`S3Backend::new`], and `access` may say where the credentials come from (those that are renewed on the way).
    pub fn with(d: &Destination, plan: UploadPlan, access: impl FnOnce(opendal::services::S3) -> opendal::services::S3) -> Result<Self> {
        let client = http_client(d.plain_http)?;
        let context = OperationContext::new().with_http_transport(HttpTransporter::new(ReqwestTransport::new(client)));
        // A typed builder, not a string-keyed option map: nothing from the person's config reaches OpenDAL except
        // these values, and the AWS environment, config files and instance metadata are never consulted.
        let mut builder = opendal::services::S3::default()
            .bucket(&d.bucket)
            .root(&format!("/{}", d.prefix))
            .endpoint(&d.endpoint)
            .region(&d.region)
            .access_key_id(&d.access_key_id)
            .secret_access_key(&d.secret_access_key)
            .disable_config_load()
            .disable_ec2_metadata();
        // (a temporary credential's token, signed into every request: without it, every request is refused)
        if let Some(t) = &d.session_token {
            builder = builder.session_token(t);
        }
        let once = opendal::Operator::new(access(builder))
            .map_err(|e| Fail::new("destination_refused", format!("couldn't configure the S3 destination: {}", e.kind())))?
            .with_context(context);
        let op = once.clone().layer(RetryLayer::new().with_max_times(RETRIES).with_jitter());
        let _guard = runtime().enter();
        let put = op.clone();
        let operator = Operator::new(op).map_err(|e| Fail::new("destination_refused", format!("couldn't open the S3 destination: {}", e.kind())))?;
        Ok(Self { operator, put, once, uploads: Arc::new(Uploads::new(plan)), location: format!("s3:{}/{}", d.bucket, d.prefix), create_only: plan.create_only })
    }

    fn path(tpe: FileType, id: &Id) -> String {
        let hex = id.to_hex();
        match tpe {
            FileType::Config => "config".to_string(),
            FileType::Pack => format!("data/{}/{}", &hex[0..2], &hex[..]),
            _ => format!("{}/{}", tpe.dirname(), &hex[..]),
        }
    }
}

/// The error code of a removal refused by create-only storage (see [`create_only_refusal`]): a caller that removes
/// only as a nicety can tell this refusal from a removal that failed.
pub const CREATE_ONLY_REFUSED: &str = "SB-CREATE-ONLY";

/// A removal refused by create-only storage, without a request: nothing written is ever removed.
pub fn create_only_refusal(path: &str) -> Box<RusticError> {
    upload_err("Deleting", path, "refused: this repository's objects are never removed (create-only)".into())
        .attach_error_code(CREATE_ONLY_REFUSED)
}

/// An earlier pack's upload failed (or the deadline passed): what's written after it never is.
fn upload_err(what: &'static str, path: &str, why: String) -> Box<RusticError> {
    RusticError::new(ErrorKind::Backend, "{what} `{path}` wasn't done: {why}.")
        .attach_context("what", what)
        .attach_context("path", path.to_string())
        .attach_context("why", why)
}

fn backend_err(what: &'static str, path: &str, err: opendal::Error) -> Box<RusticError> {
    RusticError::with_source(ErrorKind::Backend, "{what} `{path}` failed in the S3 backend.", err)
        .attach_context("what", what)
        .attach_context("path", path.to_string())
}

impl ReadBackend for S3Backend {
    fn location(&self) -> String {
        self.location.clone()
    }

    fn list_with_size(&self, tpe: FileType) -> RusticResult<Vec<(Id, u32)>> {
        trace!("listing {tpe:?}");
        let size = |len: u64| u32::try_from(len).ok();
        if tpe == FileType::Config {
            return match self.operator.stat("config") {
                Ok(meta) => Ok(vec![(Id::default(), size(meta.content_length()).unwrap_or_default())]),
                Err(e) if e.kind() == opendal::ErrorKind::NotFound => Ok(Vec::new()),
                Err(e) => Err(backend_err("Reading the metadata of", "config", e)),
            };
        }
        let dir = format!("{}/", tpe.dirname());
        let lister = self
            .operator
            .lister_options(&dir, ListOptions { recursive: true, ..Default::default() })
            .map_err(|e| backend_err("Listing", &dir, e))?;
        let mut out = Vec::new();
        for entry in lister {
            // (a listing error must fail the operation: a silently short list could let prune or check miss a file)
            let entry = entry.map_err(|e| backend_err("Listing", &dir, e))?;
            let meta = entry.metadata();
            if !meta.is_file() {
                continue;
            }
            let Some(id) = Id::parse_some(entry.name(), tpe) else { continue };
            let Some(len) = size(meta.content_length()) else {
                return Err(RusticError::new(ErrorKind::Backend, "A file in `{dir}` is larger than 4 GiB.").attach_context("dir", dir.clone()));
            };
            out.push((id, len));
        }
        Ok(out)
    }

    fn read_full(&self, tpe: FileType, id: &Id) -> RusticResult<Bytes> {
        let path = Self::path(tpe, id);
        Ok(self.operator.read(&path).map_err(|e| backend_err("Reading", &path, e))?.to_bytes())
    }

    /// Warm-up commands aren't used (no cold storage tier); the object key, for completeness.
    fn warmup_path(&self, tpe: FileType, id: &Id) -> String {
        Self::path(tpe, id)
    }

    fn read_partial(&self, tpe: FileType, id: &Id, _cacheable: bool, offset: u32, length: u32) -> RusticResult<Bytes> {
        let path = Self::path(tpe, id);
        let range = u64::from(offset)..u64::from(offset) + u64::from(length);
        Ok(self
            .operator
            .read_options(&path, ReadOptions { range: range.into(), ..Default::default() })
            .map_err(|e| backend_err("Partially reading", &path, e))?
            .to_bytes())
    }
}

impl WriteBackend for S3Backend {
    /// Nothing to create: S3 has no directories, and every listing here is by prefix (a repository needs no marker
    /// objects, and one made before this, with them, reads the same: list_with_size skips anything but a file). init is
    /// then the config and a key, a few round trips, not 260 sequential marker PUTs before them (about a minute to a far region).
    fn create(&self) -> RusticResult<()> {
        Ok(())
    }

    fn write_bytes(&self, tpe: FileType, id: &Id, _cacheable: bool, content: BytesList) -> RusticResult<()> {
        let path = Self::path(tpe, id);
        if tpe == FileType::Pack {
            // (one PUT per pack, as before, with the pack's bytes exactly as rustic encrypted them; it runs while the
            //  packer fills the next one)
            let bytes = content.into_vec();
            let n: u64 = bytes.iter().map(|b| b.len() as u64).sum();
            let (op, p, create_only) = (self.put.clone(), path.clone(), self.create_only);
            #[cfg(feature = "test-upload-hooks")]
            let (fail, delay) = test_hooks::next_pack();
            if self.uploads.by_line {
                let once = self.once.clone();
                return self
                    .uploads
                    .start_by_line(n, move || {
                        let (op, once, p, bytes) = (op.clone(), once.clone(), p.clone(), bytes.clone());
                        async move {
                            #[cfg(feature = "test-upload-hooks")]
                            {
                                tokio::time::sleep(delay).await;
                                if fail {
                                    return Err(Failed { why: format!("writing `{p}` failed in the S3 backend: SB_TEST_FAIL_PACK"), again: false });
                                }
                                test_hooks::before_create(&op, &p).await;
                            }
                            #[cfg(feature = "test-upload-hooks")]
                            let twice = bytes.clone();
                            let r = one_try(&op, &once, &p, bytes, n, create_only).await;
                            #[cfg(feature = "test-upload-hooks")]
                            let r = match r {
                                Ok(_) if create_only => test_hooks::again(&op, &p, twice, n, true).await.map_err(|why| Failed { why, again: false }),
                                r => r,
                            };
                            r
                        }
                    })
                    .map_err(|why| upload_err("Writing", &path, why));
            }
            return self
                .uploads
                .start(n, async move {
                    #[cfg(feature = "test-upload-hooks")]
                    {
                        tokio::time::sleep(delay).await;
                        if fail {
                            return Err(format!("writing `{p}` failed in the S3 backend: SB_TEST_FAIL_PACK"));
                        }
                        test_hooks::before_create(&op, &p).await;
                    }
                    if create_only {
                        let r = write_new(&op, &p, bytes.clone(), n, true).await;
                        #[cfg(feature = "test-upload-hooks")]
                        let r = match r { Ok(_) => test_hooks::again(&op, &p, bytes, n, true).await, e => e };
                        return r;
                    }
                    op.write(&p, bytes).await.map(|_| n).map_err(|e| format!("writing `{p}` failed in the S3 backend: {}", cause(&e)))
                })
                .map_err(|why| upload_err("Writing", &path, why));
        }
        // (an index, a snapshot, a key or the config: only after every pack before it is stored, and like a pack never
        //  started or retried once the save's deadline has passed)
        self.uploads.drain().map_err(|why| upload_err("Writing", &path, why))?;
        if self.create_only {
            let bytes = content.into_vec();
            let n: u64 = bytes.iter().map(|b| b.len() as u64).sum();
            let (op, hashed, p) = (self.put.clone(), content_named(tpe), path.clone());
            #[cfg(feature = "test-upload-hooks")]
            let again = bytes.clone();
            let write = async move {
                let r = write_new(&op, &p, bytes, n, hashed).await;
                #[cfg(feature = "test-upload-hooks")]
                let r = match r { Ok(_) => test_hooks::again(&op, &p, again, n, hashed).await, e => e };
                r
            };
            _ = self
                .uploads
                .now("a write", write)
                .map_err(|why| upload_err("Writing", &path, why))?
                .map_err(|why| upload_err("Writing", &path, why))?;
            return Ok(());
        }
        _ = self
            .uploads
            .now("a write", self.put.write(&path, content.into_vec()))
            .map_err(|why| upload_err("Writing", &path, why))?
            .map_err(|e| backend_err("Writing", &path, e))?;
        Ok(())
    }

    fn remove(&self, tpe: FileType, id: &Id, _cacheable: bool) -> RusticResult<()> {
        let path = Self::path(tpe, id);
        // (create-only storage: nothing written is ever removed, so no removal is attempted)
        if self.create_only {
            return Err(create_only_refusal(&path));
        }
        self.uploads.drain().map_err(|why| upload_err("Deleting", &path, why))?;
        self.uploads
            .now("a delete", self.put.delete(&path))
            .map_err(|why| upload_err("Deleting", &path, why))?
            .map_err(|e| backend_err("Deleting", &path, e))?;
        Ok(())
    }
}

/// Tests only (never in a release build: backup-build.sh enables no feature, and CI checks the pinned build holds no
/// trace of these names): SB_TEST_FAIL_PACK=<n> fails the n-th pack upload (1 is the first) without sending it, and
/// SB_TEST_PUT_DELAY_MS delays every pack upload, so a loopback save has several in flight.
#[cfg(feature = "test-upload-hooks")]
mod test_hooks {
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::Duration;

    static PACKS: AtomicU64 = AtomicU64::new(0);

    pub fn next_pack() -> (bool, Duration) {
        let n = PACKS.fetch_add(1, Ordering::SeqCst) + 1;
        let fail = std::env::var("SB_TEST_FAIL_PACK").ok().and_then(|v| v.parse::<u64>().ok()) == Some(n);
        let delay = std::env::var("SB_TEST_PUT_DELAY_MS").ok().and_then(|v| v.parse::<u64>().ok()).unwrap_or(0);
        (fail, Duration::from_millis(delay))
    }

    /// SB_TEST_PACK_TAKEN=1: before a pack's create-only write, an object of another size is put at its key (as a
    /// conflicting writer would): the write must fail, never replace it or take it for its own.
    pub async fn before_create(op: &opendal::Operator, p: &str) {
        if std::env::var_os("SB_TEST_PACK_TAKEN").is_some() {
            let _ = op.write(p, vec![0u8]).await;
        }
    }

    /// SB_TEST_PUT_TWICE=1: each create-only write is made a second time, as a retry after a lost answer would be: the
    /// second finds the key taken (412, or 409 under a lock) and must take the object, of its size, as its own when its
    /// name is a content hash (`hashed`), and fail when it isn't (the config).
    /// SB_TEST_LOCKED_409=1: the second attempt is answered as a bucket lock answers it (409, not 412), without a
    /// request: the same rule decides.
    pub async fn again(op: &opendal::Operator, p: &str, bytes: Vec<bytes::Bytes>, n: u64, hashed: bool) -> std::result::Result<u64, String> {
        if std::env::var_os("SB_TEST_LOCKED_409").is_some() {
            return super::after_failed_create(op, p, n, hashed, "409 ObjectLockedByBucketPolicy").await;
        }
        if std::env::var_os("SB_TEST_PUT_TWICE").is_none() {
            return Ok(n);
        }
        super::write_new(op, p, bytes, n, hashed).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_content_named_files_take_a_same_size_object_as_their_own() {
        for tpe in [FileType::Pack, FileType::Index, FileType::Snapshot, FileType::Key] {
            assert!(content_named(tpe), "{tpe:?}");
        }
        assert!(!content_named(FileType::Config));
    }

    #[test]
    fn a_create_only_backend_never_removes() {
        let d = Destination {
            endpoint: "https://127.0.0.1:9".into(),
            bucket: "b".into(),
            prefix: "p".into(),
            region: "auto".into(),
            access_key_id: "k".into(),
            secret_access_key: "s".into(),
            session_token: None,
            plain_http: false,
        };
        let be = S3Backend::new(&d, UploadPlan { create_only: true, ..UploadPlan::default() }).unwrap();
        let e = be.remove(FileType::Pack, &Id::default(), false).unwrap_err();
        assert!(e.to_string().contains("never removed"), "{e}");
        assert!(e.is_code(CREATE_ONLY_REFUSED), "{e}");
    }
    use std::sync::atomic::AtomicUsize;

    fn plan(uploads: usize, deadline_ms: Option<u64>) -> UploadPlan {
        UploadPlan { uploads, max_bytes: IN_FLIGHT_BYTES, deadline: deadline_ms.map(|ms| Instant::now() + Duration::from_millis(ms)), create_only: false, by_line: false }
    }

    /// A fake PUT: `n` bytes after `ms`, counting how many run at once.
    fn put(live: &Arc<AtomicUsize>, most: &Arc<AtomicUsize>, n: u64, ms: u64, fail: bool) -> impl Future<Output = std::result::Result<u64, String>> + Send + 'static {
        let (live, most) = (live.clone(), most.clone());
        async move {
            let now = live.fetch_add(1, Ordering::SeqCst) + 1;
            most.fetch_max(now, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(ms)).await;
            live.fetch_sub(1, Ordering::SeqCst);
            if fail { Err("the PUT failed".to_string()) } else { Ok(n) }
        }
    }

    fn counters() -> (Arc<AtomicUsize>, Arc<AtomicUsize>) {
        (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)))
    }

    #[test]
    fn at_most_the_plan_s_uploads_are_in_flight_and_drain_waits_for_every_one() {
        let up = Arc::new(Uploads::new(plan(4, None)));
        let (live, most) = counters();
        for _ in 0..20 {
            up.start(1000, put(&live, &most, 1000, 30, false)).unwrap();
        }
        up.drain().unwrap();
        assert_eq!(live.load(Ordering::SeqCst), 0, "drain returned with nothing in flight");
        assert_eq!(up.done_bytes(), 20_000, "every pack's bytes, once");
        assert_eq!(up.peak(), 4, "4 at once, never more");
        assert!(most.load(Ordering::SeqCst) <= 4);
    }

    #[test]
    fn the_bytes_in_flight_stay_under_the_bound_whatever_the_pack_size_and_an_oversized_pack_goes_alone() {
        const MIB: u64 = 1 << 20;
        // (packs of a quarter of the bound: the count would allow 16, the bytes allow 4)
        let quarter = IN_FLIGHT_BYTES / 4;
        let up = Arc::new(Uploads::new(plan(16, None)));
        let (live, most) = counters();
        for _ in 0..12 {
            up.start(quarter, put(&live, &most, quarter, 20, false)).unwrap();
        }
        up.drain().unwrap();
        assert_eq!(up.peak(), 4, "the bound / a quarter of it");
        // (the bound is returned as uploads finish: after the drain, a second batch has the whole bound again, so a
        //  leak can't quietly serialize every later save)
        assert_eq!(up.st.lock().unwrap().bytes, 0, "nothing in flight after the drain");
        let (live2, most2) = counters();
        for _ in 0..8 {
            up.start(quarter, put(&live2, &most2, quarter, 20, false)).unwrap();
        }
        up.drain().unwrap();
        assert_eq!(most2.load(Ordering::SeqCst), 4, "the second batch: 4 in flight again");
        // (a pack over the bound: one at a time)
        let over = IN_FLIGHT_BYTES + MIB;
        let up = Arc::new(Uploads::new(plan(16, None)));
        let (live, most) = counters();
        for _ in 0..3 {
            up.start(over, put(&live, &most, over, 20, false)).unwrap();
        }
        up.drain().unwrap();
        assert_eq!(up.peak(), 1);
        assert_eq!(up.done_bytes(), 3 * over);
    }

    #[test]
    fn a_request_s_own_bytes_bound_holds() {
        const MIB: u64 = 1 << 20;
        let up = Arc::new(Uploads::new(UploadPlan { uploads: 16, max_bytes: 64 * MIB, deadline: None, create_only: false, by_line: false }));
        let (live, most) = counters();
        for _ in 0..8 {
            up.start(30 * MIB, put(&live, &most, 30 * MIB, 20, false)).unwrap();
        }
        up.drain().unwrap();
        assert_eq!(up.peak(), 2, "64 MiB / 30 MiB packs");
    }

    #[test]
    fn the_defaults_are_32_uploads_and_768_mib_in_flight() {
        assert_eq!(Uploads::new(UploadPlan::default()).max, 32);
        assert_eq!(IN_FLIGHT_BYTES, 768 << 20);
        // (32 of the largest packs measured, 44 MiB, would be over the bytes bound: it, not the count, limits them)
        assert!(32 * (44 << 20) > IN_FLIGHT_BYTES && 17 * (44 << 20) <= IN_FLIGHT_BYTES);
    }

    #[test]
    fn the_plan_s_count_is_clamped_to_1_through_32() {
        assert_eq!(Uploads::new(plan(0, None)).max, 1);
        assert_eq!(Uploads::new(plan(1000, None)).max, UPLOADS_MAX);
    }

    #[test]
    fn one_failed_upload_fails_every_later_write_and_the_drain_and_counts_no_bytes() {
        let up = Arc::new(Uploads::new(plan(2, None)));
        let (live, most) = counters();
        up.start(10, put(&live, &most, 10, 5, false)).unwrap();
        up.start(20, put(&live, &most, 20, 5, true)).unwrap();
        assert!(up.drain().is_err(), "the drain (before an index or snapshot) reports the failure");
        assert!(up.start(30, put(&live, &most, 30, 5, false)).is_err(), "no pack is sent after a failure");
        assert!(up.drain().is_err(), "and every later write is refused");
        assert_eq!(up.done_bytes(), 10, "only the stored pack counts");
    }

    #[test]
    fn a_failure_while_the_packer_waits_for_a_slot_stops_it_there() {
        let up = Arc::new(Uploads::new(plan(1, None)));
        let (live, most) = counters();
        up.start(10, put(&live, &most, 10, 50, true)).unwrap();
        // (the one slot is taken: this waits, then finds the failure)
        assert!(up.start(10, put(&live, &most, 10, 5, false)).is_err());
        assert_eq!(up.done_bytes(), 0);
    }

    #[test]
    fn an_upload_running_past_the_deadline_fails_the_save_and_nothing_starts_after_it() {
        let up = Arc::new(Uploads::new(plan(2, Some(100))));
        let (live, most) = counters();
        let t0 = Instant::now();
        up.start(10, put(&live, &most, 10, 5_000, false)).unwrap();
        let e = up.drain().unwrap_err();
        assert!(t0.elapsed() < Duration::from_secs(2), "stopped at the deadline, not after the PUT's 5 s");
        assert!(e.contains("deadline"), "{e}");
        assert!(up.start(10, put(&live, &most, 10, 5, false)).is_err());
        assert_eq!(up.done_bytes(), 0);
    }

    #[test]
    fn a_queued_upload_first_polled_after_the_deadline_is_refused_unsent_and_counts_nothing() {
        let up = Arc::new(Uploads::new(plan(2, Some(50))));
        let sent = Arc::new(AtomicUsize::new(0));
        let s = sent.clone();
        up.acquire(10).unwrap(); // (the slot was taken before the deadline, as start() takes it)
        std::thread::sleep(Duration::from_millis(80));
        let r = runtime().block_on(up.clone().guarded(async move { s.fetch_add(1, Ordering::SeqCst); Ok(10) }));
        up.finish(10, r.clone());
        assert!(r.unwrap_err().contains("deadline"));
        assert_eq!(sent.load(Ordering::SeqCst), 0, "never sent");
        assert!(up.drain().is_err(), "the drain fails");
        assert_eq!(up.done_bytes(), 0);
    }

    #[test]
    fn an_upload_that_finishes_after_the_deadline_counts_as_failed_and_its_bytes_are_not_counted() {
        // (the upload is pending before the deadline and ready on its next poll, after it: tokio's timeout polls the
        //  upload first, so without the check after it the late result would win)
        let up = Arc::new(Uploads::new(plan(2, Some(100))));
        up.acquire(10).unwrap();
        let polls = Arc::new(AtomicUsize::new(0));
        let p = polls.clone();
        let late = std::future::poll_fn(move |cx| {
            if p.fetch_add(1, Ordering::SeqCst) == 0 {
                let w = cx.waker().clone();
                std::thread::spawn(move || { std::thread::sleep(Duration::from_millis(130)); w.wake(); });
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(Ok(10u64))
            }
        });
        let r = runtime().block_on(up.clone().guarded(late));
        up.finish(10, r.clone());
        assert_eq!(polls.load(Ordering::SeqCst), 1, "never polled after the deadline (a poll can be where a retry goes out)");
        assert!(r.is_err(), "a result after the deadline is a failure: {r:?}");
        assert!(up.drain().is_err());
        assert_eq!(up.done_bytes(), 0);
    }

    #[test]
    fn a_poll_that_starts_before_the_deadline_and_returns_success_after_it_is_a_failure() {
        // (one poll, begun before the deadline, that returns Ok after it: the gate before the poll passed, so only the
        //  check on completion catches it)
        let up = Arc::new(Uploads::new(plan(2, Some(100))));
        up.acquire(10).unwrap();
        let polls = Arc::new(AtomicUsize::new(0));
        let p = polls.clone();
        let slow = std::future::poll_fn(move |_| {
            p.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(150));
            std::task::Poll::Ready(Ok(10u64))
        });
        let r = runtime().block_on(up.clone().guarded(slow));
        up.finish(10, r.clone());
        assert_eq!(polls.load(Ordering::SeqCst), 1);
        assert!(r.unwrap_err().contains("deadline"));
        assert!(up.drain().is_err());
        assert_eq!(up.done_bytes(), 0);
    }

    #[test]
    fn after_the_deadline_no_index_or_snapshot_write_is_made_even_with_nothing_in_flight() {
        let up = Arc::new(Uploads::new(plan(2, Some(20))));
        let sent = Arc::new(AtomicUsize::new(0));
        let s = sent.clone();
        assert_eq!(up.now("a write", async { 1 }), Ok(1), "before the deadline: made");
        std::thread::sleep(Duration::from_millis(40));
        assert!(up.drain().is_ok(), "nothing in flight, nothing failed");
        let r = up.now("a write", async move { s.fetch_add(1, Ordering::SeqCst) });
        assert!(r.unwrap_err().contains("deadline"), "but the deadline has passed");
        assert_eq!(sent.load(Ordering::SeqCst), 0, "never sent");
        assert_eq!(Arc::new(Uploads::new(plan(2, None))).now("a write", async { 2 }), Ok(2), "no deadline: always made");
    }

    #[test]
    fn a_snapshot_write_whose_request_failed_before_the_deadline_is_not_retried_after_it() {
        // (the first request fails at 0 ms and the retry is due at 130 ms, past the 100 ms deadline: the retry's poll,
        //  where its request would go out, never happens, and the write fails)
        let up = Arc::new(Uploads::new(plan(2, Some(100))));
        let polls = Arc::new(AtomicUsize::new(0));
        let p = polls.clone();
        let retrying = std::future::poll_fn(move |cx| {
            if p.fetch_add(1, Ordering::SeqCst) == 0 {
                let w = cx.waker().clone();
                std::thread::spawn(move || { std::thread::sleep(Duration::from_millis(130)); w.wake(); });
                std::task::Poll::Pending
            } else {
                std::task::Poll::Ready(Ok::<(), String>(()))
            }
        });
        let r = up.now("a write", retrying);
        assert_eq!(polls.load(Ordering::SeqCst), 1, "one attempt, none after the deadline");
        assert!(r.unwrap_err().contains("deadline"));
    }

    #[test]
    fn a_packer_waiting_for_a_slot_stops_at_the_deadline() {
        let up = Arc::new(Uploads::new(plan(1, Some(100))));
        let (live, most) = counters();
        up.start(10, put(&live, &most, 10, 5_000, false)).unwrap();
        let t0 = Instant::now();
        assert!(up.start(10, put(&live, &most, 10, 5, false)).is_err());
        assert!(t0.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn done_bytes_only_grows() {
        let up = Arc::new(Uploads::new(plan(8, None)));
        let (live, most) = counters();
        let watcher = {
            let up = up.clone();
            std::thread::spawn(move || {
                let mut last = 0;
                for _ in 0..200 {
                    let now = up.done_bytes();
                    assert!(now >= last, "done_bytes went down: {last} -> {now}");
                    last = now;
                    std::thread::sleep(Duration::from_millis(1));
                }
            })
        };
        for i in 0..40 {
            up.start(100, put(&live, &most, 100, 3 + (i % 5), i == 39)).unwrap();
        }
        let _ = up.drain();
        watcher.join().unwrap();
        assert_eq!(up.done_bytes(), 39 * 100, "the failed pack's bytes never counted");
    }

    /// A line that carries `rate` bytes a second, shared by all that is on its way, to a store that cuts off what takes
    /// 9 minutes. `down`: from when to when (seconds) every request fails at once.
    struct Line {
        rate: u64,
        down: std::ops::Range<u64>,
        start: tokio::time::Instant,
        live: AtomicUsize,
        most: AtomicUsize,
        cut: AtomicUsize,
    }

    impl Line {
        async fn put(self: Arc<Self>, n: u64) -> std::result::Result<u64, Failed> {
            struct Off(Arc<Line>, bool);
            impl Drop for Off {
                fn drop(&mut self) {
                    self.0.live.fetch_sub(1, Ordering::SeqCst);
                    self.0.cut.fetch_add(usize::from(!self.1), Ordering::SeqCst);
                }
            }
            self.most.fetch_max(self.live.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
            let mut off = Off(self.clone(), false);
            let (began, mut sent) = (tokio::time::Instant::now(), 0);
            while sent < n {
                if self.down.contains(&self.start.elapsed().as_secs()) {
                    off.1 = true;
                    return Err(Failed { why: "no line".into(), again: true });
                }
                if began.elapsed() >= Duration::from_secs(540) {
                    return Err(Failed { why: "cut off".into(), again: true });
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
                sent += self.rate / self.live.load(Ordering::SeqCst) as u64;
            }
            off.1 = true;
            Ok(n)
        }
    }

    /// `packs` packs of `n` bytes over such a line, taken as the packer hands them out: how it ended, the line, the seconds.
    fn over(rate: u64, down: std::ops::Range<u64>, uploads: usize, packs: usize, n: u64) -> (std::result::Result<(), String>, Arc<Line>, u64) {
        tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap().block_on(async {
            let up = Arc::new(Uploads::new(UploadPlan { uploads, max_bytes: BY_LINE_BYTES, by_line: true, ..UploadPlan::default() }));
            let line = Arc::new(Line { rate, down, start: tokio::time::Instant::now(), live: AtomicUsize::new(0), most: AtomicUsize::new(0), cut: AtomicUsize::new(0) });
            let jobs: Vec<_> = (0..packs).map(|_| {
                let (up, line) = (up.clone(), line.clone());
                tokio::spawn(up.tries(move || line.clone().put(n)))
            }).collect();
            let mut r = Ok(());
            for j in jobs {
                if let Err(e) = j.await.unwrap() {
                    up.st.lock().unwrap().failed.get_or_insert(e.clone());
                    r = Err(e);
                }
            }
            let took = line.start.elapsed().as_secs();
            (r, line, took)
        })
    }

    const MB: u64 = 1_000_000;

    #[test]
    fn a_slow_line_carries_a_big_save_and_nothing_is_cut_off() {
        // (1 Mbit/s: 480 MB take 64 minutes at best)
        let (r, line, took) = over(125_000, 0..0, 32, 30, 16 * MB);
        r.unwrap();
        assert_eq!(line.cut.load(Ordering::SeqCst), 0);
        assert!((3840..3900).contains(&took), "{took} s");
        // (packs of an older volume, 70 MB: two at once don't get through in time, one does)
        let (r, line, _) = over(160_000, 0..0, 32, 6, 70 * MB);
        r.unwrap();
        assert!(line.cut.load(Ordering::SeqCst) <= 2);
    }

    #[test]
    fn a_pack_that_takes_nearly_as_long_as_a_request_may_gets_through_alone() {
        // (64 MB at 1 Mbit/s: 512 seconds. The first two together are cut off by the store at 540, then each goes alone)
        let (r, line, took) = over(125_000, 0..0, 32, 4, 64 * MB);
        r.unwrap();
        assert_eq!(line.cut.load(Ordering::SeqCst), 2);
        assert!((540 + 4 * 512..540 + 4 * 512 + 30).contains(&took), "{took} s");
    }

    #[test]
    fn a_fast_line_gets_all_the_uploads_of_the_plan() {
        let (r, line, _) = over(1000 * MB, 0..0, 32, 600, 16 * MB);
        r.unwrap();
        assert_eq!(line.most.load(Ordering::SeqCst), 32);
        let (r, line, _) = over(1000 * MB, 0..0, 4, 100, 16 * MB);
        r.unwrap();
        assert_eq!(line.most.load(Ordering::SeqCst), 4, "never more than the plan's");
    }

    #[test]
    fn a_line_that_comes_back_is_waited_for_and_one_that_does_not_ends_the_save() {
        let (r, _, _) = over(MB, 60..180, 32, 40, 16 * MB);
        r.unwrap();
        let (r, _, took) = over(MB, 60..u64::MAX, 32, 40, 16 * MB);
        assert_eq!(r.unwrap_err(), "no line");
        assert!((180..600).contains(&took), "{took} s");
        // (far too slow for a pack: said after some tries, not never)
        let (r, _, took) = over(10_000, 0..0, 32, 40, 16 * MB);
        assert!(r.unwrap_err().ends_with(NOT_REACHED));
        assert!(took <= 3600, "{took} s");
    }

    #[test]
    fn what_cannot_pass_is_not_tried_again() {
        let up = Arc::new(Uploads::new(UploadPlan { by_line: true, ..UploadPlan::default() }));
        let tried = Arc::new(AtomicUsize::new(0));
        let t = tried.clone();
        up.start_by_line(1, move || {
            t.fetch_add(1, Ordering::SeqCst);
            async { Err(Failed { why: "refused".into(), again: false }) }
        }).unwrap();
        assert_eq!(up.drain().unwrap_err(), "refused");
        assert_eq!(tried.load(Ordering::SeqCst), 1);
        assert!(up.start_by_line(1, || async { Ok(1) }).is_err(), "nothing begins after a failure");
    }
}
