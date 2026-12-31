//! Access to the storage that ends and is renewed while a command runs.
//!
//! It comes in one of two ways, with `expires`, the unix seconds (by this computer's clock) at which it ends:
//!   - on standard input (`SBCLOUD_CREDS=-`), so that it is in memory only: one line of JSON, `{"access_key_id": "...",
//!     "secret_access_key": "...", "session_token": "...", "s3_endpoint": "...", "expires": 1800000000}`, and another
//!     such line whenever it is renewed. The newest whole line counts. When the input is closed, whoever gave the access
//!     is gone: nothing more is asked of the storage.
//!   - in the credential file, with a line `expires=<unix seconds>`: whoever renews it writes the file again, whole and
//!     by renaming a new one into place. Without the line, the file is read once, as ever.
//! So a command goes on for as long as its access is renewed, 2 minutes ahead or more.

use crate::{complete, parse_creds, put_cred, say_err};
use anyhow::{bail, Result};
use reqsign_aws_v4::Credential;
use reqsign_core::{time::Timestamp, Context, ProvideCredential, ProvideCredentialChain};
use std::collections::BTreeMap;
use std::io::{BufRead, Read};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// How long the requests wait together for access that has ended to be renewed (a computer that slept: what renews it
/// wakes up too), from the first one that needed it.
const WAIT: Duration = Duration::from_secs(60);
/// Access that ends this soon isn't begun with, if a second look at the file may find better.
const NEAR: i64 = 5;

/// No line of the input is longer.
const LINE: u64 = 64 * 1024;

type Creds = BTreeMap<String, String>;

/// Whether the last request that got no access was given up because that had ended (and none has got any since).
static OVER: AtomicBool = AtomicBool::new(false);

pub fn over() -> bool {
    OVER.load(Ordering::SeqCst)
}

/// Where renewed access comes from.
#[derive(Clone)]
pub enum Source {
    File(PathBuf),
    Input(Arc<Input>),
}

#[derive(Default)]
pub struct Input {
    st: Mutex<Got>,
    cv: Condvar,
}

#[derive(Default)]
struct Got {
    /// The first line about access, or why it can't be used: the command begins with that one or not at all, whatever
    /// has come after it by the time it's asked for.
    first: Option<std::result::Result<Creds, String>>,
    newest: Option<Creds>,
    closed: bool,
}

impl Input {
    /// Reads `from` for as long as the command runs.
    pub fn listen(from: impl BufRead + Send + 'static) -> Arc<Self> {
        let (me, mut from) = (Arc::new(Self::default()), from);
        let to = me.clone();
        std::thread::spawn(move || loop {
            let mut line = vec![];
            // (what the input ended in the middle of is no line)
            let whole = (&mut from).take(LINE).read_until(b'\n', &mut line).is_ok() && line.last() == Some(&b'\n');
            let read = whole.then(|| parse_line(&line));
            let mut st = to.st.lock().unwrap_or_else(|e| e.into_inner());
            match read {
                Some(Ok(Some(c))) => {
                    st.first.get_or_insert_with(|| Ok(c.clone()));
                    st.newest = Some(c);
                }
                Some(Err(e)) if st.first.is_none() => {
                    st.first = Some(Err(e.to_string()));
                    st.closed = true;
                }
                Some(_) => {}
                None => st.closed = true,
            }
            to.cv.notify_all();
            if st.closed {
                return;
            }
        });
        me
    }

    /// What the first line says: waited for.
    pub fn first(&self) -> Result<Creds> {
        let st = self.st.lock().unwrap_or_else(|e| e.into_inner());
        let (st, _) = self.cv.wait_timeout_while(st, WAIT, |g| g.first.is_none() && !g.closed).unwrap_or_else(|e| e.into_inner());
        match &st.first {
            Some(Ok(c)) => Ok(c.clone()),
            Some(Err(why)) => bail!("{why}"),
            None => bail!("no credentials came on standard input; nothing was sent"),
        }
    }
}

/// One line of the input: the credentials, or None for one about something else, which a newer caller may send. (Its
/// errors never say what it held.)
fn parse_line(line: &[u8]) -> Result<Option<Creds>> {
    let Ok(serde_json::Value::Object(o)) = serde_json::from_slice(line) else { bail!("the credentials on standard input aren't a line of JSON; nothing was sent") };
    let mut c = Creds::new();
    const NAMES: [&str; 5] = ["access_key_id", "secret_access_key", "session_token", "s3_endpoint", "expires"];
    if !NAMES[..4].iter().any(|k| o.contains_key(*k)) {
        return Ok(None);
    }
    for (k, v) in o.into_iter().filter(|(k, _)| NAMES.contains(&k.as_str())) {
        match v {
            serde_json::Value::String(v) => put_cred(&mut c, &k, &v)?,
            serde_json::Value::Number(v) if k == "expires" => put_cred(&mut c, &k, &v.to_string())?,
            serde_json::Value::Null => {}
            _ => bail!("the credentials on standard input hold what is no text; nothing was sent"),
        }
    }
    complete(c).map(Some)
}

/// When a credential file's access ends, if it says so.
pub fn expires(creds: &BTreeMap<String, String>) -> anyhow::Result<Option<i64>> {
    match creds.get("expires") {
        None => Ok(None),
        Some(v) => match v.parse::<i64>() {
            Ok(t) if t > 0 => Ok(Some(t)),
            _ => Err(anyhow::anyhow!("the credentials' expires isn't a time in unix seconds; nothing was sent")),
        },
    }
}

/// The credentials that `from` has, asked for again whenever they are about to end.
pub fn chain(from: Source, endpoint: String) -> ProvideCredentialChain<Credential> {
    ProvideCredentialChain::new().push(Renewed { from, endpoint, waits: Mutex::default(), reading: Default::default() })
}

fn unix_now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as i64)
}

struct Renewed {
    from: Source,
    /// The endpoint the command began with: a renewal can't send it elsewhere on the way.
    endpoint: String,
    /// The end of the access that is waited for, and since when: one wait for all requests, also for one that is made
    /// again after it ran out of time in it.
    waits: Mutex<Option<(Option<i64>, tokio::time::Instant)>>,
    /// The read of the file that is under way, and until when it's waited for. One for all requests too: it goes on when the
    /// one that began it is given up, and a disk that doesn't answer has only this one to answer.
    reading: Mutex<Option<Reading>>,
}

type Reading = (tokio::time::Instant, tokio::task::JoinHandle<std::io::Result<String>>);

/// What there is for a request now.
enum Now {
    Held(Credential),
    /// Nothing that still holds: when it ended, if that is known, and why the file can't be read, if that is it.
    Not(Option<i64>, Option<String>),
    /// The disk that the file is on didn't answer in time.
    Stuck,
    /// Nobody is there to renew it.
    Closed,
}

impl std::fmt::Debug for Renewed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Renewed")
    }
}

impl Renewed {
    /// The file's text, read on a thread of its own. None: the disk doesn't answer.
    async fn text(&self, path: &std::path::Path) -> Option<std::io::Result<String>> {
        loop {
            // (given up here, by this limit or by who asks, it's still there for the next one)
            let done = {
                let mut reading = self.reading.lock().unwrap_or_else(|e| e.into_inner());
                let (until, read) = reading.get_or_insert_with(|| {
                    // (within the wait for access, if there is one, and 5 s at least)
                    let (now, waits) = (tokio::time::Instant::now(), *self.waits.lock().unwrap_or_else(|e| e.into_inner()));
                    let until = waits.map(|(_, since)| since + WAIT).filter(|until| *until > now).map_or(now + WAIT, |until| until.max(now + Duration::from_secs(5)));
                    let path = path.to_path_buf();
                    (until, tokio::task::spawn_blocking(move || std::fs::read_to_string(path)))
                });
                if !read.is_finished() && tokio::time::Instant::now() >= *until {
                    return None;
                }
                if read.is_finished() { reading.take() } else { None }
            };
            if let Some((_, read)) = done {
                return Some(read.await.unwrap_or_else(|e| Err(std::io::Error::other(e))));
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// What is given now.
    async fn read(&self) -> Now {
        let c = match &self.from {
            Source::File(path) => {
                match self.text(path).await {
                    // (one that isn't whole isn't renewed yet)
                    Some(Ok(t)) => parse_creds(&t).ok().filter(|c| c.contains_key("expires")),
                    Some(Err(e)) => return Now::Not(None, Some(e.to_string())),
                    None => return Now::Stuck,
                }
            }
            Source::Input(input) => {
                let st = input.st.lock().unwrap_or_else(|e| e.into_inner());
                if st.closed {
                    return Now::Closed;
                }
                st.newest.clone()
            }
        };
        let Some(c) = c else { return Now::Not(None, None) };
        let (end, now) = (expires(&c).ok().flatten(), unix_now());
        if c["s3_endpoint"] != self.endpoint || end.is_some_and(|end| end <= now + NEAR) {
            return Now::Not(end, None);
        }
        // (the signer keeps what holds for 2 minutes more, and asks again for anything less. The input is in memory, and
        //  may be closed by now: it is asked for every request)
        let until = match &self.from {
            Source::File(_) => end,
            Source::Input(_) => Some(end.unwrap_or(i64::MAX).min(now + 60)),
        };
        let Some(Ok(until)) = until.map(Timestamp::from_second) else { return Now::Not(end, None) };
        // (parse_creds and parse_line have kept each out of the output)
        Now::Held(Credential {
            access_key_id: c["access_key_id"].clone(),
            secret_access_key: c["secret_access_key"].clone(),
            session_token: c.get("session_token").cloned(),
            expires_in: Some(until),
        })
    }
}

impl ProvideCredential for Renewed {
    type Credential = Credential;

    async fn provide_credential(&self, _: &Context) -> reqsign_core::Result<Option<Credential>> {
        let mut since = tokio::time::Instant::now();
        loop {
            let (end, unread) = match self.read().await {
                Now::Held(c) => {
                    *self.waits.lock().unwrap_or_else(|e| e.into_inner()) = None;
                    OVER.store(false, Ordering::SeqCst);
                    return Ok(Some(c));
                }
                Now::Closed => {
                    if !OVER.swap(true, Ordering::SeqCst) {
                        say_err("sb-cloud: standard input was closed, and with it the access to the storage: nothing more is asked of it");
                    }
                    return Ok(None);
                }
                Now::Stuck => {
                    OVER.store(false, Ordering::SeqCst);
                    say_err("sb-cloud: the credential file can't be read (the disk doesn't answer)");
                    return Ok(None);
                }
                Now::Not(end, unread) => (end, unread),
            };
            {
                let mut waits = self.waits.lock().unwrap_or_else(|e| e.into_inner());
                since = match *waits {
                    Some((e, since)) if e == end => since,
                    // (what can't be read says no end: a wait that has begun goes on)
                    Some((_, since)) if unread.is_some() => since,
                    _ => waits.insert((end, since)).1,
                };
            }
            if since.elapsed() >= WAIT {
                match unread {
                    // (no word about the access itself)
                    Some(why) => {
                        OVER.store(false, Ordering::SeqCst);
                        say_err(&format!("sb-cloud: the credential file can't be read ({why})"));
                    }
                    None => {
                        if !OVER.swap(true, Ordering::SeqCst) {
                            say_err("sb-cloud: the access to the storage ended and wasn't renewed within a minute: run the command again once it is");
                        }
                    }
                }
                return Ok(None);
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Conf;
    use std::sync::Arc;

    /// A credential file of a test, and an S3 server on this machine that says yes and notes who asked.
    struct Bench {
        dir: PathBuf,
        at: String,
        who: Arc<Mutex<Vec<String>>>,
    }

    impl Drop for Bench {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    impl Bench {
        async fn new(name: &str) -> Self {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let dir = std::env::temp_dir().join(format!("sbcloud-unit-access-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let (at, who) = (format!("http://{}", l.local_addr().unwrap()), Arc::<Mutex<Vec<String>>>::default());
            let log = who.clone();
            tokio::spawn(async move {
                loop {
                    let (mut s, _) = l.accept().await.unwrap();
                    let mut got = vec![];
                    while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                        if s.read_buf(&mut got).await.unwrap() == 0 { break }
                    }
                    let got = String::from_utf8_lossy(&got).to_string();
                    log.lock().unwrap().push(got.split("Credential=").nth(1).map_or("nobody", |t| t.split('/').next().unwrap()).to_string());
                    let _ = s.write_all(b"HTTP/1.1 200 x\r\netag: \"e\"\r\ncontent-length: 1\r\nconnection: close\r\n\r\nx").await;
                }
            });
            Bench { dir, at, who }
        }
        /// As the holder writes it: whole, by a rename. `left`: the seconds until it ends.
        fn write(&self, id: &str, left: i64, at: &str) {
            let new = self.dir.join("new");
            std::fs::write(&new, format!("access_key_id={id}\nsecret_access_key=secret-of-{id}\nsession_token=token-of-{id}\ns3_endpoint={at}\nexpires={}\n", unix_now() + left)).unwrap();
            std::fs::rename(new, self.dir.join("creds")).unwrap();
        }
        fn op(&self) -> opendal::Operator {
            let path = self.dir.join("creds");
            let creds = parse_creds(&std::fs::read_to_string(&path).unwrap()).unwrap();
            Conf { name: "unit-access".into(), vid: None, bucket: "unit".into(), creds, renewed: Some(Source::File(path)), password: String::new() }.op().unwrap()
        }
        fn who(&self) -> Vec<String> {
            std::mem::take(&mut self.who.lock().unwrap())
        }
    }

    fn on_a_fast_clock<F: std::future::Future>(f: F) -> F::Output {
        tokio::runtime::Builder::new_current_thread().enable_all().start_paused(true).build().unwrap().block_on(f)
    }

    #[test]
    fn a_running_command_goes_on_with_renewed_access() {
        on_a_fast_clock(async {
            let b = Bench::new("renewed").await;
            b.write("unitfirst", 3600, &b.at);
            let op = b.op();
            op.read("HEAD").await.unwrap();
            // (an hour's access isn't read again for each request)
            b.write("unitunread", 3600, &b.at);
            op.read("HEAD").await.unwrap();
            assert_eq!(b.who(), ["unitfirst", "unitfirst"]);
            // (near its end the file is read before each request, and what it holds is good to its end)
            b.write("unitshort", 60, &b.at);
            let op = b.op();
            op.read("HEAD").await.unwrap();
            b.write("unitsecond", 3600, &b.at);
            op.read("HEAD").await.unwrap();
            assert_eq!(b.who(), ["unitshort", "unitsecond"]);
        });
    }

    #[test]
    fn ended_access_is_waited_for_once() {
        on_a_fast_clock(async {
            let b = Bench::new("ended").await;
            b.write("unitended", -1, &b.at);
            let (op, start) = (b.op(), tokio::time::Instant::now());
            // (renewed while a request waits: it goes out with the new one)
            let (r, _) = tokio::join!(op.read("HEAD"), async {
                tokio::time::sleep(Duration::from_secs(20)).await;
                b.write("unitlater", 3600, &b.at);
            });
            r.unwrap();
            assert!((20..25).contains(&start.elapsed().as_secs()), "{:?}", start.elapsed());
            assert_eq!(b.who(), ["unitlater"]);
            // (never renewed: a minute, and nothing is sent; the next requests don't wait again)
            b.write("unitended", -1, &b.at);
            let (op, start) = (b.op(), tokio::time::Instant::now());
            op.read("HEAD").await.unwrap_err();
            assert!((60..65).contains(&start.elapsed().as_secs()), "{:?}", start.elapsed());
            op.read("HEAD").await.unwrap_err();
            assert!(start.elapsed().as_secs() < 65, "{:?}", start.elapsed());
            assert!(b.who().is_empty(), "nothing was sent with access that had ended");
            // (another end is another wait, and one for all: a request that is given up and made again goes on with it. An end an hour off:
            // one a second off is the same as before, once the computer's clock has gone on by that)
            b.write("unitended", -3600, &b.at);
            let start = tokio::time::Instant::now();
            for _ in 0..2 {
                tokio::time::timeout(Duration::from_secs(25), op.read("HEAD")).await.unwrap_err();
            }
            let (one, two) = tokio::join!(op.read("HEAD"), op.stat("HEAD"));
            assert!(one.is_err() && two.is_err() && (59..65).contains(&start.elapsed().as_secs()), "{:?}", start.elapsed());
            // (a file that is gone is waited for as long, once)
            std::fs::remove_file(b.dir.join("creds")).unwrap();
            op.read("HEAD").await.unwrap_err();
            assert!(start.elapsed().as_secs() < 65 && b.who().is_empty(), "{:?}", start.elapsed());
            // (renewed after all: it goes on)
            b.write("unitatlast", 3600, &b.at);
            op.read("HEAD").await.unwrap();
            assert_eq!(b.who(), ["unitatlast"]);
        });
    }

    #[test]
    fn a_renewed_file_sends_nothing_elsewhere() {
        on_a_fast_clock(async {
            let (b, other) = (Bench::new("here").await, Bench::new("elsewhere").await);
            b.write("unithere", 60, &b.at);
            let op = b.op();
            b.write("unitmoved", 3600, &other.at);
            op.read("HEAD").await.unwrap_err();
            assert!(b.who().is_empty() && other.who().is_empty());
        });
    }

    /// Lets go whoever still waits for the pipe at the end of a test: the test's threads are waited for.
    #[cfg(unix)]
    struct Written(PathBuf);
    #[cfg(unix)]
    impl Drop for Written {
        fn drop(&mut self) {
            let _ = std::fs::OpenOptions::new().read(true).write(true).open(&self.0).map(|_open| std::thread::sleep(Duration::from_millis(100)));
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_read_that_gets_no_answer_is_one_for_all_requests() {
        on_a_fast_clock(async {
            let b = Bench::new("stuck").await;
            b.write("unitstuck", 60, &b.at);
            let op = b.op();
            // (a pipe that nobody writes to: whoever opens it is held up, as by a disk that hangs)
            let creds = b.dir.join("creds");
            std::fs::remove_file(&creds).unwrap();
            let at = std::ffi::CString::new(creds.to_str().unwrap()).unwrap();
            // SAFETY: `at` is a string that ends in a zero, and lives until the call is over.
            assert_eq!(unsafe { libc::mkfifo(at.as_ptr(), 0o600) }, 0, "{}", std::io::Error::last_os_error());
            let _end = Written(creds.clone());
            // (the clock doesn't run by itself while a thread is held up)
            let start = tokio::time::Instant::now();
            let asked = async {
                for _ in 0..2 {
                    tokio::time::timeout(Duration::from_secs(25), op.read("HEAD")).await.unwrap_err();
                }
                let (one, two) = tokio::join!(op.read("HEAD"), op.stat("HEAD"));
                assert!(one.is_err() && two.is_err());
                // (one that comes later isn't held up again)
                op.read("HEAD").await.unwrap_err();
                start.elapsed().as_secs()
            };
            tokio::pin!(asked);
            let took = loop {
                tokio::select! { biased; took = &mut asked => break took, () = tokio::time::advance(Duration::from_millis(500)) => {} }
                assert!(start.elapsed().as_secs() < 100, "held up for longer than one wait");
            };
            assert!((59..63).contains(&took), "{took} s");
            assert!(b.who().is_empty());
            // (it answers after all: that same read serves the next request)
            std::fs::write(&creds, format!("access_key_id=unitanswer\nsecret_access_key=secret-of-unitanswer\ns3_endpoint={}\nexpires={}\n", b.at, unix_now() + 3600)).unwrap();
            // (as soon as its thread has got it)
            let mut again = 0;
            while op.read("HEAD").await.is_err() {
                again += 1;
                assert!(again < 1000, "the read that began before has its answer, and no request gets it");
                std::thread::sleep(Duration::from_millis(5));
            }
            assert_eq!(b.who(), ["unitanswer"]);
        });
    }

    /// An input whose other end the test holds.
    struct Pipe(std::sync::mpsc::Receiver<Vec<u8>>);
    impl Read for Pipe {
        fn read(&mut self, to: &mut [u8]) -> std::io::Result<usize> {
            let Ok(b) = self.0.recv() else { return Ok(0) };
            to[..b.len()].copy_from_slice(&b);
            Ok(b.len())
        }
    }

    #[test]
    fn access_on_the_input_is_renewed_and_ends_with_it() {
        on_a_fast_clock(async {
            let b = Bench::new("input").await;
            let line = |id: &str, left: i64, at: &str| format!("{{\"access_key_id\":\"{id}\",\"secret_access_key\":\"secret-of-{id}\",\"session_token\":\"token-of-{id}\",\"s3_endpoint\":\"{at}\",\"expires\":{}}}\n", unix_now() + left);
            let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
            let input = Input::listen(std::io::BufReader::new(Pipe(rx)));
            // (the reader is a thread of its own: until what was written has been taken)
            let taken = |id: &'static str| {
                let input = input.clone();
                move || while input.st.lock().unwrap().newest.as_ref().is_none_or(|c| c["access_key_id"] != id) { std::thread::sleep(Duration::from_millis(1)) }
            };
            // (a line about something else is passed over, before the credentials and after them)
            tx.send(b"{\"other\":[1]}\n".to_vec()).unwrap();
            tx.send(line("inputfirst", 3600, &b.at).into_bytes()).unwrap();
            let creds = input.first().unwrap();
            let op = Conf { name: "unit-access".into(), vid: None, bucket: "unit".into(), creds, renewed: Some(Source::Input(input.clone())), password: String::new() }.op().unwrap();
            op.read("HEAD").await.unwrap();
            // (a renewal counts from the next request on; half a line, a broken one and another endpoint don't)
            tx.send(line("inputsecond", 3600, &b.at).into_bytes()).unwrap();
            taken("inputsecond")();
            op.read("HEAD").await.unwrap();
            tx.send(b"{\"access_key_id\":3}\n".to_vec()).unwrap();
            let half = line("inputthird", 3600, &b.at).into_bytes();
            tx.send(half[..20].to_vec()).unwrap();
            op.read("HEAD").await.unwrap();
            tx.send(half[20..].to_vec()).unwrap();
            taken("inputthird")();
            op.read("HEAD").await.unwrap();
            assert_eq!(b.who(), ["inputfirst", "inputsecond", "inputsecond", "inputthird"]);
            // (closed: the access would hold for an hour, but nothing more is asked, and nothing is waited for)
            drop(tx);
            while !input.st.lock().unwrap().closed { std::thread::sleep(Duration::from_millis(1)) }
            let start = tokio::time::Instant::now();
            op.read("HEAD").await.unwrap_err();
            assert!(start.elapsed().as_secs() < 5 && b.who().is_empty());
        });
        for (text, why) in [("", "no credentials came"), ("{\"access_key_id\":\"cutoffkey\"", "no credentials came"), ("SOMESECRET\n", "aren't a line of JSON"), ("{\"access_key_id\":[\"SOMESECRET\"]}\n", "no text"),
            ("{\"access_key_id\":\"inputkeyid\"}\n", "lack")] {
            let e = Input::listen(std::io::Cursor::new(text)).first().unwrap_err().to_string();
            assert!(e.contains(why) && !e.contains("SOMESECRET"), "{text:?}: {e}");
        }
    }

    #[test]
    fn the_first_line_about_access_decides_however_late_it_is_asked_for() {
        let line = |id: &str, at: &str| format!("{{\"access_key_id\":\"{id}\",\"secret_access_key\":\"secret-of-{id}\",\"s3_endpoint\":\"{at}\"}}\n");
        // (all of it is read before the first is asked for)
        let read = |text: String| {
            let input = Input::listen(std::io::Cursor::new(text));
            while !input.st.lock().unwrap().closed { std::thread::sleep(Duration::from_millis(1)) }
            input
        };
        let input = read(format!("not JSON\n{}", line("latergood", "here")));
        assert!(input.first().unwrap_err().to_string().contains("aren't a line of JSON"));
        assert!(input.st.lock().unwrap().newest.is_none(), "nothing after it is taken");
        let input = read(format!("{{\"other\":1}}\n{}{}", line("firstkey", "here"), line("secondkey", "elsewhere")));
        assert_eq!((input.first().unwrap()["access_key_id"].as_str(), input.first().unwrap()["s3_endpoint"].as_str()), ("firstkey", "here"));
        assert_eq!(input.st.lock().unwrap().newest.as_ref().unwrap()["access_key_id"], "secondkey", "a renewal, to be held against the first");
    }

    #[test]
    fn an_end_that_is_no_time_is_refused() {
        let base = "access_key_id=unitkeyid1\nsecret_access_key=unitsecret1\ns3_endpoint=x\n";
        assert_eq!(expires(&parse_creds(base).unwrap()).unwrap(), None);
        assert_eq!(expires(&parse_creds(&format!("{base}expires=1800000000\n")).unwrap()).unwrap(), Some(1_800_000_000));
        for bad in ["", "soon", "-5", "1.5", "2026-12-30T00:00:00Z"] {
            assert!(parse_creds(&format!("{base}expires={bad}\n")).is_err(), "{bad}");
        }
    }
}
