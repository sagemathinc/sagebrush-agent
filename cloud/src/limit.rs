//! `push --last-save --disk-wait SECONDS`: the answer comes in time, whatever this machine's disk does.
//!
//! A call to a disk that hangs can't be ended, not even by SIGKILL, and a process ends only when its last call has: writing a note, closing a
//! file, reading the time of a folder can each be that call. So the push is done by a copy of this process, the worker ([`split`]), made
//! before there are threads or open files. The first process holds nothing on any disk. It passes on what the worker prints, and has at any
//! time the answer that is true if the worker doesn't come back ([`waits`]). It never waits for a worker that it has given up.
//!
//! Only the first process decides whether HEAD may be moved: the worker asks ([`asks`]) and does nothing before the yes. Once the limit is
//! over there is no yes, so "HEAD isn't moved" stays true. After the yes the limit rests until the worker says what came of it. Nothing there
//! waits for this machine's disk, as far as anybody knows; there is a long limit from the yes to the end ([`HEAD`]).
//!
//! There is one limit for all that waits for a disk, and the worker counts it as the first process does ([`left`]). It rests while only the
//! storage is waited for ([`storage`]): a slow one is no disk that hangs.

use serde::{Deserialize, Serialize};
use std::io::{BufRead, BufReader, PipeReader, PipeWriter, Read, Write as _};
use std::os::fd::{AsRawFd, RawFd};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

/// How long all may take after the yes. The storage's answers, with all the tries, can take longer in theory: a push that is only slow is ended
/// too then, and what is said is true all the same.
pub(crate) const HEAD: Duration = Duration::from_secs(30 * 60);

/// (Tests, hooks build only: SBCLOUD_TEST_HEAD_SECONDS instead)
fn head_limit() -> Duration {
    #[cfg(feature = "test-index-hooks")]
    if let Some(s) = std::env::var("SBCLOUD_TEST_HEAD_SECONDS").ok().and_then(|s| s.parse().ok()) {
        return Duration::from_secs(s);
    }
    HEAD
}

/// What is printed, scrubbed already, and the exit code.
#[derive(Serialize, Deserialize, Clone, Default)]
pub(crate) struct Answer {
    pub out: String,
    pub err: String,
    /// For stderr too, after all the rest
    pub last: String,
    pub code: i32,
}

#[derive(Serialize, Deserialize)]
enum News {
    /// The worker is about to wait for the disk, or could: the answers when the limit ends, when the worker does, and when all has taken too
    /// long since the yes ([`HEAD`]), from here on
    Waits { late: Answer, ended: Answer, slow: Answer },
    /// It doesn't wait for the disk now
    GoesOn,
    /// It does again, with the same answers
    Again,
    /// It is about to move HEAD, and waits for the yes: the answers when it hasn't said within [`HEAD`] what came of that, and when it ends before
    Asks { late: Answer, ended: Answer },
    /// All is printed
    Done(i32),
}

struct Worker {
    news: PipeWriter,
    yes: BufReader<PipeReader>,
    /// What the caller had open besides: something may be read to its end there
    others: Vec<RawFd>,
    /// The limit as the first process counts it: since when it runs, if it does, and what was left then
    since: Option<Instant>,
    left: Duration,
}

static WORKER: OnceLock<Mutex<Worker>> = OnceLock::new();

/// Beyond the limit: for what the worker does without the disk, and for a machine that is busy
const MORE: Duration = Duration::from_secs(3);

/// Whether this is the worker.
pub(crate) fn on() -> bool {
    WORKER.get().is_some()
}

fn tell(w: &mut Worker, news: &News) {
    let line = serde_json::to_string(news).unwrap_or_default();
    // (nobody is there to hear it: this process ends with the first one)
    if writeln!(w.news, "{line}").is_err() {
        super::leave(1);
    }
}

fn with(f: impl FnOnce(&mut Worker)) {
    if let Some(w) = WORKER.get() {
        f(&mut w.lock().unwrap_or_else(|e| e.into_inner()));
    }
}

pub(crate) fn waits(late: Answer, ended: Answer, slow: Answer) {
    with(|w| {
        // (all that the command reads from what its caller opened, credentials say, is read by now)
        for fd in w.others.drain(..) {
            // SAFETY: a number that was open when this process began, and that nothing here owns.
            unsafe { libc::close(fd) };
        }
        w.since.get_or_insert_with(Instant::now);
        tell(w, &News::Waits { late, ended, slow });
    });
}

pub(crate) fn goes_on() {
    with(|w| {
        rest(&mut w.since, &mut w.left);
        tell(w, &News::GoesOn);
    });
}

/// Runs `ask`, which waits for the storage and nothing here: the limit rests meanwhile, if it runs.
pub(crate) fn storage<T>(ask: impl FnOnce() -> T) -> T {
    let mut counted = false;
    with(|w| {
        counted = w.since.is_some();
        if counted {
            rest(&mut w.since, &mut w.left);
            tell(w, &News::GoesOn);
        }
    });
    let answer = ask();
    if counted {
        with(|w| {
            w.since = Some(Instant::now());
            tell(w, &News::Again);
        });
    }
    answer
}

/// What is left of the limit now. None: this isn't the worker, and nobody counts it.
pub(crate) fn left() -> Option<Duration> {
    WORKER.get().map(|w| {
        let w = w.lock().unwrap_or_else(|e| e.into_inner());
        w.left.saturating_sub(w.since.map_or(Duration::ZERO, |t| t.elapsed()))
    })
}

/// Returns when HEAD may be moved. Never, once the limit is over.
pub(crate) fn asks(late: Answer, ended: Answer) {
    with(|w| {
        rest(&mut w.since, &mut w.left);
        tell(w, &News::Asks { late, ended });
        if !w.yes.read_exact(&mut [0]).is_ok() {
            super::leave(1);
        }
    });
}

pub(crate) fn done(code: i32) {
    with(|w| tell(w, &News::Done(code)));
}

/// Makes the worker, and returns in it. In the first process it returns only when there can be none: then all is done by this one, without
/// the promise. `ended`: the answer when the worker ends before it has said anything.
pub(crate) fn split(wait: Duration, ended: Answer) {
    let others = std::fs::read_dir("/proc/self/fd").into_iter().flatten().flatten().filter_map(|e| e.file_name().to_str()?.parse().ok())
        // (the directory's own is closed by now)
        .filter(|fd| *fd > 2).collect::<Vec<RawFd>>().into_iter().filter(|fd| unsafe { libc::fcntl(*fd, libc::F_GETFD) } >= 0).collect();
    let pipes = || -> std::io::Result<_> { Ok((std::io::pipe()?, std::io::pipe()?, std::io::pipe()?, std::io::pipe()?)) };
    let Ok((news, yes, out, err)) = pipes() else { return };
    let on_input = std::env::var_os("SBCLOUD_CREDS").is_some_and(|v| v == "-");
    // SAFETY: calls to the system, on descriptors that are open; there is one thread, so the copy can do all that this one can.
    unsafe {
        let first = libc::getpid();
        // (whoever started this may have had it ignore its children's end: then nobody could ask how the worker ended)
        libc::signal(libc::SIGCHLD, libc::SIG_DFL);
        let worker = libc::fork();
        if worker > 0 {
            drop((news.1, yes.0, out.1, err.1));
            watch(worker, news.0, yes.1, [(out.0, 1), (err.0, 2)], wait, ended);
        }
        if worker == 0 {
            // (killed when the first one ends, however that is. That one has one thread, whose end it is)
            libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL);
            if libc::getppid() != first {
                libc::_exit(1);
            }
            // (the input is the worker's where the credentials come on it; the first process never reads it)
            if !on_input {
                let none = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
                libc::dup2(none, 0);
                libc::close(none);
            }
            // (the caller's own outputs are the first process's alone: who reads them to the end doesn't wait for this one)
            libc::dup2(out.1.as_raw_fd(), 1);
            libc::dup2(err.1.as_raw_fd(), 2);
        }
        if worker < 0 {
            return;
        }
    }
    let _ = WORKER.set(Mutex::new(Worker { news: news.1, yes: BufReader::new(yes.0), others, since: None, left: wait }));
}

/// The first process, from here to its end.
fn watch(worker: libc::pid_t, news: PipeReader, mut yes: PipeWriter, streams: [(PipeReader, RawFd); 2], wait: Duration, mut ended: Answer) -> ! {
    for fd in [news.as_raw_fd(), streams[0].0.as_raw_fd(), streams[1].0.as_raw_fd()] {
        // SAFETY: a descriptor that is open.
        unsafe { libc::fcntl(fd, libc::F_SETFL, libc::fcntl(fd, libc::F_GETFL) | libc::O_NONBLOCK) };
    }
    let mut streams = streams.map(|(from, to)| Stream { from, to, any: false, failed: None });
    let mut news = BufReader::new(news);
    let (mut line, mut left, mut since, mut late, mut code, mut begun) = (vec![], wait, None::<Instant>, None, None, false);
    // (since the yes: until when all must be done, and what is said then)
    let mut head = None::<Instant>;
    let mut slow = None::<Answer>;
    while code.is_none() {
        let over = [head, since.map(|t| t + left + MORE)].into_iter().flatten().min();
        poll([news.get_ref().as_raw_fd(), streams[0].from.as_raw_fd(), streams[1].from.as_raw_fd()], over);
        let gone = loop {
            match news.read_until(b'\n', &mut line) {
                Ok(0) => break true,
                Ok(_) if line.ends_with(b"\n") => {}
                Ok(_) => break true,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => break e.kind() != std::io::ErrorKind::WouldBlock,
            }
            begun = true;
            match serde_json::from_slice(&std::mem::take(&mut line)) {
                Ok(News::Waits { late: l, ended: e, slow: s }) => {
                    since.get_or_insert_with(Instant::now);
                    (late, ended, slow) = (Some(l), e, Some(s));
                }
                Ok(News::GoesOn) => rest(&mut since, &mut left),
                Ok(News::Again) => since = since.or_else(|| Some(Instant::now())),
                Ok(News::Asks { late: l, ended: e }) => {
                    // (it has waited too long by now: no yes, and below it is given up)
                    if since.is_some_and(|t| t.elapsed() >= left + MORE) {
                        break false;
                    }
                    rest(&mut since, &mut left);
                    (slow, ended, head) = (Some(l), e, Some(Instant::now() + head_limit()));
                    let _ = yes.write_all(b"y");
                }
                Ok(News::Done(c)) => code = Some(c),
                Err(_) => {}
            }
        };
        streams.iter_mut().for_each(Stream::pass_on);
        if gone && code.is_none() {
            // (nothing that it printed is lost, and how it ended is said by nobody else)
            let how = end_of(worker, MORE);
            streams.iter_mut().for_each(Stream::pass_on);
            match how {
                // (before it said anything: a wrong option, say)
                Some(status) if libc::WIFEXITED(status) && !begun => code = Some(libc::WEXITSTATUS(status)),
                _ => answer(streams, ended),
            }
        } else if code.is_none() && (since.is_some_and(|t| t.elapsed() >= left + MORE) || head.is_some_and(|t| Instant::now() >= t)) {
            super::test_pause("SBCLOUD_TEST_PAUSE_BEFORE_KILL");
            // SAFETY: a child of this process that hasn't been asked for its end.
            unsafe { libc::kill(worker, libc::SIGKILL) };
            // (only a moment, so that what it held is free in the usual case: one that hangs ends when the disk answers)
            end_of(worker, Duration::from_millis(200));
            streams.iter_mut().for_each(Stream::pass_on);
            let said = if head.is_some_and(|t| Instant::now() >= t) { slow } else { late.take() };
            answer(streams, said.unwrap_or(ended));
        }
    }
    // (what it holds, the folder's lock say, is free when this returns; but nobody waits for a disk here)
    end_of(worker, MORE);
    streams.iter_mut().for_each(Stream::pass_on);
    finish(streams, code.unwrap_or(1))
}

/// The worker doesn't wait for the disk any more.
fn rest(since: &mut Option<Instant>, left: &mut Duration) {
    if let Some(t) = since.take() {
        *left = left.saturating_sub(t.elapsed());
    }
}

/// One of the worker's outputs, and the caller's that it goes to.
struct Stream {
    from: PipeReader,
    to: RawFd,
    any: bool,
    failed: Option<std::io::Error>,
}

impl Stream {
    fn pass_on(&mut self) {
        let mut b = [0; 65536];
        loop {
            match self.from.read(&mut b) {
                Ok(0) => return,
                Ok(n) => self.put(&b[..n]),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => return,
            }
        }
    }
    /// (What was scrubbed when it was written, as it is)
    fn put(&mut self, mut b: &[u8]) {
        self.any |= !b.is_empty();
        while !b.is_empty() && self.failed.is_none() {
            // SAFETY: this process's own output, and bytes that are there.
            let n = unsafe { libc::write(self.to, b.as_ptr().cast(), b.len()) }; // scrub-gate: passed-on
            let e = std::io::Error::last_os_error();
            match usize::try_from(n) {
                Ok(n) => b = &b[n..],
                Err(_) if matches!(e.kind(), std::io::ErrorKind::Interrupted) => {}
                Err(_) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(5)),
                Err(_) => self.failed = Some(e),
            }
        }
    }
}

fn answer(mut streams: [Stream; 2], a: Answer) -> ! {
    streams[1].put(a.err.as_bytes());
    // (one object in --json: a worker that had written its own has said all)
    if !(streams[0].any && a.out.starts_with('{')) {
        streams[0].put(a.out.as_bytes());
    }
    streams[1].put(a.last.as_bytes());
    finish(streams, a.code)
}

fn finish(mut streams: [Stream; 2], code: i32) -> ! {
    // (as `main` has it for its own output)
    let failed = streams[0].failed.take();
    if let Some(e) = &failed {
        streams[1].put(format!("sb-cloud: writing the output failed: {e}\n").as_bytes());
    }
    super::leave(if failed.is_some() && code == 0 { 1 } else { code })
}

/// Waits until one of `fds` has something, or until `over`.
fn poll(fds: [RawFd; 3], over: Option<Instant>) {
    let mut p = fds.map(|fd| libc::pollfd { fd, events: libc::POLLIN, revents: 0 });
    let ms = over.map_or(-1, |t| i32::try_from(t.saturating_duration_since(Instant::now()).as_millis() + 1).unwrap_or(i32::MAX));
    // SAFETY: an array of that length.
    unsafe { libc::poll(p.as_mut_ptr(), 3, ms) };
    // (an output that is closed counts as ready each time: not the news)
    if p[0].revents == 0 && p[1..].iter().any(|p| p.revents & libc::POLLIN == 0 && p.revents != 0) {
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// How the worker ended, if it does within `wait`.
fn end_of(worker: libc::pid_t, wait: Duration) -> Option<i32> {
    let until = Instant::now() + wait;
    loop {
        let mut status = 0;
        // SAFETY: a number to write to, and a child of this process.
        match unsafe { libc::waitpid(worker, &mut status, libc::WNOHANG) } {
            0 if Instant::now() < until => std::thread::sleep(Duration::from_millis(2)),
            n if n == worker => return Some(status),
            n if n < 0 && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted => {}
            _ => return None,
        }
    }
}
