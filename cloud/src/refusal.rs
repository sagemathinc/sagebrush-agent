//! Who refused what a command ended with: the storage server (the credentials), or this machine's own system (a file or folder that
//! this user may not read, write or enter); or that the storage never answered. Decided by where the error comes from: its type, which every error that is worded anew here
//! keeps ([`said!`]), and never by a word in its text: that has names of files in it.

use rustic_core::LocalDestination;
use std::error::Error as StdError;
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Refusal {
    /// The storage server refused the credentials: what is said of it.
    Storage(&'static str),
    /// The system here refused (EACCES, EPERM): at this path, as the error has it, when it is known.
    Local(Option<PathBuf>),
    /// Nobody did: the storage wasn't reached, or gave no answer in time.
    Unanswered,
    /// Nobody did: the request wasn't sent, as there was no access to send it with.
    Unsent,
}

/// An error in the words of this program, with who refused, if that was it.
#[derive(Debug)]
struct Said {
    text: String,
    by: Option<Refusal>,
}

impl std::fmt::Display for Said {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl StdError for Said {}

/// What an error made of another one ([`said!`]) goes by.
pub(crate) trait Cause {
    fn by(&self) -> Option<Refusal>;
}

impl Cause for anyhow::Error {
    fn by(&self) -> Option<Refusal> {
        of(self)
    }
}
impl Cause for opendal::Error {
    fn by(&self) -> Option<Refusal> {
        by(self)
    }
}
impl Cause for Box<rustic_core::RusticError> {
    fn by(&self) -> Option<Refusal> {
        by(&**self)
    }
}
impl Cause for std::io::Error {
    fn by(&self) -> Option<Refusal> {
        by(self)
    }
}
impl Cause for Option<Refusal> {
    fn by(&self) -> Option<Refusal> {
        self.clone()
    }
}
impl Cause for At {
    fn by(&self) -> Option<Refusal> {
        by(self)
    }
}
impl Cause for crate::NoteError {
    fn by(&self) -> Option<Refusal> {
        match self {
            crate::NoteError::Damaged => None,
            crate::NoteError::Unread(e) => of(e),
        }
    }
}

pub(crate) fn told(text: String, e: &(impl Cause + ?Sized)) -> anyhow::Error {
    Said { text, by: e.by() }.into()
}

/// The same for an error of the system here, about `path`.
pub(crate) fn told_at(path: &Path, text: String, e: &std::io::Error) -> anyhow::Error {
    Said { text, by: refuses(e).then(|| Refusal::Local(Some(path.to_path_buf()))) }.into()
}

/// As `anyhow!`, for an error that says what another one, `e`, was: what refused isn't lost with its type.
macro_rules! said {
    ($e:expr, $($text:tt)+) => { $crate::refusal::told(format!($($text)+), &$e) };
}
pub(crate) use said;

/// Where the library restores to, with the path: a path in its errors is relative to that.
pub(crate) struct Destination {
    to: LocalDestination,
    path: PathBuf,
    /// `path` is the file itself: the library restores to it whatever name it has for what it restores.
    itself: bool,
}

impl Destination {
    /// `path` is made, with those above it, if it isn't there; with `single` it is a file's, and only those above are.
    pub(crate) fn new(path: &str, single: bool) -> anyhow::Result<Self> {
        // (the library's own rule, asked of the same path before it makes anything: a single file goes into a folder that is there)
        let at = Path::new(path);
        let itself = at.is_file() || (single && !at.is_dir() && !path.ends_with('/'));
        let to = LocalDestination::new(path, true, single).map_err(|e| said!(e, "{e}"))?;
        Ok(Destination { to, path: path.into(), itself })
    }
    /// The folder, or the file itself.
    pub(crate) fn place(&self) -> &Path {
        &self.path
    }
    /// As [`said!`], for an error of a restore to it. (Where the library doesn't say which file it was, the folder that it is in)
    pub(crate) fn said(&self, what: &str, e: Box<rustic_core::RusticError>) -> anyhow::Error {
        let by = e.by().map(|by| match by {
            Refusal::Local(Some(p)) if p.is_absolute() => Refusal::Local(Some(p)),
            Refusal::Local(Some(p)) if !self.itself => Refusal::Local(Some(self.path.join(p))),
            Refusal::Local(_) => Refusal::Local(Some(self.path.clone())),
            by => by,
        });
        Said { text: format!("{what}{e}"), by }.into()
    }
}

impl std::ops::Deref for Destination {
    type Target = LocalDestination;
    fn deref(&self) -> &LocalDestination {
        &self.to
    }
}

/// An error of the system here, with the path that it is about.
#[derive(Debug)]
pub(crate) struct At {
    path: PathBuf,
    text: String,
    e: std::io::Error,
}

impl std::fmt::Display for At {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl StdError for At {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(&self.e)
    }
}

pub(crate) trait Paths<T> {
    /// "`what` `path`" said of an error of the system.
    fn at(self, what: &str, path: &Path) -> std::result::Result<T, At>;
    /// The same in words of its own.
    fn at_with(self, path: &Path, text: impl FnOnce() -> String) -> std::result::Result<T, At>;
}

impl<T> Paths<T> for std::io::Result<T> {
    fn at(self, what: &str, path: &Path) -> std::result::Result<T, At> {
        self.at_with(path, || format!("{what} {}", crate::named(path).display()))
    }
    fn at_with(self, path: &Path, text: impl FnOnce() -> String) -> std::result::Result<T, At> {
        self.map_err(|e| At { path: crate::named(path), text: text(), e })
    }
}

/// Who refused what `e` tells of, if that was it.
pub(crate) fn of(e: &anyhow::Error) -> Option<Refusal> {
    by(&**e)
}

/// The path of a [`Refusal::Local`], from the root.
pub(crate) fn full(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn by(e: &(dyn StdError + 'static)) -> Option<Refusal> {
    let (mut next, mut path) = (Some(e), None);
    while let Some(e) = next {
        if let Some(said) = e.downcast_ref::<Said>() {
            return said.by.clone();
        }
        // (what is below an answer of the storage, or a request that got none, is no refusal of a file)
        if let Some(e) = e.downcast_ref::<opendal::Error>() {
            return asked(e);
        }
        if let Some(e) = e.downcast_ref::<NotDone>() {
            return Some(e.0.clone());
        }
        if let Some(e) = e.downcast_ref::<crate::HeadUnknown>() {
            return e.by.clone();
        }
        if let Some(e) = e.downcast_ref::<crate::Refused>() {
            return Some(Refusal::Storage(reason(&e.to_string()).unwrap_or(NO_REASON)));
        }
        if let Some(e) = e.downcast_ref::<crate::prune::Stop>() {
            return e.by.clone();
        }
        if e.is::<reqwest::Error>() {
            return None;
        }
        // (the innermost is the nearest to what was refused)
        if let Some(at) = e.downcast_ref::<At>() {
            path = Some(at.path.clone());
        }
        let library = e.downcast_ref::<rustic_core::RusticError>().or_else(|| e.downcast_ref::<Box<rustic_core::RusticError>>().map(|e| &**e));
        if let Some(p) = library.and_then(|e| e.context_value("path")) {
            path = Some(p.into());
        }
        if let Some(p) = e.downcast_ref::<walkdir::Error>().and_then(|e| e.path()) {
            path = Some(p.into());
        }
        if e.downcast_ref::<std::io::Error>().is_some_and(refuses) || library.and_then(|e| e.source()).is_some_and(untyped) {
            return Some(Refusal::Local(path.map(|p| crate::named(&p))));
        }
        next = e.source();
    }
    None
}

fn refuses(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    return matches!(e.raw_os_error(), Some(libc::EACCES | libc::EPERM));
    #[cfg(not(unix))]
    return e.raw_os_error().is_some() && e.kind() == std::io::ErrorKind::PermissionDenied;
}

/// Whether `e`, the cause that the library gives for an error of its own, is a refusal of the system that it has only as text: most
/// variants of its `LocalDestinationErrorKind` have it as "<a fixed text>: `Os { code: 13, .. }`", at the end, and no name; the rest
/// is the system's own words, alone. (A name would be in quotes, before it.)
fn untyped(e: &(dyn StdError + 'static)) -> bool {
    if e.source().is_some() {
        return false;
    }
    let text = e.to_string();
    #[cfg(unix)]
    for (errno, words) in [(libc::EACCES, "EACCES: Permission denied"), (libc::EPERM, "EPERM: Operation not permitted")] {
        let os = format!(": `{:?}`", std::io::Error::from_raw_os_error(errno));
        if text == words || text.strip_suffix(&os).is_some_and(|before| !before.contains(['"', '`'])) {
            return true;
        }
    }
    false
}

/// Whether the library's error `e` is that the disk here failed, or is read-only by now: its cause has the system's answer as its last words.
pub(crate) fn disk_failed(e: &rustic_core::RusticError) -> bool {
    let Some(text) = e.source().map(ToString::to_string) else { return false };
    #[cfg(unix)]
    for (errno, words) in [(libc::EIO, "EIO: "), (libc::EROFS, "EROFS: ")] {
        if text.starts_with(words) || text.ends_with(&format!("`{:?}`", std::io::Error::from_raw_os_error(errno))) {
            return true;
        }
    }
    let _ = text;
    false
}

/// A write that the storage refused or never answered: that comes as text from the backend, which knows no file of this machine.
#[derive(Debug)]
struct NotDone(Refusal);

impl std::fmt::Display for NotDone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            Refusal::Unanswered => crate::s3::NOT_REACHED,
            Refusal::Unsent => crate::s3::NO_ACCESS,
            _ => "the storage refused it",
        })
    }
}

impl StdError for NotDone {}

/// An error of the repository's storage backend, whose texts are all the storage's or its own: marked when the storage refused, or didn't answer.
pub(crate) fn of_storage(e: Box<rustic_core::RusticError>) -> Box<rustic_core::RusticError> {
    if e.source().is_some() {
        return e;
    }
    let by = e.context_value("why").and_then(|why| match why {
        _ if why.ends_with(crate::s3::NOT_REACHED) => Some(Refusal::Unanswered),
        _ if why.ends_with(crate::s3::NO_ACCESS) => Some(Refusal::Unsent),
        _ => reason(why).map(Refusal::Storage),
    });
    match by {
        Some(by) => e.attach_source(NotDone(by)),
        None => e,
    }
}

/// `to`, an error made of `e` for the library: marked when the storage refused, or didn't answer.
pub(crate) fn as_refused(e: &opendal::Error, to: Box<rustic_core::RusticError>) -> Box<rustic_core::RusticError> {
    match asked(e) {
        Some(by) => to.attach_source(NotDone(by)),
        None => to,
    }
}

/// Why a read of the repository's storage failed, the first one since [`refused_read`].
static REFUSED_READ: std::sync::Mutex<Option<Refusal>> = std::sync::Mutex::new(None);

/// A read of the repository's storage: that it was refused, or not answered, is kept, for a library call that only logs or lists its errors, as text.
pub(crate) fn of_read<T>(r: rustic_core::RusticResult<T>) -> rustic_core::RusticResult<T> {
    if let Some(by) = r.as_ref().err().and_then(Cause::by).filter(|by| !matches!(by, Refusal::Local(_))) {
        REFUSED_READ.lock().unwrap_or_else(|e| e.into_inner()).get_or_insert(by);
    }
    r
}

/// Who refused a read of the repository since the last call of this one: it is called before the library's work and after it.
pub(crate) fn refused_read() -> Option<Refusal> {
    REFUSED_READ.lock().unwrap_or_else(|e| e.into_inner()).take()
}

/// What came of a request that failed: refused, not answered, or never sent. None: any other answer.
fn asked(e: &opendal::Error) -> Option<Refusal> {
    if crate::s3::unsigned(e) {
        return Some(Refusal::Unsent);
    }
    // (after its last retry a failure that may pass is called persistent)
    answered(e).map(Refusal::Storage).or_else(|| (e.is_temporary() || e.is_persistent()).then_some(Refusal::Unanswered))
}

/// An S3 refusal of the credentials themselves, said plainly (#1008): expired, invalid or unknown temporary
/// credentials, or access denied (outside the credential's scope, or revoked). None for any other error.
fn answered(e: &opendal::Error) -> Option<&'static str> {
    reason(&e.to_string()).or_else(|| (e.kind() == opendal::ErrorKind::PermissionDenied).then_some(NO_REASON))
}

// (a response with no body to say why, as to a HEAD request: no guess at which)
const NO_REASON: &str = "the S3 credentials were refused (the response gave no reason: expired, revoked, or outside their scope)";

/// The same, from the text of an answer of the storage: its code, as opendal writes it or as the answer itself had it, or opendal's
/// kind at the end.
fn reason(answer: &str) -> Option<&'static str> {
    let code = |c: &&str| answer.contains(&format!("code: \"{c}\"")) || answer.contains(&format!("<Code>{c}</Code>"));
    if ["ExpiredToken", "InvalidToken", "InvalidAccessKeyId", "TokenRefreshRequired"].iter().any(code) {
        Some("the S3 credentials were refused: expired or invalid (temporary credentials?); get fresh ones")
    } else if code(&"AccessDenied") {
        Some("the S3 credentials were refused: outside the credential's scope, or revoked")
    } else if answer.ends_with("PermissionDenied") {
        Some(NO_REASON)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    fn eacces() -> Error {
        Error::from_raw_os_error(13)
    }

    #[test]
    fn the_reasons_of_the_storage_are_told_apart() {
        assert!(reason("S3Error { code: \"ExpiredToken\", message: \"The provided token has expired\" }").unwrap().contains("expired or invalid"));
        assert!(reason("<Code>InvalidAccessKeyId</Code>").unwrap().contains("expired or invalid"));
        assert!(reason("<Code>AccessDenied</Code>").unwrap().contains("scope, or revoked"));
        assert!(reason("the storage answered: PermissionDenied").unwrap().contains("no reason"));
        // (a name of an object, or a word in a sentence, is no answer)
        for text in ["connection reset", "keys/ExpiredToken: NotFound", "AccessDenied.txt", "PermissionDenied (a file)", "code: \"NoSuchKey\", key: AccessDenied"] {
            assert_eq!(reason(text), None, "{text}");
        }
    }

    #[test]
    fn what_refused_goes_by_the_errors_type() {
        let local = |p: &str| Some(Refusal::Local(Some(p.into())));
        // (through this program's own words, however often, and through anyhow's)
        let e: anyhow::Error = Err::<(), _>(eacces()).at("can't open", Path::new("/d/PermissionDenied")).unwrap_err().into();
        assert_eq!(e.to_string(), "can't open /d/PermissionDenied");
        assert_eq!(of(&e), local("/d/PermissionDenied"));
        let e = said!(e, "the push stopped: {e}").context("more");
        assert_eq!(of(&said!(e, "again: {e:#}")), local("/d/PermissionDenied"));
        assert_eq!(of(&anyhow::Error::from(eacces())), Some(Refusal::Local(None)));
        // (another error of the system is none, nor is one without its number, which this program or a library made)
        for e in [Error::from_raw_os_error(2), Error::from_raw_os_error(28), Error::new(ErrorKind::PermissionDenied, "PermissionDenied")] {
            assert_eq!(of(&e.into()), None);
        }
        assert_eq!(of(&anyhow::anyhow!("PermissionDenied: AccessDenied, <Code>AccessDenied</Code>, os error 13")), None);
    }

    #[test]
    fn an_answer_of_the_storage_is_never_a_file_here() {
        let e = opendal::Error::new(opendal::ErrorKind::PermissionDenied, "refused").set_source(eacces());
        assert_eq!(of(&e.into()), Some(Refusal::Storage(NO_REASON)));
        // (no answer: a request that failed below)
        let e = opendal::Error::new(opendal::ErrorKind::Unexpected, "send http request").set_source(eacces());
        assert_eq!(of(&e.into()), None);
        let e = opendal::Error::new(opendal::ErrorKind::Unexpected, "send http request").set_source(eacces()).set_temporary();
        assert_eq!(of(&e.into()), Some(Refusal::Unanswered));
        assert_eq!(of(&opendal::Error::new(opendal::ErrorKind::NotFound, "keys/AccessDenied").into()), None);
    }

    #[test]
    fn what_came_of_a_request_is_kept_however_it_is_said() {
        use opendal::ErrorKind::Unexpected;
        let error = |message: &str| opendal::Error::new(Unexpected, message.to_string());
        let backend = |why: &str| rustic_core::RusticError::new(rustic_core::ErrorKind::Backend, "{why}.").attach_context("why", why);
        for (e, by) in [(error("send http request").set_temporary(), Refusal::Unanswered), (error("send http request").set_temporary().set_persistent(), Refusal::Unanswered),
            (error("signing http request").with_operation("read"), Refusal::Unsent)] {
            let by = Some(by);
            // (a read, one that the library only lists, HEAD's, and a write of the gate)
            assert_eq!(as_refused(&e, backend("a write failed")).by(), by);
            let read = said!(e, "HEAD: {e}").context("more");
            assert_eq!((of(&read), of(&said!(read, "again: {read:#}"))), (by.clone(), by.clone()));
            assert_eq!(of(&crate::HeadUnknown { by: e.by(), text: "HEAD write".into() }.into()), by);
        }
        // (a write of the backend, whose cause is text; a name in it is none)
        for (why, by) in [(format!("writing `data/a` failed: {}", crate::s3::NOT_REACHED), Some(Refusal::Unanswered)), (format!("writing: {}", crate::s3::NO_ACCESS), Some(Refusal::Unsent)),
            ("writing: PermissionDenied".into(), Some(Refusal::Storage(NO_REASON))), (format!("`{}` is a name", crate::s3::NOT_REACHED), None)] {
            assert_eq!(of_storage(backend(&why)).by(), by, "{why}");
        }
    }

    #[test]
    fn a_refusal_of_a_restore_names_the_file_wherever_it_went() {
        let dir = std::env::temp_dir().join(format!("sb-cloud-refusal-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("D")).unwrap();
        std::fs::write(dir.join("f"), "").unwrap();
        let named = |to: &str, single: bool, name: &str| {
            let to = Destination::new(dir.join(to).to_str().unwrap(), single).unwrap();
            let e = rustic_core::RusticError::with_source(rustic_core::ErrorKind::InputOutput, "refused", eacces()).attach_context("path", name);
            of(&to.said("", e)).map(|by| match by {
                Refusal::Local(Some(p)) => p.strip_prefix(&dir).unwrap().to_string_lossy().into_owned(),
                by => format!("{by:?}"),
            })
        };
        // (one file: into a folder that is there, to a path that isn't, to a file, and into a folder that the slash asks for)
        let got = [("D", true), ("D/new", true), ("f", true), ("made/", true), ("D", false), ("f", false)].map(|(to, single)| named(to, single, "x").unwrap());
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(got, ["D/x", "D/new", "f", "made/x", "D/x", "f"]);
    }

    #[test]
    fn a_refusal_that_the_library_has_as_text() {
        #[derive(Debug)]
        struct Text(String);
        impl std::fmt::Display for Text {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(&self.0)
            }
        }
        impl StdError for Text {}
        let is = |s: String| untyped(&Text(s));
        assert!(is(format!("directory creation error: `{:?}`", eacces())));
        assert!(is("EPERM: Operation not permitted".into()));
        assert!(!is(format!("directory creation error: `{:?}`", Error::from_raw_os_error(28))));
        assert!(!is("failed for \"a: `Os { code: 13, kind: PermissionDenied, message: \"Permission denied\" }`\"".into()));
        assert!(!is(format!("\"a name\": `{:?}`", eacces())));
        // (and a disk that failed, or is read-only by now)
        let failed = |text: String| disk_failed(&rustic_core::RusticError::with_source(rustic_core::ErrorKind::InputOutput, "a restore", Text(text)));
        for (errno, want) in [(5, true), (30, true), (28, false), (13, false)] {
            assert_eq!(failed(format!("couldn't write to buffer: `{:?}`", Error::from_raw_os_error(errno))), want, "{errno}");
        }
        assert!(failed("EIO: I/O error".into()) && failed("EROFS: Read-only file system".into()) && !failed("ENOSPC: No space left on device".into()));
        assert!(!failed(format!("`{:?}` got another name", Error::from_raw_os_error(5))) && !failed("a file called EIO: x".into()));
        assert!(!disk_failed(&rustic_core::RusticError::new(rustic_core::ErrorKind::InputOutput, "EIO: ")));
    }
}
