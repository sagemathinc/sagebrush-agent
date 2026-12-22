//! The test root (tests/common/mod.rs): made new and private under a name nothing else holds, and removed at exit only
//! if the path is still that very directory. Nothing else in the temp dir is touched.

use std::{
    fs,
    os::unix::fs::{symlink, MetadataExt, PermissionsExt},
    process::Command,
};

mod common;
use common::{make_root, remove_if_same, this_root, tmpdir};

/// A name already taken, by a directory, a link (to a directory elsewhere) or a file, is skipped: none of them is
/// used or changed, and the root is made under the next free name, mode 0700.
#[test]
fn a_taken_name_is_skipped_and_left_alone() {
    let base = tmpdir("make");
    let victim = base.join("victim");
    fs::create_dir(&victim).unwrap();
    fs::write(victim.join("keep"), b"victim").unwrap();
    fs::create_dir(base.join("taken-dir")).unwrap();
    fs::write(base.join("taken-dir").join("keep"), b"dir").unwrap();
    symlink(&victim, base.join("taken-link")).unwrap();
    fs::write(base.join("taken-file"), b"file").unwrap();
    let mut names = ["taken-dir", "taken-link", "taken-file", "fresh"].into_iter().map(String::from);
    let (r, dev, ino, uid) = make_root(&base, || names.next().unwrap()).unwrap();
    assert_eq!(r, base.join("fresh"));
    let m = fs::symlink_metadata(&r).unwrap();
    assert!(m.file_type().is_dir() && (m.dev(), m.ino(), m.uid()) == (dev, ino, uid));
    assert_eq!(m.permissions().mode() & 0o777, 0o700, "private");
    assert_eq!(fs::read_dir(&victim).unwrap().count(), 1, "nothing added to the link's target");
    assert_eq!(fs::read(victim.join("keep")).unwrap(), b"victim");
    assert_eq!(fs::read_dir(base.join("taken-dir")).unwrap().count(), 1, "nothing added to the taken directory");
    assert_eq!(fs::read(base.join("taken-file")).unwrap(), b"file");
}

/// At exit the root is removed only if the path is still that very directory: a different directory or a link put in
/// its place (even a link to the original) is left alone, and so is the original wherever it was moved.
#[test]
fn only_the_same_directory_is_removed() {
    let base = tmpdir("remove");
    let mut n = 0;
    let (r, dev, ino, uid) = make_root(&base, || {
        n += 1;
        format!("root-{n}")
    })
    .unwrap();
    fs::write(r.join("payload"), b"x").unwrap();
    let moved = base.join("moved");
    fs::rename(&r, &moved).unwrap();
    // (another directory in its place)
    fs::create_dir(&r).unwrap();
    fs::write(r.join("other"), b"y").unwrap();
    remove_if_same(&r, dev, ino, uid);
    assert!(r.join("other").exists(), "a different directory in its place was removed");
    fs::remove_dir_all(&r).unwrap();
    // (a link to the original in its place)
    symlink(&moved, &r).unwrap();
    remove_if_same(&r, dev, ino, uid);
    assert!(fs::symlink_metadata(&r).unwrap().file_type().is_symlink(), "the link in its place was removed");
    assert!(moved.join("payload").exists(), "the original was removed through the link");
    fs::remove_file(&r).unwrap();
    // (the very directory, back in place: removed)
    fs::rename(&moved, &r).unwrap();
    remove_if_same(&r, dev, ino, uid);
    assert!(fs::symlink_metadata(&r).is_err(), "the root itself was kept");
}

/// The child half of the next test: with SBB_TMP_ROOT_CHILD set, make a test directory and print the root.
#[test]
fn child_prints_its_root() {
    if std::env::var_os("SBB_TMP_ROOT_CHILD").is_none() {
        return;
    }
    let d = tmpdir("child");
    fs::write(d.join("payload"), b"x").unwrap();
    assert!(this_root().is_dir());
    println!("SBB_TEST_ROOT={}", this_root().display());
}

/// A test process's root is gone once the process exits: a child run of this binary makes one and prints it, and
/// after the child exits the parent finds nothing there.
#[test]
fn the_root_is_removed_when_the_process_exits() {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "child_prints_its_root", "--nocapture", "--test-threads=1"])
        .env("SBB_TMP_ROOT_CHILD", "1")
        .output()
        .unwrap();
    assert!(out.status.success(), "the child failed: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    // (the harness may print the test's name on the same line first)
    let root = stdout
        .lines()
        .find_map(|l| l.find("SBB_TEST_ROOT=").map(|i| l[i + "SBB_TEST_ROOT=".len()..].trim()))
        .unwrap_or_else(|| panic!("no root printed: {stdout}"));
    assert!(root.contains("sbb-run-"), "{root}");
    assert!(fs::symlink_metadata(root).is_err(), "the child's root {root} is still there after it exited");
}
