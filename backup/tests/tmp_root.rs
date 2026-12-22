//! The test-root sweep (tests/common/mod.rs) removes only what it made: a directory named exactly `sbb-run-<pid>` (the
//! pid canonical decimal), holding its marker, whose process is gone. Look-alike names, a missing or wrong marker, a
//! symlink (to a real root or anywhere), a live process's root and anything else are kept.

use std::{fs, os::unix::fs::symlink, path::Path, process::Command};

mod common;
use common::{make_root, root_pid, sweep_dead_roots, tmpdir};

/// A pid that was just used and is gone (a child run to completion).
fn dead_pid() -> u32 {
    let mut c = Command::new("true").spawn().unwrap();
    let pid = c.id();
    c.wait().unwrap();
    pid
}

fn root_with_marker(base: &Path, name: &str, marker: Option<&str>) {
    fs::create_dir_all(base.join(name)).unwrap();
    fs::write(base.join(name).join("payload"), b"x").unwrap();
    if let Some(m) = marker {
        fs::write(base.join(name).join(".sbb-test-root"), m).unwrap();
    }
}

#[test]
fn root_names_are_exact() {
    assert_eq!(root_pid("sbb-run-123"), Some(123));
    for name in ["sbb-run-+123", "sbb-run-0123", "sbb-run-00", "sbb-run-0", "sbb-run--5", "sbb-run-123x", "sbb-run-", "sbb-run- 12", "sbb-other-123", "xsbb-run-123"] {
        assert_eq!(root_pid(name), None, "{name}");
    }
}

#[test]
fn the_sweep_removes_only_a_dead_root_it_made() {
    let base = tmpdir("sweep");
    let (d1, d2, d3) = (dead_pid(), dead_pid(), dead_pid());
    let mine = format!("sbb-run-{d1}");
    root_with_marker(&base, &mine, Some(&mine));
    // (look-alikes of a dead pid, each with a marker naming itself)
    for name in [format!("sbb-run-+{d1}"), format!("sbb-run-0{d1}"), format!("sbb-run-{d1}x")] {
        root_with_marker(&base, &name, Some(&name));
    }
    // (the right name, but no marker, or a marker that doesn't name it)
    let unmarked = format!("sbb-run-{d2}");
    root_with_marker(&base, &unmarked, None);
    let wrong = format!("sbb-run-{d3}");
    root_with_marker(&base, &wrong, Some("someone else's"));
    // (a symlink with a root's name, to a directory that looks like a dead root: neither followed nor removed)
    let target = base.join("target-dir");
    fs::create_dir_all(&target).unwrap();
    let linked = format!("sbb-run-{}", dead_pid());
    fs::write(target.join(".sbb-test-root"), &linked).unwrap();
    symlink(&target, base.join(&linked)).unwrap();
    // (a live process's root: pid 1 always exists)
    root_with_marker(&base, "sbb-run-1", Some("sbb-run-1"));
    // (unrelated)
    root_with_marker(&base, "sbb-weed-1-2", None);

    sweep_dead_roots(&base);

    assert!(!base.join(&mine).exists(), "the dead root this code made was removed");
    for kept in [format!("sbb-run-+{d1}"), format!("sbb-run-0{d1}"), format!("sbb-run-{d1}x"), unmarked, wrong, "sbb-run-1".into(), "sbb-weed-1-2".into()] {
        assert!(base.join(&kept).join("payload").exists(), "{kept} was touched");
    }
    assert!(fs::symlink_metadata(base.join(&linked)).unwrap().file_type().is_symlink(), "the symlink was removed");
    assert!(target.join(".sbb-test-root").exists(), "the symlink was followed");
}

/// A root is always made new: one already there is refused, so its marker is never written through a link someone left
/// in it (symbolic or hard) to an unrelated file, whose contents stay as they were.
#[test]
fn a_root_is_made_new_and_its_marker_never_written_through_a_link() {
    let base = tmpdir("make");
    let r = make_root(&base, "sbb-run-777").unwrap();
    assert_eq!(fs::read_to_string(r.join(".sbb-test-root")).unwrap(), "sbb-run-777");
    assert!(make_root(&base, "sbb-run-777").is_err(), "an existing root is refused");
    let victim = base.join("victim");
    for (name, link) in [("sbb-run-778", "symlink"), ("sbb-run-779", "hardlink")] {
        fs::write(&victim, b"unrelated").unwrap();
        fs::create_dir(base.join(name)).unwrap();
        if link == "symlink" {
            symlink(&victim, base.join(name).join(".sbb-test-root")).unwrap();
        } else {
            fs::hard_link(&victim, base.join(name).join(".sbb-test-root")).unwrap();
        }
        assert!(make_root(&base, name).is_err(), "{link}: a pre-existing root was accepted");
        assert_eq!(fs::read(&victim).unwrap(), b"unrelated", "{link}: the marker was written through the link");
        fs::remove_file(base.join(name).join(".sbb-test-root")).unwrap();
        fs::remove_file(&victim).unwrap();
    }
}
