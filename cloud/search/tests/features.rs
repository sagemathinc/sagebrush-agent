//! The test sealer (a deterministic IV) must not exist in a default build. A fixture crate depends on this crate with
//! default features and names `TestSealer`; `cargo check` on it must fail, and fail for that reason.

use std::path::Path;
use std::process::Command;

#[test]
fn default_features_do_not_export_the_test_sealer() {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture = here.join("tests/fixtures/no_test_sealer/Cargo.toml");
    // its own target directory: the outer `cargo test` holds the lock on ours
    let target = Path::new(env!("CARGO_TARGET_TMPDIR")).join("no-test-sealer");
    let out = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args(["check", "--offline", "--quiet", "--manifest-path"])
        .arg(&fixture)
        .env("CARGO_TARGET_DIR", &target)
        .output()
        .expect("cargo runs");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success(), "a default build exports TestSealer");
    assert!(stderr.contains("TestSealer"), "the fixture failed for another reason:\n{stderr}");
}
