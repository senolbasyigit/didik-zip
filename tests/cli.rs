mod common;

use common::{File, Zip};
use std::path::PathBuf;
use std::process::{Command, Output};

fn write(name: &str, zip: &Zip) -> PathBuf {
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(name);
    std::fs::write(&path, zip.build()).unwrap();
    path
}

fn run(args: &[&str]) -> (i32, String, String) {
    let Output {
        status,
        stdout,
        stderr,
    } = Command::new(env!("CARGO_BIN_EXE_didik-zip"))
        .args(args)
        .output()
        .unwrap();
    let text = |b| String::from_utf8(b).unwrap();
    (status.code().unwrap(), text(stdout), text(stderr))
}

#[test]
fn exit_codes_and_output() {
    let path = write(
        "cli.zip",
        &Zip::new([
            File::stored("../a\x1b[2J.txt", b"text"),
            File::stored("b", b"text"),
        ]),
    );
    let path = path.to_str().unwrap();

    let (code, out, _) = run(&[path]);
    assert_eq!(code, 0);
    assert!(out.contains("2 entries") && out.contains("1 high, 1 medium"));
    assert!(!out.contains('\x1b'));

    let (code, out, _) = run(&[path, "--findings", "--fail-on", "high"]);
    assert_eq!(code, 1);
    assert!(out.contains("path-traversal") && !out.contains('\x1b'));

    let (code, out, _) = run(&[path, "--json"]);
    assert_eq!(code, 0);
    assert!(out.starts_with("{\n  \"tool\": \"didik-zip\""));
    for key in [
        "\"schema\": 1",
        "\"warnings\": []",
        "\"id\": \"path-traversal\"",
    ] {
        assert!(out.contains(key), "{key}");
    }

    let target = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("cli-out");
    let _ = std::fs::remove_dir_all(&target);
    let (code, out, _) = run(&[path, "--extract", target.to_str().unwrap()]);
    assert_eq!(code, 2);
    assert!(
        out.contains("1 files, 4 bytes written, 1 entries skipped"),
        "{out}"
    );
    assert!(target.join("b").exists());
}

#[test]
fn errors() {
    let (code, _, err) = run(&["Cargo.toml"]);
    assert_eq!(code, 2);
    assert!(err.starts_with("didik-zip: Cargo.toml: "), "{err}");
    assert_eq!(run(&[]).0, 2);
    assert_eq!(run(&["--unknown"]).0, 2);
    assert_eq!(run(&["x", "--fail-on", "bad"]).0, 2);
    assert_eq!(run(&["--help"]).0, 0);
}
