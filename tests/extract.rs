mod common;

use common::{File, Zip};
use didik_zip::Archive;
use didik_zip::extract::{Outcome, extract};
use std::fs;
use std::path::{Path, PathBuf};

const TEXT: &[u8] = b"the contents of a small file";

/// An empty directory with a neighbour that must stay untouched.
fn place(test: &str) -> PathBuf {
    let base = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test);
    let _ = fs::remove_dir_all(&base);
    fs::create_dir_all(base.join("outside")).unwrap();
    base.join("out")
}

fn unpack(zip: &Zip, target: &Path, max: u64) -> Vec<bool> {
    let file = zip.build();
    let zip = Archive::parse(&file).unwrap();
    let outcomes = extract(&zip, target, max).unwrap();
    assert_eq!(outcomes.len(), zip.entries().len());
    let outside = target.with_file_name("outside");
    assert_eq!(fs::read_dir(outside).unwrap().count(), 0);
    let done = |o: &Outcome| !matches!(o, Outcome::Skipped(_));
    outcomes.iter().map(done).collect()
}

#[test]
fn files_and_directories() {
    let out = place("files");
    let zip = Zip::new([
        File::stored("dir/", b""),
        File::deflated("dir/a.txt", TEXT),
        File::stored("new/b.txt", TEXT),
    ]);
    assert_eq!(unpack(&zip, &out, 1000), [true, true, true]);
    assert_eq!(fs::read(out.join("dir/a.txt")).unwrap(), TEXT);
    assert_eq!(fs::read(out.join("new/b.txt")).unwrap(), TEXT);
    // A second run replaces nothing.
    assert_eq!(unpack(&zip, &out, 1000), [true, false, false]);
}

#[test]
fn unsafe_names_are_refused() {
    let out = place("names");
    let zip = Zip::new(
        [
            "../outside/a",
            "..\\outside\\a",
            "/a",
            "C:\\a",
            "a:b",
            "nul",
            "a\0b",
            "..",
        ]
        .map(|name| File::stored(name, TEXT)),
    );
    assert_eq!(unpack(&zip, &out, 1000), [false; 8]);
    assert_eq!(fs::read_dir(out).unwrap().count(), 0);
}

#[test]
fn nothing_is_written_through_links() {
    let out = place("links");
    fs::create_dir_all(&out).unwrap();
    link(&out.with_file_name("outside"), &out.join("link"));
    let mut inside = File::stored("made", b"../outside");
    inside.attributes = 0o120_777 << 16;
    let zip = Zip::new([
        File::stored("link/a", TEXT),
        File::stored("link/", b""),
        inside,
        File::stored("made/a", TEXT),
    ]);
    assert_eq!(unpack(&zip, &out, 1000), [false, false, false, true]);
    assert!(fs::symlink_metadata(out.join("made")).unwrap().is_dir());
}

#[cfg(unix)]
fn link(to: &Path, at: &Path) {
    std::os::unix::fs::symlink(to, at).unwrap();
}

/// A junction: unlike a symbolic link it needs no special rights.
#[cfg(windows)]
fn link(to: &Path, at: &Path) {
    let made = std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([at, to])
        .output()
        .unwrap();
    assert!(made.status.success(), "{made:?}");
}

#[test]
fn damaged_and_oversized_entries_are_not_written() {
    let out = place("limits");
    let zip = Zip::new([
        File::stored("bad", TEXT).both(|h| h.crc ^= 1),
        File::stored("a", TEXT),
        File::stored("b", TEXT),
    ]);
    assert_eq!(unpack(&zip, &out, 30), [false, true, false]);
    assert!(!out.join("bad").exists());

    // The same data again and again.
    let mut zip = Zip::new([File::stored("0", TEXT)]);
    for i in 1..50 {
        let mut again = File::stored("0", b"");
        again.central = zip.files[0].central.clone();
        again.central.name = i.to_string().into_bytes();
        again.offset = Some(0);
        zip.files.push(again);
    }
    zip.files[0].data = vec![1; 4000];
    zip.files.iter_mut().for_each(|f| {
        f.central.packed = 4000;
        f.central.size = 4000;
        f.central.crc = didik_core::hash::crc32(&[1; 4000]);
    });
    let done = unpack(&zip, &place("again"), 1 << 20);
    assert!(done.iter().filter(|d| **d).count() < 5, "{done:?}");
}
