mod common;

use common::{File, Zip, field};
use didik_core::hash::crc32;
use didik_zip::{Archive, Options, Severity};

const TEXT: &[u8] = b"the contents of a small file";
const OTHER: &[u8] = b"something else, and longer than before";

/// Severity and id of every finding, with all evidence inside the file.
fn check(file: &[u8]) -> Vec<(Severity, &'static str)> {
    let zip = Archive::parse(file).unwrap();
    let options = Options {
        verify: true,
        ..Options::default()
    };
    let report = zip.findings(&options);
    for finding in &report.findings {
        assert!(!finding.spans.is_empty(), "{finding:?}");
        for e in &finding.spans {
            assert!(
                zip.bytes(e.span).is_some_and(|b| !b.is_empty()),
                "{finding:?}"
            );
        }
    }
    report.findings.iter().map(|f| (f.severity, f.id)).collect()
}

fn ids(zip: &Zip) -> Vec<&'static str> {
    check(&zip.build()).into_iter().map(|f| f.1).collect()
}

fn one(file: File) -> Vec<&'static str> {
    ids(&Zip::new([file]))
}

fn named(name: impl AsRef<[u8]>) -> Vec<&'static str> {
    one(File::stored(name, TEXT))
}

fn a() -> File {
    File::stored("a.txt", TEXT)
}

#[test]
fn ordinary_archives_have_no_findings() {
    let zip = Zip::new([
        File::stored("dir/", b""),
        File::stored("dir/a.txt", TEXT),
        File::deflated("dir/b.txt", TEXT).streamed(true),
        File::deflated("c.txt", TEXT).streamed(false),
        File::stored("d.txt", TEXT).both(|h| h.extra = vec![0; 3]),
    ]);
    assert_eq!(ids(&zip), [""; 0]);
    assert_eq!(check(&Zip::default().build()), []);
    let mut big = zip;
    big.zip64 = true;
    assert_eq!(ids(&big), [""; 0]);
}

#[test]
fn headers_that_disagree() {
    assert_eq!(
        one(a().local(|h| h.name = b"b.txt".to_vec())),
        ["name-mismatch"]
    );
    assert_eq!(one(a().local(|h| h.crc ^= 1)), ["crc-mismatch"]);
    assert_eq!(one(a().local(|h| h.size -= 1)), ["size-mismatch"]);
    let empty = a().local(|h| (h.crc, h.packed) = (0, 0));
    assert_eq!(one(empty), ["local-sizes-missing"]);
    assert_eq!(one(a().local(|h| h.method = 8)), ["method-mismatch"]);
    assert_eq!(
        one(a().local(|h| h.flags |= 1)),
        ["encryption-mismatch", "fake-encryption"]
    );
    assert_eq!(
        one(File::stored("ğ", TEXT).central(|h| h.flags |= 1 << 11)),
        ["flags-mismatch"]
    );
    let mut wrong = a().streamed(true);
    wrong.descriptor[4] ^= 1;
    assert_eq!(one(wrong), ["descriptor-mismatch"]);
    let mut nowhere = a();
    nowhere.offset = Some(5);
    let found = one(nowhere);
    assert!(found.contains(&"missing-local-header"), "{found:?}");
    assert!(found.contains(&"unlisted-entry"), "{found:?}");
}

#[test]
fn duplicates_and_collisions() {
    let pair = |x: &str, y: &str, contents| {
        let zip = Zip::new([File::stored(x, TEXT), File::stored(y, contents)]);
        check(&zip.build())
    };
    assert_eq!(pair("a", "a", OTHER), [(Severity::High, "duplicate-name")]);
    assert_eq!(pair("a", "a", TEXT), [(Severity::Low, "duplicate-name")]);
    assert_eq!(pair("a", "A", TEXT), [(Severity::Low, "case-collision")]);
    let collides = [(Severity::Medium, "name-collision")];
    assert_eq!(pair("d/a", "d//a", TEXT), collides);
    assert_eq!(pair("d/a", "./d/a", TEXT), collides);
    let mut composed = Zip::new([
        File::stored("\u{15f}", TEXT),
        File::stored("s\u{327}", TEXT),
    ]);
    composed.files = composed
        .files
        .into_iter()
        .map(|f| f.both(|h| h.flags |= 1 << 11))
        .collect();
    assert_eq!(ids(&composed), ["name-collision"]);
}

#[test]
fn overlaps_and_bombs() {
    let mut twice = File::stored("b.txt", b"");
    twice.central = a().central.clone();
    twice.central.name = b"b.txt".to_vec();
    twice.offset = Some(0);
    let found = ids(&Zip::new([a(), twice]));
    assert!(found.contains(&"overlapping-entries"), "{found:?}");

    // One entry inside the data of another.
    let inner = Zip::new([File::stored("inner", TEXT)]).build();
    let mut nested = File::stored("x", b"");
    nested.listed = false;
    let mut outer = Zip::new([File::stored("outer", &inner[..63])]);
    let mut hidden = File::stored("inner", TEXT);
    hidden.offset = Some(35);
    hidden.local.name = b"unused".to_vec();
    outer.files.push(hidden);
    let found = ids(&outer);
    assert!(found.contains(&"overlapping-entries"), "{found:?}");

    assert_eq!(
        one(File::deflated("a", TEXT).both(|h| h.size = 1 << 30))[0],
        "impossible-size"
    );
    let zeros = vec![0u8; 60 << 20];
    let entry = |name: &str| File::packed(name, 8, run(zeros.len()), &zeros);
    let many = Zip::new((0..20).map(|i| entry(&i.to_string())));
    let file = many.build();
    let zip = Archive::parse(&file).unwrap();
    let report = zip.findings(&Options::default());
    assert_eq!(report.findings[0].id, "zip-bomb");
    assert_eq!(zip.read(&zip.entries()[3], zeros.len()).unwrap(), zeros);
}

/// Deflates `n` zeros with the fixed code: a few literals, then matches of 258
/// bytes at distance 1.
fn run(n: usize) -> Vec<u8> {
    let mut bits = Vec::new();
    let mut put = |value: u32, count: u32| {
        for i in (0..count).rev() {
            bits.push(value >> i & 1 == 1);
        }
    };
    // Final block, type 1, both written lowest bit first.
    put(0b110, 3);
    let literals = 1 + (n - 1) % 258;
    for _ in 0..literals {
        put(0b0011_0000, 8);
    }
    for _ in 0..(n - literals) / 258 {
        put(0b1100_0101, 8);
        put(0, 5);
    }
    put(0, 7);
    bits.chunks(8)
        .map(|c| {
            c.iter()
                .enumerate()
                .fold(0, |b, (i, &on)| b | u8::from(on) << i)
        })
        .collect()
}

#[test]
fn names() {
    assert_eq!(named("../a"), ["path-traversal"]);
    assert_eq!(named("a/..\\b"), ["path-traversal", "backslash-in-name"]);
    assert_eq!(named("/etc/passwd"), ["absolute-path"]);
    assert_eq!(named("C:\\a"), ["absolute-path", "backslash-in-name"]);
    assert_eq!(named("a/con.txt"), ["device-name"]);
    assert_eq!(named("contents/com10"), [""; 0]);
    assert_eq!(named("a.txt:stream"), ["windows-name"]);
    assert_eq!(named("a. /b"), ["windows-name"]);
    assert_eq!(named("a\0b"), ["nul-in-name"]);
    assert_eq!(named("a\x1b[2J"), ["control-in-name"]);
    assert_eq!(named("Icon\r"), [""; 0]);
    assert_eq!(named("invoice.pdf.exe"), ["double-extension"]);
    assert_eq!(named("invoice.pdf          .exe"), ["double-extension"]);
    assert_eq!(named("setup.exe"), [""; 0]);
    assert_eq!(named("lib/jquery.min.js"), [""; 0]);
    assert_eq!(named("ş"), ["unmarked-utf8"]);
    let marked = |name: &[u8]| one(File::stored(name, TEXT).both(|h| h.flags |= 1 << 11));
    assert_eq!(marked("ş".as_bytes()), [""; 0]);
    assert_eq!(marked("a\u{202e}txt.exe".as_bytes()), ["bidi-in-name"]);
    assert_eq!(marked("a\u{200b}".as_bytes()), ["invisible-in-name"]);
    assert_eq!(marked(b"a\xff"), ["invalid-utf8-name"]);
    assert_eq!(named("dir/"), ["directory-with-data"]);
}

#[test]
fn links_and_special_files() {
    let with_mode = |name: &str, contents: &[u8], mode: u32| {
        let mut f = File::stored(name, contents);
        f.attributes = mode << 16;
        f
    };
    let link = |target: &[u8]| check(&Zip::new([with_mode("d/link", target, 0o120_777)]).build());
    assert_eq!(link(b"file"), [(Severity::Info, "symlink")]);
    assert_eq!(link(b"../file"), [(Severity::Info, "symlink")]);
    assert_eq!(link(b"../../file"), [(Severity::High, "symlink")]);
    assert_eq!(link(b"/etc"), [(Severity::High, "symlink")]);
    assert_eq!(link(b"C:\\Windows"), [(Severity::High, "symlink")]);
    let through = Zip::new([
        with_mode("link", b"dir", 0o120_777),
        File::stored("link/a", TEXT),
    ]);
    assert_eq!(ids(&through), ["write-through-link", "symlink"]);
    let mode = |m| ids(&Zip::new([with_mode("x", b"", m)]));
    assert_eq!(mode(0o020_666), ["special-file"]);
    assert_eq!(mode(0o104_755), ["special-mode"]);
    assert_eq!(mode(0xffff), [""; 0]);
}

#[test]
fn encryption() {
    let lock = |f: File| one(f.both(|h| h.flags |= 1));
    assert_eq!(lock(a()), ["fake-encryption"]);
    let noise = File::packed("a", 8, vec![0xa5; 40], TEXT);
    assert_eq!(lock(noise), ["encrypted"]);
}

#[test]
fn hidden_bytes() {
    let mut zip = Zip::new([a(), File::stored("b", TEXT)]);
    zip.files[1].before = b"not part of anything".to_vec();
    assert_eq!(ids(&zip), ["hidden-data"]);
    zip.files[1].before = vec![0; 4096];
    assert_eq!(ids(&zip), [""; 0]);
    zip.before_directory = b"here as well".to_vec();
    assert_eq!(ids(&zip), ["hidden-data"]);
    zip.before_directory.clear();
    zip.before_end = b"and here".to_vec();
    assert_eq!(ids(&zip), ["hidden-data"]);

    let mut unlisted = File::deflated("secret", TEXT);
    unlisted.listed = false;
    let zip = Zip::new([a(), unlisted.clone(), File::stored("b", TEXT)]);
    assert_eq!(ids(&zip), ["unlisted-entry"]);
    let zip = Zip::new([a(), unlisted.clone().streamed(true), unlisted, a()]);
    assert_eq!(
        ids(&zip),
        ["unlisted-entry", "unlisted-entry", "duplicate-name"]
    );

    let mut trailing = Zip::new([a()]).build();
    trailing.extend(b"tail");
    assert_eq!(check(&trailing), [(Severity::Medium, "trailing-data")]);

    let mut slack = a();
    slack.data = File::deflated("a", TEXT).data;
    slack.data.extend(b"after the last block");
    let len = slack.data.len() as u32;
    let slack = slack.both(|h| {
        h.method = 8;
        h.packed = len;
    });
    assert_eq!(one(slack), ["data-after-stream"]);
}

#[test]
fn data_in_front() {
    let with = |front: &[u8]| {
        let mut file = front.to_vec();
        file.extend(Zip::new([a()]).build());
        check(&file)
    };
    assert_eq!(with(b"MZ stub"), [(Severity::Info, "prepended-data")]);
    assert_eq!(with(b"#!/bin/sh\n"), [(Severity::Info, "prepended-data")]);
    assert_eq!(with(b"%PDF-1.7"), [(Severity::Medium, "prepended-data")]);
    assert_eq!(with(b"dex\n035\0"), [(Severity::High, "prepended-data")]);
}

#[test]
fn end_records() {
    let mut zip = Zip::new([a()]);
    zip.comment = b"hello".to_vec();
    assert_eq!(ids(&zip), ["archive-comment"]);
    let mut cut = zip.build();
    cut.truncate(cut.len() - 1);
    assert_eq!(check(&cut), [(Severity::Medium, "comment-cut")]);

    zip.comment = Zip::new([File::stored("other", TEXT)]).build();
    let found = ids(&zip);
    assert!(found.contains(&"multiple-end-records"), "{found:?}");
    assert!(found.contains(&"unlisted-entry"), "{found:?}");

    let mut zip = Zip::new([a(), File::stored("b", TEXT)]);
    zip.count_off_by = 0xffff;
    assert_eq!(ids(&zip), ["entry-count-mismatch"]);

    let mut file = zip.build();
    let size = file.len() - 10;
    file[size] -= 10;
    let found = check(&file);
    assert!(found.contains(&(Severity::High, "directory-size-mismatch")));

    let mut zip = Zip::new([a()]);
    zip.zip64 = true;
    let mut file = zip.build();
    let count = file.len() - 12;
    file[count..count + 2].copy_from_slice(&[9, 0]);
    let found = check(&file);
    assert!(
        found.contains(&(Severity::High, "zip64-end-mismatch")),
        "{found:?}"
    );
}

#[test]
fn a_nested_archive_is_not_a_second_end_record() {
    let inner = Zip::new([a()]).build();
    assert_eq!(one(File::stored("inner.jar", &inner)), [""; 0]);
}

#[test]
fn the_apk_signing_block_is_recognised() {
    let mut parts = 12u64.to_le_bytes().to_vec();
    parts.extend(0x7109_871au32.to_le_bytes());
    parts.extend([7; 8]);
    let size = (parts.len() as u64 + 24).to_le_bytes();
    let mut zip = Zip::new([a()]);
    zip.before_directory = [&size[..], &parts, &size, b"APK Sig Block 42"].concat();
    let file = zip.build();
    assert_eq!(check(&file), [(Severity::Info, "apk-signing-block")]);
    let block = Archive::parse(&file).unwrap().signing_block().unwrap();
    assert!(block.complete);
    assert_eq!((block.parts[0].0, block.parts[0].1.len), (0x7109_871a, 8));
}

#[test]
fn contents_are_checked_on_request() {
    assert_eq!(one(a().both(|h| h.crc = crc32(OTHER))), ["bad-crc"]);
    let deflated = || File::deflated("a", TEXT);
    assert_eq!(one(deflated().both(|h| h.size -= 1)), ["wrong-size"]);
    assert_eq!(one(deflated().both(|h| h.size += 1)), ["wrong-size"]);
    let mut broken = deflated();
    broken.data[0] = 7;
    assert_eq!(one(broken), ["damaged-data"]);
    let file = Zip::new([a(), a()]).build();
    let zip = Archive::parse(&file).unwrap();
    let report = zip.findings(&Options {
        verify: true,
        max_output: TEXT.len() as u64,
        per_kind: 1,
    });
    assert_eq!(report.warnings.len(), 1);
}

#[test]
fn a_second_name_in_an_extra_field() {
    let mut extra = vec![1];
    extra.extend(crc32(b"a.txt").to_le_bytes());
    extra.extend(b"b.txt");
    let file = a().both(|h| h.extra = field(0x7075, &extra));
    assert_eq!(one(file), ["unicode-name-mismatch"]);
}

#[test]
fn repeated_findings_are_counted_not_listed() {
    let file = Zip::new((0..50).map(|i| File::stored(format!("../{i}"), TEXT))).build();
    let zip = Archive::parse(&file).unwrap();
    let report = zip.findings(&Options {
        per_kind: 3,
        ..Options::default()
    });
    assert_eq!(report.findings.len(), 3);
    assert_eq!(report.omitted, [("path-traversal", Severity::High, 47)]);
    assert_eq!(report.count(Severity::High), 50);
}

#[test]
fn sizes_that_do_not_fit() {
    let stored = one(a().both(|h| h.size += 1));
    assert!(stored.contains(&"stored-size-mismatch"), "{stored:?}");
    let outside = one(a().both(|h| (h.packed, h.size) = (9999, 9999)));
    assert!(outside.contains(&"data-outside-file"), "{outside:?}");

    let zeros = vec![0u8; 101 << 20];
    let file = Zip::new([File::packed("a", 8, run(zeros.len()), &zeros)]).build();
    let zip = Archive::parse(&file).unwrap();
    let report = zip.findings(&Options::default());
    assert_eq!(report.findings[0].id, "high-ratio");
}

#[test]
fn unusual_extra_fields() {
    let with = |extra: Vec<u8>| one(a().central(|h| h.extra = extra.clone()));
    assert_eq!(with(vec![1, 0, 200, 0, 5]), ["malformed-extra"]);
    assert_eq!(with(field(0x4141, &[7; 1024])), ["large-extra-field"]);
    assert_eq!(with(field(0x4141, &[7; 1023])), [""; 0]);
}

#[test]
fn two_archives_in_a_row() {
    let mut file = Zip::new([File::stored("b.txt", OTHER)]).build();
    file.extend(Zip::new([File::stored("a.txt", OTHER)]).build());
    let found = check(&file);
    assert!(found.contains(&(Severity::High, "two-directories")));
    assert!(found.contains(&(Severity::High, "unlisted-entry")));
}

#[test]
fn a_signed_directory() {
    let mut zip = Zip::new([a()]);
    zip.before_end = b"PK\x05\x05\x04\0sign".to_vec();
    assert_eq!(ids(&zip), ["directory-signature"]);
}
