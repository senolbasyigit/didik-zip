mod common;

use common::{File, Zip, field};
use didik_core::ErrorKind;
use didik_zip::Archive;

const TEXT: &[u8] = b"the contents of a small file";

#[test]
fn stored_and_deflated_entries() {
    let file = Zip::new([
        File::stored("a.txt", TEXT),
        File::deflated("dir/b.txt", TEXT),
        File::stored("empty/", b""),
    ])
    .build();
    let zip = Archive::parse(&file).unwrap();
    assert_eq!(zip.entries().len(), 3);
    assert_eq!(zip.warnings(), []);
    assert_eq!(zip.base(), 0);
    for entry in &zip.entries()[..2] {
        assert_eq!(zip.read(entry, 1000).unwrap(), TEXT);
    }
    assert!(zip.entries()[2].is_dir());

    let a = &zip.entries()[0];
    assert_eq!(zip.bytes(a.data.unwrap()).unwrap(), TEXT);
    assert_eq!(zip.bytes(a.name_span()).unwrap(), b"a.txt");
    let local = a.local.as_ref().unwrap();
    assert_eq!(zip.bytes(local.name_span()).unwrap(), b"a.txt");
    assert!(zip.bytes(a.central).unwrap().starts_with(b"PK\x01\x02"));
    assert_eq!(a.modified().unwrap().to_string(), "2024-01-01 12:00:00");
    assert_eq!(zip.by_name("dir/b.txt").count(), 1);
}

#[test]
fn the_output_limit_holds() {
    let file = Zip::new([File::stored("a", TEXT), File::deflated("b", TEXT)]).build();
    let zip = Archive::parse(&file).unwrap();
    for entry in zip.entries() {
        assert!(zip.read(entry, TEXT.len()).is_ok());
        let e = zip.read(entry, TEXT.len() - 1).unwrap_err();
        assert_eq!(e.kind, ErrorKind::Limit);
    }
}

#[test]
fn wrong_crc_and_sizes_are_errors_with_offsets() {
    let read = |f: File| {
        let file = Zip::new([f]).build();
        let zip = Archive::parse(&file).unwrap();
        let e = zip.read(&zip.entries()[0], 1000).unwrap_err();
        (e.kind, e.offset - zip.entries()[0].central.offset)
    };
    let file = || File::deflated("a", TEXT);
    let malformed = ErrorKind::Malformed;
    assert_eq!(read(file().central(|h| h.crc ^= 1)), (malformed, 16));
    assert_eq!(read(file().central(|h| h.size += 1)), (malformed, 24));
    let mut short = file();
    short.central.size -= 1;
    let bytes = Zip::new([short]).build();
    let zip = Archive::parse(&bytes).unwrap();
    assert_eq!(
        zip.read(&zip.entries()[0], 1000).unwrap_err().kind,
        malformed
    );
}

#[test]
fn an_encryption_flag_does_not_stop_plain_data() {
    let file = Zip::new([
        File::deflated("fake", TEXT).both(|h| h.flags |= 1),
        File::packed("real", 8, vec![0xa5; 40], TEXT).both(|h| h.flags |= 1),
    ])
    .build();
    let zip = Archive::parse(&file).unwrap();
    assert_eq!(zip.read(&zip.entries()[0], 1000).unwrap(), TEXT);
    let e = zip.read(&zip.entries()[1], 1000).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Unsupported);
}

#[test]
fn data_descriptors() {
    for signature in [true, false] {
        let file = Zip::new([
            File::deflated("a", TEXT).streamed(signature),
            File::stored("b", b""),
        ])
        .build();
        let zip = Archive::parse(&file).unwrap();
        let found = zip.entries()[0].descriptor.unwrap();
        assert_eq!(found.signature, signature);
        assert_eq!(found.span.len, if signature { 16 } else { 12 });
        assert_eq!(zip.entries()[1].descriptor, None);
        assert_eq!(zip.read(&zip.entries()[0], 1000).unwrap(), TEXT);
    }
}

#[test]
fn something_in_front_moves_every_offset() {
    let mut file = b"#!/bin/sh\nexit\n".to_vec();
    let stub = file.len();
    for zip64 in [false, true] {
        file.truncate(stub);
        let mut zip = Zip::new([File::stored("a", TEXT), File::stored("b", TEXT)]);
        zip.zip64 = zip64;
        file.extend(zip.build());
        let zip = Archive::parse(&file).unwrap();
        assert_eq!(zip.base(), stub as i64);
        assert_eq!(zip.entries().len(), 2);
        assert_eq!(zip.read(&zip.entries()[1], 1000).unwrap(), TEXT);
    }
}

#[test]
fn zip64_records_and_fields() {
    let big = |contents: &[u8]| {
        let n = (contents.len() as u64).to_le_bytes();
        field(1, &[n, n].concat())
    };
    let mut zip = Zip::new([File::stored("a", TEXT).both(|h| {
        h.packed = u32::MAX;
        h.size = u32::MAX;
        h.extra = big(TEXT);
    })]);
    zip.zip64 = true;
    let file = zip.build();
    let zip = Archive::parse(&file).unwrap();
    let entry = &zip.entries()[0];
    let local = entry.local.as_ref().unwrap();
    assert_eq!((entry.size, local.size), (28, 28));
    assert_eq!(zip.end().resolved().0, 1);
    assert_eq!(zip.end().zip64.unwrap().span.len, 56);
    assert_eq!(zip.read(entry, 1000).unwrap(), TEXT);
}

#[test]
fn a_missing_zip64_field_is_a_warning() {
    let file = Zip::new([File::stored("a", TEXT).central(|h| h.size = u32::MAX)]).build();
    assert_eq!(Archive::parse(&file).unwrap().warnings().len(), 1);
}

#[test]
fn names_keep_their_bytes() {
    let file = Zip::new([
        File::stored("ğ".as_bytes(), TEXT).both(|h| h.flags |= 1 << 11),
        File::stored(b"\x81.txt", TEXT),
    ])
    .build();
    let zip = Archive::parse(&file).unwrap();
    assert_eq!(zip.entries()[0].name, "ğ");
    assert_eq!(zip.entries()[1].name, "ü.txt");
    assert_eq!(zip.entries()[1].raw_name, b"\x81.txt");
}

#[test]
fn an_empty_archive_is_fine_and_other_files_are_not() {
    let empty = Zip::default().build();
    assert_eq!(Archive::parse(&empty).unwrap().entries().len(), 0);
    assert!(Archive::parse(b"").is_err());
    assert!(Archive::parse(b"not a zip file, but longer than a record").is_err());
    let mut cut = Zip::new([File::stored("a", TEXT)]).build();
    cut.truncate(40);
    let e = Archive::parse(&cut).unwrap_err();
    assert_eq!(e.kind, ErrorKind::Truncated);
}

#[test]
fn a_cut_directory_keeps_what_was_read() {
    let mut zip = Zip::new([File::stored("a", TEXT), File::stored("b", TEXT)]);
    zip.files[1].central.extra = vec![0; 8];
    let mut file = zip.build();
    let central = Archive::parse(&file).unwrap().entries()[1].central;
    // The extra field now claims more bytes than there are.
    file[central.offset as usize + 30] = 0xff;
    let zip = Archive::parse(&file).unwrap();
    assert_eq!(zip.entries().len(), 1);
    assert_eq!(zip.warnings()[0].span.offset, central.offset);
}
