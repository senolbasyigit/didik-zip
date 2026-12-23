mod common;

use common::{File, Zip};
use didik_core::mutate::storm;
use didik_zip::{Archive, Options};
use std::time::{Duration, Instant};

const TEXT: &[u8] = b"the contents of a small file";

fn everything(file: &[u8]) {
    let Ok(zip) = Archive::parse(file) else {
        return;
    };
    let options = Options {
        verify: true,
        max_output: 1 << 20,
        per_kind: 20,
    };
    for finding in zip.findings(&options).findings {
        for e in finding.spans {
            assert!(zip.bytes(e.span).is_some(), "{} {:?}", finding.id, e);
        }
    }
    for entry in zip.entries() {
        let _ = zip.read(entry, 1 << 16);
        let _ = (entry.modified(), entry.modified_utc(), entry.unix_mode());
        assert!(zip.bytes(entry.central).is_some());
        assert!(zip.bytes(entry.name_span()) == Some(entry.raw_name));
        if let Some(data) = entry.data {
            assert!(zip.bytes(data).is_some());
        }
    }
}

#[test]
fn damaged_archives_do_not_panic() {
    let mut link = File::stored("link", b"../../x");
    link.attributes = 0o120_777 << 16;
    let mut hidden = File::deflated("hidden", TEXT);
    hidden.listed = false;
    let mut small = Zip::new([
        File::stored("a.txt", TEXT),
        File::deflated("dir/b.txt", TEXT).streamed(true),
        File::stored("c", TEXT).both(|h| {
            h.flags |= 1;
            h.extra = common::field(0x5455, &[1, 0, 0, 0, 0]);
        }),
        link,
        hidden,
    ]);
    small.comment = b"comment".to_vec();
    let mut big = small.clone();
    big.zip64 = true;
    big.files[0] = File::stored("a.txt", TEXT).both(|h| {
        h.size = u32::MAX;
        h.packed = u32::MAX;
        h.extra = common::field(1, &[28u64.to_le_bytes(); 2].concat());
    });
    let mut nested = small.clone();
    nested.comment = small.build();
    let seeds = [small.build(), big.build(), nested.build()];
    let seeds: Vec<&[u8]> = seeds.iter().map(Vec::as_slice).collect();
    seeds.iter().for_each(|s| everything(s));
    storm(&seeds, 20_000, everything);
}

fn quick(what: &str, file: &[u8]) {
    let start = Instant::now();
    everything(file);
    let took = start.elapsed();
    assert!(took < Duration::from_secs(10), "{what} took {took:?}");
}

#[test]
fn crafted_archives_stay_cheap() {
    // Many directory records that share one header with 64 KiB of extra fields.
    let mut zip = Zip::new([File::stored("0", TEXT).local(|h| {
        h.extra = vec![0; 65532];
        h.size = u32::MAX;
    })]);
    for i in 1..60_000u32 {
        let mut again = File::stored(i.to_string(), b"");
        again.local = zip.files[0].central.clone();
        again.offset = Some(0);
        again.data.clear();
        zip.files.push(again);
    }
    quick("shared header", &zip.build());

    // The end of the file full of end records.
    let mut file = Zip::new([File::stored("a", TEXT)]).build();
    file.extend(b"PK\x05\x06".repeat(20_000));
    quick("end records", &file);

    // Local headers that nothing lists, packed tightly.
    let mut zip = Zip::new([File::stored("a", TEXT)]);
    zip.before_directory = b"PK\x03\x04\x14\0\x08\0\x08\0".repeat(400_000);
    quick("unlisted headers", &zip.build());

    // Names with many parts below a link.
    let mut link = File::stored("a/a", b"b");
    link.attributes = 0o120_777 << 16;
    let mut zip = Zip::new([link]);
    for i in 0..100 {
        let name = format!("b/{}{i}", "a/".repeat(30_000));
        zip.files.push(File::stored(name, b""));
    }
    quick("long names", &zip.build());
}
