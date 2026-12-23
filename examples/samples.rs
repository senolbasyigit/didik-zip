//! Writes small archives that ZIP readers disagree about, to try them on
//! different programs: `cargo run --example samples -- <empty directory>`

#[path = "../tests/common/mod.rs"]
mod common;

use common::{File, Zip};
use std::path::Path;

const SHOWN: &[u8] = b"shown\n";
const OTHER: &[u8] = b"other\n";

fn main() -> std::io::Result<()> {
    let dir = std::env::args().nth(1).expect("usage: samples <directory>");
    std::fs::create_dir_all(&dir)?;
    let write = |name: &str, data: Vec<u8>| {
        std::fs::write(Path::new(&dir).join(name).with_extension("zip"), data)
    };
    let one = || File::stored("a.txt", SHOWN);

    write("plain", Zip::new([one()]).build())?;
    write(
        "local-name",
        Zip::new([one().local(|h| h.name = b"b.txt".to_vec())]).build(),
    )?;
    write(
        "duplicate",
        Zip::new([one(), File::stored("a.txt", OTHER)]).build(),
    )?;
    let mut unlisted = File::stored("b.txt", OTHER);
    unlisted.listed = false;
    write("unlisted", Zip::new([one(), unlisted]).build())?;
    write(
        "fake-encryption",
        Zip::new([one().both(|h| h.flags |= 1)]).build(),
    )?;
    write(
        "fake-encryption-central",
        Zip::new([one().central(|h| h.flags |= 1)]).build(),
    )?;
    // The directory calls the deflated data stored.
    write(
        "method",
        Zip::new([File::deflated("a.txt", SHOWN).central(|h| {
            h.method = 0;
            h.size = h.packed;
        })])
        .build(),
    )?;
    write(
        "local-size",
        Zip::new([one().local(|h| {
            h.packed = 3;
            h.size = 3;
        })])
        .build(),
    )?;
    write("crc", Zip::new([one().central(|h| h.crc ^= 1)]).build())?;

    // A complete archive inside the comment of another one.
    let inner = Zip::new([File::stored("b.txt", OTHER)]).build();
    let mut outer = Zip::new([one()]);
    outer.comment = inner;
    write("two-ends", outer.build())?;

    let mut count = Zip::new([one(), File::stored("b.txt", OTHER)]);
    count.count_off_by = 0u16.wrapping_sub(1);
    write("count", count.build())?;

    let mut front = Zip::new([File::stored("b.txt", OTHER)]).build();
    front.extend(Zip::new([one()]).build());
    write("concatenated", front)?;

    let mut trailing = Zip::new([one()]).build();
    trailing.extend(b"more data");
    write("trailing", trailing)?;

    let mut cut = Zip::new([one()]);
    cut.comment = b"a comment".to_vec();
    let mut cut = cut.build();
    cut.truncate(cut.len() - 4);
    write("comment-cut", cut)?;

    // The end record gives the directory the size of its first record.
    let mut size = Zip::new([one(), File::stored("b.txt", OTHER)]).build();
    let field = size.len() - 10;
    size[field] /= 2;
    write("directory-size", size)?;

    write(
        "extra",
        Zip::new([one().both(|h| h.extra = vec![1, 0, 200, 0, 5])]).build(),
    )?;
    write(
        "stored-size",
        Zip::new([one().both(|h| h.size = 3)]).build(),
    )?;

    write(
        "nul-name",
        Zip::new([File::stored("a.txt\0.jpg", SHOWN)]).build(),
    )?;
    write(
        "unmarked-utf8",
        Zip::new([File::stored("ş.txt", SHOWN)]).build(),
    )?;
    write(
        "backslash",
        Zip::new([File::stored("d\\a.txt", SHOWN)]).build(),
    )
}
