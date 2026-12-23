# didik-zip

**Shows what a ZIP file hides.** It explains where ZIP readers disagree about
the same file, for people who check suspicious archives, APK, JAR and Office
files or Python wheels.

A ZIP file describes every entry twice: in front of the data and in a directory
at the end. Programs pick different copies, so one file can hold different
contents for a scanner and for the program that opens it later. `didik-zip`
reads both copies, compares them and points at the bytes.

```console
$ didik-zip two-ends.zip
RECORD   HEADER   DATA    SIZE  METHOD  CRC       MODIFIED             NAME
0x9b+51  0x72+35  0x95+6  6     stored  09607e6e  2024-01-01 12:00:00  b.txt

Entries: 1, 6 bytes unpacked, 228 bytes in the file
Findings: 3 high, 1 medium
Use --findings to see them.

$ didik-zip unlisted.zip --findings
HIGH    unlisted-entry
        "b.txt" has a local header but is not in the central directory. Listings do not show it; readers that go through the file from the front unpack it.
        0x29+41            local header and data

Findings: 1 high
```

`0x29+41` means 41 bytes at offset 0x29, counted from the start of the file.

## Install

```console
cargo install --git https://github.com/senolbasyigit/didik-zip
```

## Use

| Option | |
|---|---|
| (none) | List the entries and count the findings. |
| `--findings` | Show the findings with their offsets. |
| `--verify` | Also unpack every entry in memory and check size and CRC. |
| `--extract DIR` | Unpack below `DIR`. Never replaces files, follows no links, creates no links, refuses unsafe names, stops at a total size. |
| `--json` | Everything as JSON. |
| `--fail-on LEVEL` | Exit with 1 on findings of `info`, `low`, `medium` or `high` and above. |

It looks for: headers that contradict each other, entries missing from the
directory, more than one directory or end record, duplicate and colliding
names, overlapping entries, bombs, path traversal and other dangerous or
misleading names, links that lead outside, encryption flags on data that is not
encrypted, and bytes that belong to nothing.

As a library:

```rust,no_run
let data = std::fs::read("app.apk").unwrap();
let archive = didik_zip::Archive::parse(&data)?;
for entry in archive.entries() {
    println!("{:#x} {}", entry.central.offset, entry.name);
}
# Ok::<(), didik_core::Error>(())
```

## The same file in six readers

What the files from `cargo run --example samples -- DIR` gave on one Windows 10
machine. The entry `a.txt` contains "shown", `b.txt` contains "other".

| File | Python 3.13 `zipfile` | Info-ZIP `unzip` 6.00 | Java 17 `ZipFile` | Java 17 `ZipInputStream` | .NET Framework `ZipFile` | bsdtar 3.5.2 |
|---|---|---|---|---|---|---|
| `local-name` | error | a.txt, warns | a.txt | **b.txt** | a.txt | **b.txt** |
| `unlisted` | a.txt | a.txt | a.txt | **a.txt and b.txt** | a.txt | a.txt |
| `concatenated` | a.txt | a.txt, warns | a.txt | **b.txt** | **b.txt** | a.txt |
| `two-ends` | b.txt | b.txt, warns | b.txt | **a.txt** | **a.txt** | b.txt |
| `method` | CRC error | right contents | **wrong contents** | right contents | **wrong contents** | right contents, error |
| `local-size` | all 6 bytes | 3 bytes, CRC error | all 6 bytes | CRC error | all 6 bytes | 3 bytes, CRC error |
| `fake-encryption` | wants a password | skips it | rejects the file | error | **opens it** | error |
| `duplicate`, asked for `a.txt` by name | last one | | last one | | first one | |

`didik-zip` reports each of these as `high`.

## Compared with other tools

Entry names, sizes, CRCs, methods, flags and header offsets were compared with
Python's `zipfile` on 4,105 different JAR, AAR, APK, wheel, NuGet, Office and
ZIP files from program folders and build caches:

| | |
|---|---|
| Read by both | 4,103 files, 2,006,102 entries |
| Differences | 0 |
| Rejected by both | 2: a cut-off archive and an empty file |

`unzip -lv` on 456 of them (172,141 entries) gave the same sizes, CRCs and
names, except that it displays one name with a non-ASCII letter differently.

Ordinary files should stay quiet. Of the 4,103, two have a finding of `medium`
or `high`, and both are test files made for that purpose: one with a link that
leads outside, one with bytes after the end. Obfuscated JAR files have many
names that differ only in case; those are `low`.

Where the others are better:

- `zipfile`, `unzip` and 7-Zip read encrypted entries when you have the
  password. `didik-zip` only says that they are encrypted.
- `unzip` and 7-Zip know more compression methods; `didik-zip` unpacks stored
  and deflated data only.
- They read archives larger than memory, and 7-Zip reads split archives.
  `didik-zip` loads the whole file and does not know split archives.
- `unzip` restores times and permissions. `--extract` does not.
- `zipinfo -v` prints every header field, including ones left out here.

## What is tested

- Every finding has a test with a file built byte by byte, and archives written
  by Python, Java, bsdtar and PowerShell must give no finding above `info`.
- 60,000 damaged archives per test run, and files built to make reading slow.
- `--verify` on 4,101 of the files above found no wrong CRC. Files over 200 MB
  were left out, and two archives were checked only up to 500 MB of contents.
  Five encrypted and two bzip2 entries were not checked.
- Files extracted from 23 of them (4,571 files) are the same as Python's.

Not tested: 7-Zip (not on the machine used), archives from real attacks, Android
devices, coverage-guided fuzzing. APK signatures are located, not checked.
Archives inside archives are not opened. Name collisions through Unicode
normalisation are found for Latin, Greek and Cyrillic letters only.

## License

MIT or Apache-2.0, at your option.
