//! What is odd about an archive, and what it means for the programs that read it.

use crate::archive::{
    self, Archive, Entry, FLAG_DESCRIPTOR, FLAG_ENCRYPTED, FLAG_MASKED, FLAG_UTF8, LOCAL,
    LocalHeader, Warning, method_name,
};
use crate::extra::{AES, UNICODE_PATH};
use crate::names::{self, NameEncoding};
use didik_core::{ErrorKind, Span, hash, text};
use std::collections::hash_map::Entry as Slot;
use std::collections::{HashMap, HashSet};

/// How much a finding matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// Worth knowing, common in ordinary files.
    Info,
    /// Unusual but mostly harmless.
    Low,
    /// Ordinary tools do not write this.
    Medium,
    /// Readers will disagree, or something is hidden or dangerous to extract.
    High,
}

impl Severity {
    /// All levels, lowest first.
    pub const ALL: [Severity; 4] = [Self::Info, Self::Low, Self::Medium, Self::High];
    /// The lowercase name.
    pub fn label(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
        }
    }
}

/// Bytes a finding is based on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Evidence {
    /// What the bytes are.
    pub label: &'static str,
    /// Where they are.
    pub span: Span,
}

/// Something odd.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// A stable identifier, for example `name-mismatch`.
    pub id: &'static str,
    /// How much it matters.
    pub severity: Severity,
    /// Index of the entry concerned.
    pub entry: Option<usize>,
    /// What was found and what it means. Contains text from the archive.
    pub message: String,
    /// Where it was found.
    pub spans: Vec<Evidence>,
}

/// Limits for [`Archive::findings`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Options {
    /// Decompress every entry and check size and CRC.
    pub verify: bool,
    /// Most bytes to decompress in total.
    pub max_output: u64,
    /// Most findings to keep with the same id and severity.
    pub per_kind: usize,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            verify: false,
            max_output: 1 << 30,
            per_kind: 100,
        }
    }
}

/// The result of [`Archive::findings`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Report {
    /// Most severe first, otherwise in the order of the checks.
    pub findings: Vec<Finding>,
    /// Findings left out because of [`Options::per_kind`].
    pub omitted: Vec<(&'static str, Severity, usize)>,
    /// Checks that could not be made.
    pub warnings: Vec<Warning>,
}

impl Report {
    /// The highest severity found.
    pub fn worst(&self) -> Option<Severity> {
        self.findings.iter().map(|f| f.severity).max()
    }
    /// Number of findings of a severity, including those left out.
    pub fn count(&self, severity: Severity) -> usize {
        let kept = self.findings.iter().filter(|f| f.severity == severity);
        let omitted = self.omitted.iter().filter(|o| o.1 == severity);
        kept.count() + omitted.map(|o| o.2).sum::<usize>()
    }
}

impl<'a> Archive<'a> {
    /// Looks for anything that readers treat differently, that is hidden from
    /// a normal listing, or that is dangerous to extract.
    pub fn findings(&self, options: &Options) -> Report {
        let mut check = Check {
            zip: self,
            options,
            kept: HashMap::new(),
            report: Report::default(),
            input: self.file().len() as u64,
            output: options.max_output,
            overlaps: false,
            plain: HashSet::new(),
        };
        check.end_records();
        check.regions();
        check.sizes();
        check.duplicates();
        check.links();
        for entry in self.entries() {
            check.headers(entry);
            check.name(entry);
            check.encryption(entry);
            check.extra_fields(entry);
        }
        if options.verify {
            check.contents();
        }
        let mut report = check.report;
        report
            .findings
            .sort_by_key(|f| std::cmp::Reverse(f.severity));
        report.omitted = check
            .kept
            .into_iter()
            .filter(|(_, n)| *n > options.per_kind)
            .map(|((id, severity), n)| (id, severity, n - options.per_kind))
            .collect();
        report.omitted.sort_unstable();
        report
    }
}

struct Check<'c, 'a> {
    zip: &'c Archive<'a>,
    options: &'c Options,
    kept: HashMap<(&'static str, Severity), usize>,
    report: Report,
    /// Compressed bytes that may still be decompressed. Entries that do not
    /// overlap never need more than the size of the file.
    input: u64,
    output: u64,
    overlaps: bool,
    /// Entries that are marked as encrypted but were read and checked.
    plain: HashSet<usize>,
}

/// A stretch of the file that something accounts for.
#[derive(Clone, Copy)]
struct Region {
    start: u64,
    end: u64,
    owner: Owner,
}

#[derive(Clone, Copy, PartialEq)]
enum Owner {
    Entry(usize),
    Directory,
    End,
    Signature,
}

fn show(name: &str) -> String {
    const MOST: usize = 120;
    match name.char_indices().nth(MOST) {
        Some((cut, _)) => format!("\"{}...\"", &name[..cut]),
        None => format!("\"{name}\""),
    }
}

fn at(label: &'static str, span: Span) -> Evidence {
    Evidence { label, span }
}

fn range(start: u64, end: u64) -> Span {
    Span {
        offset: start,
        len: end.saturating_sub(start),
    }
}

fn count(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

fn method_text(method: u16) -> String {
    match method_name(method) {
        Some(name) => format!("{method} ({name})"),
        None => format!("{method} (unknown)"),
    }
}

impl<'a> Check<'_, 'a> {
    fn add(
        &mut self,
        id: &'static str,
        severity: Severity,
        entry: Option<&Entry<'_>>,
        spans: impl IntoIterator<Item = Evidence>,
        message: impl FnOnce() -> String,
    ) {
        let n = self.kept.entry((id, severity)).or_insert(0);
        *n += 1;
        if *n <= self.options.per_kind {
            self.report.findings.push(Finding {
                id,
                severity,
                entry: entry.map(|e| e.index),
                message: message(),
                spans: spans.into_iter().collect(),
            });
        }
    }

    fn warn(&mut self, span: Span, message: String) {
        if self.report.warnings.len() < self.options.per_kind {
            self.report.warnings.push(Warning { span, message });
        }
    }

    fn end_records(&mut self) {
        use Severity::{High, Info, Medium};
        let zip = self.zip;
        let end = zip.end();
        let (entries, size, offset) = end.resolved();
        let found = zip.entries().len() as u64;
        if entries != found {
            // Old writers let the 16 bit counter wrap around.
            let wrapped = end.zip64.is_none() && entries == found % 0x1_0000;
            let severity = if wrapped { Severity::Low } else { High };
            self.add(
                "entry-count-mismatch",
                severity,
                None,
                [at("end record", end.span), at("directory", zip.directory())],
                || {
                    format!(
                        "The end record announces {}, the directory has {found}. \
                         Some readers stop at the announced number, some ignore it and some \
                         reject the file.",
                        count(entries, "entry", "entries")
                    )
                },
            );
        }
        let length = zip.directory().len;
        if length > size {
            self.add(
                "directory-size-mismatch",
                High,
                None,
                [at("end record", end.span), at("directory", zip.directory())],
                || {
                    format!(
                        "The end record gives the directory {size} bytes, its records continue \
                         for {length}. Readers that trust the size do not see the entries behind it."
                    )
                },
            );
        }
        if let Some(other) = zip.other_directory() {
            self.add(
                "two-directories",
                High,
                None,
                [
                    at("directory before the end record", zip.directory()),
                    at("directory at the written offset", range(other, other + 4)),
                ],
                || {
                    format!(
                        "There is a directory right before the end record and another one at \
                         offset {offset:#x}, where the end record points. Readers that count back \
                         from the end and readers that use the offset list different files."
                    )
                },
            );
        }
        if let Some(z) = end.zip64 {
            let differs = |small: u64, max: u64, big: u64| small != max && small != big;
            if differs(end.entries.into(), 0xffff, z.entries)
                || differs(end.directory_size.into(), 0xffff_ffff, z.directory_size)
                || differs(end.directory_offset.into(), 0xffff_ffff, z.directory_offset)
            {
                self.add(
                    "zip64-end-mismatch",
                    High,
                    None,
                    [at("end record", end.span), at("zip64 record", z.span)],
                    || {
                        "The ZIP64 end record contradicts the normal one, which has usable values. \
                         Readers that prefer one or the other can list different files."
                            .into()
                    },
                );
            }
        }
        if usize::from(end.comment_len) != end.comment.len() {
            self.add(
                "comment-cut",
                Medium,
                None,
                [at("end record", end.span)],
                || {
                    format!(
                        "The archive comment should have {} bytes, the file ends after {}. Strict \
                         readers do not accept this end record.",
                        end.comment_len,
                        end.comment.len()
                    )
                },
            );
        } else if !end.comment.is_empty() {
            let span = range(end.span.offset + 22, end.span.offset + end.span.len);
            self.add("archive-comment", Info, None, [at("comment", span)], || {
                format!(
                    "Archive comment: {}",
                    show(&names::decode(end.comment, false).0)
                )
            });
        }
    }

    /// Maps the file and looks at what is covered twice or not at all.
    fn regions(&mut self) {
        let zip = self.zip;
        let mut regions = Vec::with_capacity(zip.entries().len() + 3);
        for entry in zip.entries() {
            if let Some(local) = &entry.local {
                let end = entry
                    .descriptor
                    .map(|d| d.span)
                    .or(entry.data)
                    .unwrap_or(local.span);
                regions.push(Region {
                    start: local.span.offset,
                    end: end.offset + end.len,
                    owner: Owner::Entry(entry.index),
                });
            }
        }
        let directory = zip.directory();
        let end = zip.end();
        let fixed = [
            (directory, Owner::Directory),
            (
                range(end.start(), end.span.offset + end.span.len),
                Owner::End,
            ),
        ];
        let block = zip.signing_block().map(|b| (b.span, Owner::Signature));
        for (span, owner) in fixed.into_iter().chain(block) {
            regions.push(Region {
                start: span.offset,
                end: span.offset + span.len,
                owner,
            });
        }
        regions.sort_by_key(|r| (r.start, r.end));

        self.overlapping(&regions);
        self.gaps(&regions);
        self.other_ends(&regions);
        self.signing_block();
    }

    fn overlapping(&mut self, regions: &[Region]) {
        let mut furthest: Option<Region> = None;
        for &region in regions {
            if let Some(before) = furthest.filter(|f| region.start < f.end)
                && region.start < region.end
            {
                self.overlaps = true;
                self.overlap(before, region);
            }
            if furthest.is_none_or(|f| region.end > f.end) {
                furthest = Some(region);
            }
        }
    }

    fn overlap(&mut self, a: Region, b: Region) {
        let entries = self.zip.entries();
        let describe = |owner| match owner {
            Owner::Entry(i) => show(&entries[i].name),
            Owner::Directory => "the central directory".into(),
            Owner::End => "the end record".into(),
            Owner::Signature => "the APK signing block".into(),
        };
        let entry = match (a.owner, b.owner) {
            (_, Owner::Entry(i)) | (Owner::Entry(i), _) => Some(&entries[i]),
            _ => None,
        };
        let same = a.start == b.start;
        self.add(
            "overlapping-entries",
            Severity::High,
            entry,
            [
                at("first", range(a.start, a.end)),
                at("second", range(b.start, b.end)),
            ],
            || {
                let (a, b) = (describe(a.owner), describe(b.owner));
                if same {
                    format!(
                        "{a} and {b} use the same local header. The same bytes count more than \
                         once, which is how small files unpack to enormous sizes."
                    )
                } else {
                    format!(
                        "{b} starts inside {a}. Ordinary writers never do this; it is used to \
                         multiply data and to give one range two meanings."
                    )
                }
            },
        );
    }

    fn gaps(&mut self, regions: &[Region]) {
        let mut covered = 0;
        let mut before: Option<Owner> = None;
        for region in regions {
            if region.start > covered {
                self.gap(range(covered, region.start), before);
            }
            if region.end >= covered {
                covered = region.end;
                before = Some(region.owner);
            }
        }
        let len = self.zip.file().len() as u64;
        if len > covered {
            self.gap(range(covered, len), before);
        }
    }

    fn gap(&mut self, span: Span, before: Option<Owner>) {
        use Severity::High;
        let zip = self.zip;
        let mut span = span;
        let mut bytes = zip.bytes(span).unwrap_or_default();
        if let Some(Owner::Entry(i)) = before {
            let entry = &zip.entries()[i];
            if bytes.starts_with(b"PK\x07\x08") && entry.descriptor.is_none() {
                let used = bytes.len().min(16);
                self.add(
                    "descriptor-mismatch",
                    High,
                    Some(entry),
                    [
                        at(
                            "data descriptor",
                            range(span.offset, span.offset + used as u64),
                        ),
                        at("central record", entry.central),
                    ],
                    || {
                        "The sizes or CRC after the data differ from the central directory. \
                         Streaming readers use the former, others the latter."
                            .into()
                    },
                );
                bytes = &bytes[used..];
                span = range(span.offset + used as u64, span.offset + span.len);
            }
        }
        // Split archives and writers that planned to split start with a marker.
        if span.offset == 0 && (bytes == b"PK00" || bytes == b"PK\x07\x08") {
            return;
        }
        let mut rest = 0;
        let mut from = 0;
        while let Some(found) = find(&bytes[from..], LOCAL) {
            let start = from + found;
            let Some((local, len)) = self.unlisted(&bytes[start..], span.offset + start as u64)
            else {
                from = start + LOCAL.len();
                continue;
            };
            self.hidden(&bytes[rest..start], span.offset + rest as u64, before);
            let name = names::decode(local.raw_name, local.flags & FLAG_UTF8 != 0).0;
            let whole = range(local.span.offset, local.span.offset + len as u64);
            self.add(
                "unlisted-entry",
                High,
                None,
                [at("local header and data", whole)],
                || {
                    format!(
                        "{} has a local header but is not in the central directory. Listings do \
                         not show it; readers that go through the file from the front unpack it.",
                        show(&name)
                    )
                },
            );
            from = start + len;
            rest = from;
        }
        self.hidden(&bytes[rest..], span.offset + rest as u64, before);
    }

    /// A local header at the start of `bytes` that is not there by chance, and
    /// the length of the entry as far as it is known.
    fn unlisted(&self, bytes: &'a [u8], offset: u64) -> Option<(LocalHeader<'a>, usize)> {
        let mut local = archive::local_header(bytes, 0)?;
        let plausible = !local.raw_name.is_empty()
            && local.version_needed & 0xff <= 63
            && method_name(local.method).is_some()
            && !local.raw_name.iter().any(|&b| b < 0x20);
        if !plausible {
            return None;
        }
        local.span.offset = offset;
        let local = archive::resolve_local(local);
        let header = local.span.len as usize;
        let packed = usize::try_from(local.compressed_size).unwrap_or(usize::MAX);
        let len = header.saturating_add(packed).min(bytes.len());
        // Sizes behind the data are unknown here: everything up to the next
        // header belongs to this entry.
        let len = if packed == 0 && local.flags & FLAG_DESCRIPTOR != 0 {
            find(&bytes[header..], LOCAL).map_or(bytes.len(), |n| header + n)
        } else {
            len
        };
        Some((local, len))
    }

    fn hidden(&mut self, bytes: &[u8], offset: u64, before: Option<Owner>) {
        use Severity::{High, Info, Low, Medium};
        // Writers align data with zeros.
        if bytes.iter().all(|&b| b == 0) {
            return;
        }
        let span = range(offset, offset + bytes.len() as u64);
        let len = bytes.len();
        match before {
            None => {
                let (severity, what, note) = match bytes {
                    [b'M', b'Z', ..] => (
                        Info,
                        "a Windows executable",
                        "Self-extracting archives and installers look like this.",
                    ),
                    [b'#', b'!', ..] => (
                        Info,
                        "a script",
                        "Executable JAR files and Python zipapps look like this.",
                    ),
                    [0x7f, b'E', b'L', b'F', ..] => (
                        Info,
                        "a Linux executable",
                        "Self-extracting archives look like this.",
                    ),
                    [b'C', b'r', b'2', b'4', ..] => {
                        (Info, "a browser extension header", "Normal for CRX files.")
                    }
                    [b'd', b'e', b'x', b'\n', ..] => (
                        High,
                        "Android bytecode",
                        "Old Android versions run it instead of the signed classes.dex \
                         (CVE-2017-13156).",
                    ),
                    [b'%', b'P', b'D', b'F', ..] => (Medium, "a PDF document", POLYGLOT),
                    [0x89, b'P', b'N', b'G', ..] => (Medium, "a PNG image", POLYGLOT),
                    [0xff, 0xd8, 0xff, ..] => (Medium, "a JPEG image", POLYGLOT),
                    [b'G', b'I', b'F', b'8', ..] => (Medium, "a GIF image", POLYGLOT),
                    _ => (Medium, "other data", "Readers skip it without a message."),
                };
                self.add(
                    "prepended-data",
                    severity,
                    None,
                    [at("data before the archive", span)],
                    || {
                        format!(
                            "{} in front of the archive: {what}. {note}",
                            count(len as u64, "byte", "bytes")
                        )
                    },
                );
            }
            Some(Owner::End) => self.add(
                "trailing-data",
                Medium,
                None,
                [at("data after the archive", span)],
                || {
                    format!(
                        "{} after the end of the archive. Most readers skip that, strict ones \
                         reject the file.",
                        count(len as u64, "byte", "bytes")
                    )
                },
            ),
            Some(Owner::Directory) if bytes.starts_with(b"PK\x05\x05") => self.add(
                "directory-signature",
                Info,
                None,
                [at("digital signature", span)],
                || "The central directory has a digital signature. It was not checked.".into(),
            ),
            Some(owner) => {
                let entry = match owner {
                    Owner::Entry(i) => Some(&self.zip.entries()[i]),
                    _ => None,
                };
                let severity = if len < 4 { Low } else { Medium };
                self.add(
                    "hidden-data",
                    severity,
                    entry,
                    [at("unused bytes", span)],
                    || {
                        let place = match (owner, entry) {
                            (_, Some(entry)) => format!("after {}", show(&entry.name)),
                            (Owner::Signature, _) => "after the APK signing block".into(),
                            _ => "after the central directory".into(),
                        };
                        format!(
                            "{} {place}, not part of anything in the archive.",
                            count(len as u64, "byte", "bytes")
                        )
                    },
                );
            }
        }
    }

    fn other_ends(&mut self, regions: &[Region]) {
        let zip = self.zip;
        for other in zip.other_ends() {
            let offset = other.span.offset;
            // Archives stored inside this one bring their own end records.
            let i = regions.partition_point(|r| r.start <= offset);
            let inside_entry = regions[..i]
                .last()
                .is_some_and(|r| matches!(r.owner, Owner::Entry(_)) && offset < r.end);
            if inside_entry {
                continue;
            }
            let (entries, _, directory) = other.resolved();
            self.add(
                "multiple-end-records",
                Severity::High,
                None,
                [
                    at("end record in use", zip.end().span),
                    at("other end record", other.span),
                ],
                || {
                    format!(
                        "Another end record announces {} at {directory:#x}. Which \
                         files a program sees depends on the record it finds first and on how \
                         strictly it checks the comment length.",
                        count(entries, "entry", "entries")
                    )
                },
            );
        }
    }

    fn signing_block(&mut self) {
        let Some(block) = self.zip.signing_block() else {
            return;
        };
        let names: Vec<String> = block
            .parts
            .iter()
            .take(20)
            .map(|(id, _)| match crate::apk::part_name(*id) {
                Some(name) => name.to_owned(),
                None => format!("unknown part {id:#010x}"),
            })
            .collect();
        self.add(
            "apk-signing-block",
            Severity::Info,
            None,
            [at("signing block", block.span)],
            || {
                format!(
                    "APK signing block with {}. The signatures were not checked.",
                    names.join(", ")
                )
            },
        );
    }

    fn sizes(&mut self) {
        use Severity::{High, Medium};
        let zip = self.zip;
        let mut total = 0u64;
        for entry in zip.entries() {
            total = total.saturating_add(entry.size);
            let (packed, size) = (entry.compressed_size, entry.size);
            let spans = [at("sizes in the central record", entry.field(20, 8))];
            // A match of 258 bytes takes at least two bits.
            let most = packed.saturating_mul(1032);
            if entry.method == 8 && size > most {
                self.add("impossible-size", High, Some(entry), spans, || {
                    format!(
                        "{} claims {size} bytes from {packed}. Deflate cannot expand data more \
                         than 1032 times, so the size is wrong.",
                        show(&entry.name)
                    )
                });
            } else if size >= 100 << 20 && size / packed.max(1) >= 200 {
                self.add("high-ratio", Medium, Some(entry), spans, || {
                    format!(
                        "{} expands {} times to {size} bytes.",
                        show(&entry.name),
                        size / packed.max(1)
                    )
                });
            }
            if entry.method == 0 && size != packed && !entry.is_encrypted() {
                self.add("stored-size-mismatch", High, Some(entry), spans, || {
                    format!(
                        "{} is stored without compression, but its two sizes are {packed} and \
                         {size}. Readers differ in which one they use.",
                        show(&entry.name)
                    )
                });
            }
        }
        let len = zip.file().len() as u64;
        let ratio = total / len.max(1);
        if (total >= 1 << 30 && ratio >= 100)
            || (self.overlaps && total >= 100 << 20 && ratio >= 10)
        {
            let shared = if self.overlaps {
                " Entries share data, so checking each one alone does not show this."
            } else {
                ""
            };
            self.add(
                "zip-bomb",
                High,
                None,
                [at("directory", zip.directory())],
                || {
                    format!(
                        "All entries together unpack to {total} bytes, {ratio} times the size of \
                         the file.{shared}"
                    )
                },
            );
        }
    }

    fn duplicates(&mut self) {
        use Severity::{High, Low};
        let zip = self.zip;
        let mut exact: HashMap<&[u8], usize> = HashMap::new();
        let mut loose: HashMap<String, usize> = HashMap::new();
        for entry in zip.entries() {
            let first = match exact.entry(entry.raw_name) {
                Slot::Occupied(slot) => &zip.entries()[*slot.get()],
                Slot::Vacant(slot) => {
                    slot.insert(entry.index);
                    let key = names::collision_key(&entry.name);
                    match loose.entry(key) {
                        Slot::Occupied(slot) => {
                            self.collision(&zip.entries()[*slot.get()], entry);
                        }
                        Slot::Vacant(slot) => {
                            slot.insert(entry.index);
                        }
                    }
                    continue;
                }
            };
            let same = first.crc32 == entry.crc32 && first.size == entry.size;
            let severity = if same { Low } else { High };
            self.add(
                "duplicate-name",
                severity,
                Some(entry),
                [
                    at("first record", first.central),
                    at("later record", entry.central),
                ],
                || {
                    let what = if same {
                        "the same contents"
                    } else {
                        "different contents"
                    };
                    format!(
                        "{} is in the directory more than once, with {what}. Some readers use \
                         the first one, some the last.",
                        show(&entry.name)
                    )
                },
            );
        }
    }

    fn collision(&mut self, first: &Entry<'_>, entry: &Entry<'_>) {
        let case_only = first.name.to_lowercase() == entry.name.to_lowercase();
        let (id, severity, why) = if case_only {
            (
                "case-collision",
                Severity::Low,
                "differ only in case. On Windows and macOS one replaces the other.",
            )
        } else {
            (
                "name-collision",
                Severity::Medium,
                "are different names for the same path on Windows or macOS. One replaces the other.",
            )
        };
        self.add(
            id,
            severity,
            Some(entry),
            [
                at("first name", first.name_span()),
                at("second name", entry.name_span()),
            ],
            || format!("{} and {} {why}", show(&first.name), show(&entry.name)),
        );
    }

    fn links(&mut self) {
        use Severity::{High, Low, Medium};
        let zip = self.zip;
        let mut links: HashSet<String> = HashSet::new();
        for entry in zip.entries() {
            let Some(mode) = entry.unix_mode() else {
                continue;
            };
            let spans = [at("attributes", entry.field(38, 4))];
            match mode & 0o170_000 {
                0o120_000 => {
                    links.insert(names::parts(&entry.name).collect::<Vec<_>>().join("/"));
                    self.link(entry);
                }
                0 | 0o040_000 | 0o100_000 => {
                    if mode & 0o6000 != 0 {
                        self.add("special-mode", Low, Some(entry), spans, || {
                            format!(
                                "{} asks to be run as its owner or group (mode {mode:o}).",
                                show(&entry.name)
                            )
                        });
                    }
                }
                _ => self.add("special-file", Medium, Some(entry), spans, || {
                    format!(
                        "{} is a device, pipe or socket (mode {mode:o}).",
                        show(&entry.name)
                    )
                }),
            }
        }
        if links.is_empty() {
            return;
        }
        for entry in zip.entries() {
            let mut path = String::new();
            // Deeper links are not looked for, to keep long names cheap.
            for part in names::parts(&entry.name).take(64) {
                if !path.is_empty() {
                    if links.contains(&path) {
                        self.add(
                            "write-through-link",
                            High,
                            Some(entry),
                            [at("name", entry.name_span())],
                            || {
                                format!(
                                    "{} lies below the symbolic link {}. An extractor that follows \
                                     the link writes somewhere else.",
                                    show(&entry.name),
                                    show(&path)
                                )
                            },
                        );
                        break;
                    }
                    path.push('/');
                }
                path.push_str(part);
            }
        }
    }

    fn link(&mut self, entry: &Entry<'_>) {
        use Severity::{High, Info, Medium};
        const LONGEST: u64 = 4096;
        let spans = |entry: &Entry<'_>| {
            let data = entry.data.unwrap_or(entry.central);
            [
                at("attributes", entry.field(38, 4)),
                at("link target", data),
            ]
        };
        // A target is a short path. Anything else is not worth unpacking.
        let target = (entry.compressed_size <= LONGEST && self.input >= entry.compressed_size)
            .then(|| {
                self.input -= entry.compressed_size;
                self.zip.decode(entry, LONGEST as usize).ok()
            })
            .flatten();
        let Some(target) = target else {
            self.add("symlink", Medium, Some(entry), spans(entry), || {
                format!(
                    "{} is a symbolic link whose target could not be read.",
                    show(&entry.name)
                )
            });
            return;
        };
        let target = String::from_utf8_lossy(&target.data).into_owned();
        let (severity, note) = if escapes(&entry.name, &target) {
            (High, " The target is outside the archive.")
        } else {
            (Info, "")
        };
        self.add("symlink", severity, Some(entry), spans(entry), || {
            format!(
                "{} is a symbolic link to {}.{note}",
                show(&entry.name),
                show(&target)
            )
        });
    }

    /// Compares the two copies of the header.
    fn headers(&mut self, entry: &Entry<'_>) {
        use Severity::{High, Low};
        let name = || show(&entry.name);
        let Some(local) = &entry.local else {
            self.add(
                "missing-local-header",
                High,
                Some(entry),
                [at("header offset", entry.field(42, 4))],
                || {
                    format!(
                        "{} is in the directory, but there is no local header at {:#x}.",
                        name(),
                        entry.header_offset
                    )
                },
            );
            return;
        };
        if entry.data.is_none() {
            self.add(
                "data-outside-file",
                High,
                Some(entry),
                [
                    at("compressed size", entry.field(20, 4)),
                    at("local header", local.span),
                ],
                || {
                    format!(
                        "{} should have {} bytes of data, more than the file has left.",
                        name(),
                        entry.compressed_size
                    )
                },
            );
        }
        let masked = (entry.flags | local.flags) & FLAG_MASKED != 0;
        if masked {
            return;
        }
        if entry.raw_name != local.raw_name {
            let other = names::decode(local.raw_name, local.flags & FLAG_UTF8 != 0).0;
            let same_path = names::parts(&entry.name).eq(names::parts(&other));
            self.add(
                "name-mismatch",
                if same_path { Low } else { High },
                Some(entry),
                [
                    at("central name", entry.name_span()),
                    at("local name", local.name_span()),
                ],
                || {
                    format!(
                        "The central directory says {}, the local header {}. Most programs show \
                         the first, streaming readers use the second, some reject the entry.",
                        name(),
                        show(&other)
                    )
                },
            );
        }
        if entry.method != local.method {
            self.add(
                "method-mismatch",
                High,
                Some(entry),
                [
                    at("central method", entry.field(10, 2)),
                    at("local method", local.field(8, 2)),
                ],
                || {
                    format!(
                        "{}: compression method {} in the directory, {} in the local header. The \
                         contents depend on which one a program uses.",
                        name(),
                        method_text(entry.method),
                        method_text(local.method)
                    )
                },
            );
        }
        if (entry.flags ^ local.flags) & FLAG_ENCRYPTED != 0 {
            self.add(
                "encryption-mismatch",
                High,
                Some(entry),
                [
                    at("central flags", entry.field(8, 2)),
                    at("local flags", local.field(6, 2)),
                ],
                || {
                    format!(
                        "{} is marked as encrypted in only one of its two headers. Some programs \
                         open it, others ask for a password.",
                        name()
                    )
                },
            );
        }
        let ascii = entry.name_encoding == NameEncoding::Ascii;
        if (entry.flags ^ local.flags) & FLAG_UTF8 != 0 && !ascii {
            self.add(
                "flags-mismatch",
                Low,
                Some(entry),
                [
                    at("central flags", entry.field(8, 2)),
                    at("local flags", local.field(6, 2)),
                ],
                || {
                    format!(
                        "The name of {} is marked as UTF-8 in only one of its two headers.",
                        name()
                    )
                },
            );
        }
        // Zeros are normal when the values follow the data.
        let streamed = (local.flags | entry.flags) & FLAG_DESCRIPTOR != 0;
        if !streamed
            && (local.crc32, local.compressed_size) == (0, 0)
            && (entry.crc32 != 0 || entry.compressed_size != 0)
        {
            self.add(
                "local-sizes-missing",
                Low,
                Some(entry),
                [
                    at("central CRC and sizes", entry.field(16, 12)),
                    at("local CRC and sizes", local.field(14, 12)),
                ],
                || {
                    format!(
                        "The local header of {} has no CRC and no packed size, and does not say \
                         that they follow the data. Streaming readers fail or see an empty file.",
                        name()
                    )
                },
            );
            return;
        }
        let differs = |central: u64, local: u64| central != local && !(streamed && local == 0);
        if differs(entry.crc32.into(), local.crc32.into()) {
            self.add(
                "crc-mismatch",
                High,
                Some(entry),
                [
                    at("central CRC", entry.field(16, 4)),
                    at("local CRC", local.field(14, 4)),
                ],
                || {
                    format!(
                        "{}: CRC {:08x} in the directory, {:08x} in the local header.",
                        name(),
                        entry.crc32,
                        local.crc32
                    )
                },
            );
        }
        if differs(entry.size, local.size) || differs(entry.compressed_size, local.compressed_size)
        {
            self.add(
                "size-mismatch",
                High,
                Some(entry),
                [
                    at("central sizes", entry.field(20, 8)),
                    at("local sizes", local.field(18, 8)),
                ],
                || {
                    format!(
                        "{}: {} bytes packed and {} unpacked in the directory, {} and {} in the \
                         local header. Programs that use the local header read different contents.",
                        name(),
                        entry.compressed_size,
                        entry.size,
                        local.compressed_size,
                        local.size
                    )
                },
            );
        }
    }

    fn name(&mut self, entry: &Entry<'_>) {
        use Severity::{High, Info, Low, Medium};
        let name = &*entry.name;
        let mut add = |id, severity, why: &str| {
            self.add(
                id,
                severity,
                Some(entry),
                [at("name", entry.name_span())],
                || format!("{} {why}", show(name)),
            );
        };
        if name.contains('\0') {
            add(
                "nul-in-name",
                High,
                "contains a zero byte. Some programs cut the name there, some keep all of it.",
            );
        }
        if names::parts(name).any(|p| p == "..") {
            add(
                "path-traversal",
                High,
                "goes up with \"..\". A careless extractor writes outside the chosen directory.",
            );
        }
        let bytes = name.as_bytes();
        let drive = bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':';
        if drive || name.starts_with(['/', '\\']) {
            add(
                "absolute-path",
                Medium,
                "is an absolute path. A careless extractor writes to that place.",
            );
        }
        if names::parts(name).any(is_device) {
            add(
                "device-name",
                Low,
                "contains the name of a Windows device. It cannot be created normally there.",
            );
        }
        let awkward = |p: &str| {
            p != ".."
                && (p.ends_with(['.', ' ']) || p.contains(['<', '>', '"', '|', '?', '*', ':']))
        };
        if !drive && names::parts(name).any(awkward) {
            add(
                "windows-name",
                Low,
                "has characters that Windows removes or treats specially. A colon there writes to \
                 a hidden stream of a file.",
            );
        }
        if name.contains('\\') {
            add(
                "backslash-in-name",
                Info,
                "uses backslashes: directories on Windows, part of the file name elsewhere.",
            );
        }
        // Finder stores folder icons under a name that ends in a carriage return.
        let control = |c: char| c.is_control() && c != '\0';
        if name
            .strip_suffix("Icon\r")
            .unwrap_or(name)
            .contains(control)
        {
            add(
                "control-in-name",
                Medium,
                "contains control characters, which can rewrite what a terminal shows.",
            );
        }
        let reorders = |c| matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}');
        if name.contains(reorders) {
            add(
                "bidi-in-name",
                High,
                "contains characters that change the reading direction, so it is shown in another \
                 order than it is stored.",
            );
        } else if name.contains(|c: char| text::is_unsafe(c) && !c.is_control()) {
            add(
                "invisible-in-name",
                Low,
                "contains characters that are not visible.",
            );
        }
        if let Some(last) = names::parts(name).last()
            && !entry.is_dir()
            && is_disguised(last)
        {
            add(
                "double-extension",
                Medium,
                "is a program whose name looks like a document.",
            );
        }
        if entry.name_encoding == NameEncoding::Utf8Unmarked {
            add(
                "unmarked-utf8",
                Info,
                "is UTF-8 without saying so. Programs that follow the specification show other \
                 characters.",
            );
        } else if entry.name_encoding == NameEncoding::Utf8
            && std::str::from_utf8(entry.raw_name).is_err()
        {
            add(
                "invalid-utf8-name",
                Low,
                "is marked as UTF-8 but is not valid UTF-8.",
            );
        }
        if entry.is_dir() && entry.size > 0 {
            add(
                "directory-with-data",
                Medium,
                "is a directory that has contents. Most programs ignore them.",
            );
        }
    }

    fn encryption(&mut self, entry: &Entry<'_>) {
        use Severity::{High, Info};
        if !entry.is_encrypted() {
            return;
        }
        let mut spans = vec![at("central flags", entry.field(8, 2))];
        spans.extend(
            entry
                .local
                .as_ref()
                .map(|l| at("local flags", l.field(6, 2))),
        );
        let plain = entry.size <= self.output
            && entry.compressed_size <= self.input
            && matches!(entry.method, 0 | 8)
            && {
                self.input -= entry.compressed_size;
                self.output -= entry.size;
                let max = usize::try_from(entry.size).unwrap_or(usize::MAX);
                self.zip.read(entry, max).is_ok()
            };
        if plain {
            self.plain.insert(entry.index);
        }
        if plain && entry.size > 0 {
            self.add("fake-encryption", High, Some(entry), spans, || {
                format!(
                    "{} is marked as encrypted, but its data is not: it unpacks without a \
                     password and the CRC is right. The mark keeps some tools from looking inside.",
                    show(&entry.name)
                )
            });
        } else if entry.size > 0 || !plain {
            self.add("encrypted", Info, Some(entry), spans, || {
                let how = if entry.method == 99 || entry.extra().any(|f| f.id == AES) {
                    " with AES"
                } else {
                    ""
                };
                format!("{} is encrypted{how}.", show(&entry.name))
            });
        }
    }

    fn extra_fields(&mut self, entry: &Entry<'_>) {
        use Severity::{High, Low};
        let mut fields = entry.extra();
        for field in fields.by_ref() {
            // Version 1, CRC of the plain name, then the UTF-8 name. The CRC
            // shows whether the field still belongs to the name.
            if field.id == UNICODE_PATH
                && let [1, a, b, c, d, name @ ..] = field.data
                && u32::from_le_bytes([*a, *b, *c, *d]) == hash::crc32(entry.raw_name)
                && entry.raw_name.is_ascii()
                && name != entry.raw_name
            {
                self.add(
                    "unicode-name-mismatch",
                    High,
                    Some(entry),
                    [
                        at("name", entry.name_span()),
                        at("unicode path field", field.span),
                    ],
                    || {
                        format!(
                            "{} has a second name in an extra field: {}. Only some programs use it.",
                            show(&entry.name),
                            show(&String::from_utf8_lossy(name))
                        )
                    },
                );
            }
            self.large_field(entry, &field);
        }
        let rest = fields.rest();
        // Alignment tools leave up to three zeros, too few for a field.
        if let Some(bytes) = self.zip.bytes(rest)
            && bytes.iter().any(|&b| b != 0)
        {
            self.add(
                "malformed-extra",
                Low,
                Some(entry),
                [at("rest of the extra fields", rest)],
                || {
                    format!(
                        "The extra fields of {} do not add up. Strict readers reject them.",
                        show(&entry.name)
                    )
                },
            );
        }
        // Overlapping headers could make this quadratic.
        if let Some(local) = entry.local.as_ref().filter(|_| !self.overlaps) {
            for field in local.extra() {
                self.large_field(entry, &field);
            }
        }
    }

    fn large_field(&mut self, entry: &Entry<'_>, field: &crate::extra::ExtraField<'_>) {
        if field.label() == "unknown" && field.data.len() >= 1024 {
            self.add(
                "large-extra-field",
                Severity::Low,
                Some(entry),
                [at("extra field", field.span)],
                || {
                    format!(
                        "{} carries {} bytes in the unknown extra field {:#06x}.",
                        show(&entry.name),
                        field.data.len(),
                        field.id
                    )
                },
            );
        }
    }

    fn contents(&mut self) {
        use Severity::{High, Medium};
        self.input = self.zip.file().len() as u64;
        self.output = self.options.max_output;
        for entry in self.zip.entries() {
            let Some(data) = entry.data else {
                continue;
            };
            if self.plain.contains(&entry.index) {
                continue;
            }
            if entry.is_encrypted() {
                self.warn(
                    data,
                    format!("{}: not verified, encrypted", show(&entry.name)),
                );
                continue;
            }
            if data.len > self.input {
                self.warn(data, "not verified from here: entries overlap".into());
                break;
            }
            self.input -= data.len;
            // One byte more than declared is enough to see that there is more.
            let max = self.output.min(entry.size.saturating_add(1));
            let max = usize::try_from(max).unwrap_or(usize::MAX);
            let out = match self.zip.decode(entry, max) {
                Ok(out) => out,
                Err(e) if e.kind == ErrorKind::Unsupported => {
                    self.warn(
                        data,
                        format!("{}: not verified, {}", show(&entry.name), e.what),
                    );
                    continue;
                }
                Err(e) if e.kind == ErrorKind::Limit && max as u64 <= entry.size => {
                    self.warn(
                        data,
                        format!(
                            "not verified from here: limit of {} bytes reached",
                            self.options.max_output
                        ),
                    );
                    break;
                }
                Err(e) if e.kind == ErrorKind::Limit => {
                    self.output = self.output.saturating_sub(entry.size);
                    self.wrong_size(entry, "more".into());
                    continue;
                }
                Err(e) => {
                    self.output = self.output.saturating_sub(entry.size);
                    self.add(
                        "damaged-data",
                        High,
                        Some(entry),
                        [at("data", data)],
                        || format!("{} cannot be unpacked: {e}.", show(&entry.name)),
                    );
                    continue;
                }
            };
            self.output -= out.data.len() as u64;
            let crc = hash::crc32(&out.data);
            if out.data.len() as u64 != entry.size {
                self.wrong_size(entry, out.data.len().to_string());
            } else if crc != entry.crc32 {
                self.add(
                    "bad-crc",
                    High,
                    Some(entry),
                    [at("CRC", entry.field(16, 4)), at("data", data)],
                    || {
                        format!(
                            "{}: the directory says CRC {:08x}, the contents have {crc:08x}. They \
                             were changed or damaged. Many programs do not check.",
                            show(&entry.name),
                            entry.crc32
                        )
                    },
                );
            }
            if out.consumed < data.len {
                let slack = range(data.offset + out.consumed, data.offset + data.len);
                self.add(
                    "data-after-stream",
                    Medium,
                    Some(entry),
                    [at("unused bytes", slack)],
                    || {
                        format!(
                            "The compressed data of {} ends {} bytes early. Programs ignore the rest.",
                            show(&entry.name),
                            slack.len
                        )
                    },
                );
            }
        }
    }

    fn wrong_size(&mut self, entry: &Entry<'_>, found: String) {
        self.add(
            "wrong-size",
            Severity::High,
            Some(entry),
            [
                at("size", entry.field(24, 4)),
                at("data", entry.data.unwrap_or(entry.central)),
            ],
            || {
                format!(
                    "{}: {} bytes declared, {found} found.",
                    show(&entry.name),
                    entry.size
                )
            },
        );
    }
}

const POLYGLOT: &str = "The file opens as either format, depending on the program.";

fn find(bytes: &[u8], what: &[u8]) -> Option<usize> {
    bytes.windows(what.len()).position(|w| w == what)
}

fn is_device(part: &str) -> bool {
    let stem = part.split('.').next().unwrap_or(part).trim_end();
    let stem = stem.to_ascii_uppercase();
    match stem.as_str() {
        "CON" | "PRN" | "AUX" | "NUL" => true,
        _ => {
            let digit = stem.strip_prefix("COM").or(stem.strip_prefix("LPT"));
            digit.is_some_and(|d| matches!(d.as_bytes(), [b'1'..=b'9']))
        }
    }
}

/// A program behind a document's extension, or behind enough spaces to push
/// the real extension out of view.
fn is_disguised(name: &str) -> bool {
    const PROGRAMS: [&str; 14] = [
        "exe", "scr", "com", "bat", "cmd", "pif", "vbs", "vbe", "jse", "wsf", "hta", "lnk", "ps1",
        "msi",
    ];
    const DOCUMENTS: [&str; 16] = [
        "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf", "csv", "jpg", "jpeg",
        "png", "gif", "mp3", "mp4",
    ];
    let is = |list: &[&str], s: &str| list.iter().any(|e| s.trim().eq_ignore_ascii_case(e));
    let mut parts = name.rsplit('.');
    let (Some(last), Some(before)) = (parts.next(), parts.next()) else {
        return false;
    };
    if !is(&PROGRAMS, last) {
        return false;
    }
    (parts.next().is_some() && is(&DOCUMENTS, before)) || before.ends_with("    ")
}

/// Follows a link target from the directory of the link.
fn escapes(link: &str, target: &str) -> bool {
    let drive = target.as_bytes().get(1) == Some(&b':');
    if drive || target.starts_with(['/', '\\']) {
        return true;
    }
    let mut depth = names::parts(link).count().saturating_sub(1);
    for part in names::parts(target) {
        if part == ".." {
            let Some(up) = depth.checked_sub(1) else {
                return true;
            };
            depth = up;
        } else {
            depth += 1;
        }
    }
    false
}
