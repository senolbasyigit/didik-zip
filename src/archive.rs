//! Locating and reading the records of a ZIP file.

use crate::apk::{self, SigningBlock};
use crate::extra::{DateTime, ExtraField, ExtraFields, ZIP64};
use crate::names::{self, NameEncoding};
use didik_core::{Error, ErrorKind, Reader, Result, Span, hash, inflate};
use std::borrow::Cow;

pub(crate) const LOCAL: &[u8] = b"PK\x03\x04";
pub(crate) const CENTRAL: &[u8] = b"PK\x01\x02";
pub(crate) const END: &[u8] = b"PK\x05\x06";
const END64: &[u8] = b"PK\x06\x06";
const LOCATOR64: &[u8] = b"PK\x06\x07";
const DESCRIPTOR: &[u8] = b"PK\x07\x08";

const LOCAL_LEN: usize = 30;
const CENTRAL_LEN: usize = 46;
const END_LEN: usize = 22;
const LOCATOR_LEN: u64 = 20;

/// Flag 0: the data is encrypted.
pub const FLAG_ENCRYPTED: u16 = 1;
/// Flag 3: sizes and CRC follow the data.
pub const FLAG_DESCRIPTOR: u16 = 1 << 3;
/// Flag 11: name and comment are UTF-8.
pub const FLAG_UTF8: u16 = 1 << 11;
/// Flag 13: values in the local header are masked.
pub const FLAG_MASKED: u16 = 1 << 13;

/// Something that was skipped or could only be read in part.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Warning {
    /// The bytes concerned.
    pub span: Span,
    /// What happened.
    pub message: String,
}

/// An end of central directory record.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EndRecord<'a> {
    /// The record, including the part of its comment that is in the file.
    pub span: Span,
    /// Number of entries it announces.
    pub entries: u16,
    /// Announced size of the central directory.
    pub directory_size: u32,
    /// Announced offset of the central directory.
    pub directory_offset: u32,
    /// Announced length of the comment.
    pub comment_len: u16,
    /// The archive comment.
    pub comment: &'a [u8],
    /// The ZIP64 record in front of it.
    pub zip64: Option<Zip64End>,
}

/// A ZIP64 end of central directory record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Zip64End {
    /// The record.
    pub span: Span,
    /// The locator that points to it.
    pub locator: Span,
    /// Number of entries it announces.
    pub entries: u64,
    /// Announced size of the central directory.
    pub directory_size: u64,
    /// Announced offset of the central directory.
    pub directory_offset: u64,
}

impl EndRecord<'_> {
    /// Entries, directory size and directory offset after applying ZIP64:
    /// only saturated fields are replaced, as the specification says.
    pub fn resolved(&self) -> (u64, u64, u64) {
        let pick = |small: u64, max: u64, big: Option<u64>| match big {
            Some(big) if small == max => big,
            _ => small,
        };
        let z = self.zip64;
        (
            pick(self.entries.into(), 0xffff, z.map(|z| z.entries)),
            pick(
                self.directory_size.into(),
                0xffff_ffff,
                z.map(|z| z.directory_size),
            ),
            pick(
                self.directory_offset.into(),
                0xffff_ffff,
                z.map(|z| z.directory_offset),
            ),
        )
    }
    /// Offset of the first end record, ZIP64 included.
    pub(crate) fn start(&self) -> u64 {
        self.zip64
            .map_or(self.span.offset, |z| z.span.offset.min(self.span.offset))
    }
}

/// The header in front of an entry's data.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct LocalHeader<'a> {
    /// The header with its name and extra fields.
    pub span: Span,
    /// Version needed to extract.
    pub version_needed: u16,
    /// General purpose flags.
    pub flags: u16,
    /// Compression method.
    pub method: u16,
    /// Modification time and date in MS-DOS form.
    pub dos_time: (u16, u16),
    /// CRC-32 of the contents, 0 when it follows the data.
    pub crc32: u32,
    /// Size of the data, 0 when it follows the data.
    pub compressed_size: u64,
    /// Size of the contents, 0 when it follows the data.
    pub size: u64,
    /// The name as stored.
    pub raw_name: &'a [u8],
    /// The extra fields as stored.
    pub raw_extra: &'a [u8],
}

impl<'a> LocalHeader<'a> {
    /// Part of the header: `offset` counts from its start.
    pub(crate) fn field(&self, offset: u64, len: u64) -> Span {
        Span {
            offset: self.span.offset + offset,
            len,
        }
    }
    /// Where the name is.
    pub fn name_span(&self) -> Span {
        Span {
            offset: self.span.offset + LOCAL_LEN as u64,
            len: self.raw_name.len() as u64,
        }
    }
    /// The extra fields.
    pub fn extra(&self) -> ExtraFields<'a> {
        let name = self.name_span();
        ExtraFields::new(self.raw_extra, name.offset + name.len)
    }
}

/// Sizes and CRC stored after the data.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct Descriptor {
    /// The descriptor.
    pub span: Span,
    /// It starts with the optional signature.
    pub signature: bool,
    /// Its sizes are eight bytes long.
    pub zip64: bool,
}

/// One entry of the central directory, joined with its local header.
///
/// Fields without a prefix come from the central directory.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct Entry<'a> {
    /// Position in the central directory.
    pub index: usize,
    /// The name as text.
    pub name: Cow<'a, str>,
    /// The name as stored.
    pub raw_name: &'a [u8],
    /// How `name` was decoded.
    pub name_encoding: NameEncoding,
    /// Version and system that made the entry.
    pub made_by: u16,
    /// Version needed to extract.
    pub version_needed: u16,
    /// General purpose flags.
    pub flags: u16,
    /// Compression method: 0 stored, 8 deflate. See [`method_name`].
    pub method: u16,
    /// Modification time and date in MS-DOS form.
    pub dos_time: (u16, u16),
    /// CRC-32 of the contents.
    pub crc32: u32,
    /// Size of the data in the file.
    pub compressed_size: u64,
    /// Size of the contents.
    pub size: u64,
    /// Attributes in the form of the system that made the entry.
    pub external_attributes: u32,
    /// Offset of the local header as written in the directory. It is relative
    /// to the archive, which may not start at the beginning of the file.
    pub header_offset: u64,
    /// The central record with name, extra fields and comment.
    pub central: Span,
    /// The local header, when there is one where the directory points.
    pub local: Option<LocalHeader<'a>>,
    /// The data, when all of it is inside the file.
    pub data: Option<Span>,
    /// The data descriptor, when one that agrees with the directory follows.
    pub descriptor: Option<Descriptor>,
    /// The extra fields as stored in the central directory.
    pub raw_extra: &'a [u8],
    /// The comment as stored.
    pub comment: &'a [u8],
}

impl<'a> Entry<'a> {
    /// Where the name is in the central directory.
    pub fn name_span(&self) -> Span {
        Span {
            offset: self.central.offset + CENTRAL_LEN as u64,
            len: self.raw_name.len() as u64,
        }
    }
    /// The extra fields of the central record.
    pub fn extra(&self) -> ExtraFields<'a> {
        let name = self.name_span();
        ExtraFields::new(self.raw_extra, name.offset + name.len)
    }
    /// Part of the central record: `offset` counts from its start.
    pub(crate) fn field(&self, offset: u64, len: u64) -> Span {
        Span {
            offset: self.central.offset + offset,
            len,
        }
    }
    /// The entry names a directory.
    pub fn is_dir(&self) -> bool {
        self.raw_name.ends_with(b"/")
    }
    /// The Unix file mode, when the entry was made on Unix or macOS.
    pub fn unix_mode(&self) -> Option<u32> {
        let mode = self.external_attributes >> 16;
        // Some writers fill unknown attributes with ones.
        let known = mode != 0 && mode != 0xffff;
        (matches!(self.made_by >> 8, 3 | 19) && known).then_some(mode)
    }
    /// The entry is a symbolic link.
    pub fn is_symlink(&self) -> bool {
        self.unix_mode().is_some_and(|m| m & 0o170_000 == 0o120_000)
    }
    /// The encryption flag is set in the central directory or the local header.
    pub fn is_encrypted(&self) -> bool {
        let local = self.local.as_ref().map_or(0, |l| l.flags);
        (self.flags | local) & FLAG_ENCRYPTED != 0
    }
    /// The modification time from the header, in the maker's local time.
    pub fn modified(&self) -> Option<DateTime> {
        DateTime::from_dos(self.dos_time.1, self.dos_time.0)
    }
    /// The modification time in UTC, when an extra field has it.
    pub fn modified_utc(&self) -> Option<DateTime> {
        DateTime::from_extra(self.extra())
    }
}

/// The usual name of a compression method.
pub fn method_name(method: u16) -> Option<&'static str> {
    Some(match method {
        0 => "stored",
        1 => "shrunk",
        2..=5 => "reduced",
        6 => "imploded",
        8 => "deflate",
        9 => "deflate64",
        10 => "pkware implode",
        12 => "bzip2",
        14 => "lzma",
        16 => "cmpsc",
        18 => "terse",
        19 => "lz77",
        20 | 93 => "zstd",
        94 => "mp3",
        95 => "xz",
        96 => "jpeg",
        97 => "wavpack",
        98 => "ppmd",
        99 => "aes",
        _ => return None,
    })
}

/// Contents before size and CRC are checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoded {
    /// The contents.
    pub data: Vec<u8>,
    /// How much of the stored data was used. Anything after it is ignored by
    /// readers.
    pub consumed: u64,
}

/// A parsed archive.
#[derive(Debug, Clone)]
pub struct Archive<'a> {
    data: &'a [u8],
    entries: Vec<Entry<'a>>,
    end: EndRecord<'a>,
    other_ends: Vec<EndRecord<'a>>,
    directory: Span,
    other_directory: Option<u64>,
    base: i64,
    warnings: Vec<Warning>,
}

impl<'a> Archive<'a> {
    /// Finds the central directory and joins it with the local headers.
    ///
    /// Fails only when there is no usable central directory. Damage behind
    /// that point is kept in [`Archive::warnings`].
    pub fn parse(data: &'a [u8]) -> Result<Archive<'a>> {
        let mut ends = find_ends(data);
        let located: Vec<_> = ends.iter().map(|e| locate(data, e)).collect();
        // The search runs backwards, as in most readers. A record whose comment
        // fits wins over a later one whose comment is cut.
        let fits = |i: &usize| usize::from(ends[*i].comment_len) == ends[*i].comment.len();
        let usable = || (0..ends.len()).filter(|&i| located[i].is_some());
        let Some(chosen) = usable().find(fits).or_else(|| usable().next()) else {
            return Err(match ends.first() {
                Some(end) => Error::malformed(
                    end.span.offset,
                    "the end record points to no central directory",
                ),
                None if data.starts_with(LOCAL) => Error::new(
                    ErrorKind::Truncated,
                    data.len() as u64,
                    "starts like a ZIP file, but the central directory at the end is missing",
                ),
                None => Error::malformed(0, "no end of central directory record, not a ZIP file"),
            });
        };
        let Some(place) = located[chosen] else {
            return Err(Error::malformed(0, "no central directory"));
        };
        let end = ends.remove(chosen);
        let mut archive = Archive {
            data,
            entries: Vec::new(),
            directory: Span {
                offset: place.start,
                len: 0,
            },
            other_directory: place.other,
            base: place.base,
            end,
            other_ends: ends,
            warnings: Vec::new(),
        };
        archive.read_directory();
        archive.join_local_headers();
        Ok(archive)
    }

    /// The entries in central directory order.
    pub fn entries(&self) -> &[Entry<'a>] {
        &self.entries
    }
    /// Entries with this exact name. There can be more than one.
    pub fn by_name<'s>(&'s self, name: &'s str) -> impl Iterator<Item = &'s Entry<'a>> {
        self.entries.iter().filter(move |e| e.name == name)
    }
    /// The end record in use.
    pub fn end(&self) -> &EndRecord<'a> {
        &self.end
    }
    /// Other end records near the end of the file, last one first. Archives
    /// stored inside this one put theirs here too.
    pub fn other_ends(&self) -> &[EndRecord<'a>] {
        &self.other_ends
    }
    /// The records of the central directory.
    pub fn directory(&self) -> Span {
        self.directory
    }
    /// Where the directory would be for a reader that takes the offset in the
    /// end record literally, when another directory is found there.
    pub fn other_directory(&self) -> Option<u64> {
        self.other_directory
    }
    /// Added to offsets in the archive to get offsets in the file. Not zero
    /// when something was put in front of a finished archive.
    pub fn base(&self) -> i64 {
        self.base
    }
    /// The APK signing block in front of the central directory.
    pub fn signing_block(&self) -> Option<SigningBlock> {
        apk::find(self.data, self.directory.offset)
    }
    /// What could not be read.
    pub fn warnings(&self) -> &[Warning] {
        &self.warnings
    }
    /// The whole file.
    pub fn file(&self) -> &'a [u8] {
        self.data
    }
    /// The bytes of a span, or `None` when it is not inside the file.
    pub fn bytes(&self, span: Span) -> Option<&'a [u8]> {
        slice(self.data, span.offset, span.len)
    }

    /// The contents of an entry, at most `max_out` bytes.
    ///
    /// Reads stored and deflated data with the method, sizes and CRC of the
    /// central directory, and fails when any of them is wrong. An encryption
    /// flag on data that is not encrypted is ignored.
    pub fn read(&self, entry: &Entry<'_>, max_out: usize) -> Result<Vec<u8>> {
        let result = self.read_checked(entry, max_out);
        match result {
            Err(e) if entry.is_encrypted() && e.kind != ErrorKind::Limit => Err(
                Error::unsupported(entry.central.offset + 8, "the entry is encrypted"),
            ),
            other => other,
        }
    }

    fn read_checked(&self, entry: &Entry<'_>, max_out: usize) -> Result<Vec<u8>> {
        if entry.size > max_out as u64 {
            return Err(Error::limit(
                entry.central.offset + 24,
                format!("contents of {} bytes, {max_out} allowed", entry.size),
            ));
        }
        // Not above `max_out`, so this fits.
        let size = entry.size as usize;
        let out = self.decode(entry, size).map_err(|e| match e.kind {
            ErrorKind::Limit => Error::malformed(e.offset, "more contents than the declared size"),
            _ => e,
        })?;
        if out.data.len() != size {
            return Err(Error::malformed(
                entry.central.offset + 24,
                format!("{size} bytes declared, {} found", out.data.len()),
            ));
        }
        let crc = hash::crc32(&out.data);
        if crc != entry.crc32 {
            return Err(Error::malformed(
                entry.central.offset + 16,
                format!("CRC {:08x} declared, {crc:08x} found", entry.crc32),
            ));
        }
        Ok(out.data)
    }

    /// Like [`Archive::read`] for damaged entries: decompresses with the method
    /// of the central directory and checks neither size nor CRC.
    pub fn decode(&self, entry: &Entry<'_>, max_out: usize) -> Result<Decoded> {
        let Some(span) = entry.data else {
            return Err(Error::new(
                ErrorKind::Truncated,
                entry.central.offset + 42,
                "the data is not inside the file",
            ));
        };
        let raw = self.bytes(span).unwrap_or_default();
        match entry.method {
            0 if raw.len() > max_out => Err(Error::limit(
                span.offset,
                format!("stored data exceeds {max_out} bytes"),
            )),
            0 => Ok(Decoded {
                data: raw.to_vec(),
                consumed: span.len,
            }),
            8 => match inflate::inflate(raw, max_out) {
                Ok(out) => Ok(Decoded {
                    data: out.data,
                    consumed: out.consumed as u64,
                }),
                Err(mut e) => {
                    e.offset = e.offset.saturating_add(span.offset);
                    Err(e)
                }
            },
            m => Err(Error::unsupported(
                entry.central.offset + 10,
                match method_name(m) {
                    Some(name) => format!("compression method {m} ({name})"),
                    None => format!("compression method {m}"),
                },
            )),
        }
    }

    fn warn(&mut self, offset: u64, len: u64, message: impl Into<String>) {
        self.warnings.push(Warning {
            span: Span { offset, len },
            message: message.into(),
        });
    }

    /// Reads records for as long as there are any, whatever count and size the
    /// end record announces. The difference is reported as a finding.
    fn read_directory(&mut self) {
        let start = self.directory.offset;
        let limit = self.end.start();
        let whole = Reader::new(self.data);
        let Ok(mut r) = whole.sub(start, limit.saturating_sub(start)) else {
            return;
        };
        while r.peek(4) == Some(CENTRAL) {
            let before = r.position() as u64;
            match central(&mut r, self.entries.len()) {
                Ok((entry, complete)) => {
                    if !complete {
                        let span = entry.central;
                        self.warn(
                            span.offset,
                            span.len,
                            "a size or offset needs a ZIP64 field that is missing",
                        );
                    }
                    self.entries.push(entry);
                }
                Err(e) => {
                    self.directory.len = before;
                    self.warn(
                        start + before,
                        limit - start - before,
                        format!("central directory not read past here: {e}"),
                    );
                    return;
                }
            }
        }
        self.directory.len = r.position() as u64;
    }

    fn join_local_headers(&mut self) {
        // Headers of an honest archive do not overlap, so all of them together
        // are no longer than the file. Without this bound, many entries could
        // point at one header with 64 KiB of extra fields.
        let mut budget = self.data.len() as u64;
        let mut skipped = 0u64;
        // Some self-extracting archives count from the start of the file even
        // though something was put in front.
        if self.base != 0
            && let Some(first) = self.entries.first()
            && !has(self.data, shifted(first.header_offset, self.base), LOCAL)
            && has(self.data, Some(first.header_offset), LOCAL)
        {
            self.base = 0;
        }
        for entry in &mut self.entries {
            let Some(offset) = shifted(entry.header_offset, self.base) else {
                continue;
            };
            let Some(local) = local_header(self.data, offset) else {
                continue;
            };
            let local = if local.raw_extra.len() as u64 <= budget {
                budget -= local.raw_extra.len() as u64;
                resolve_local(local)
            } else {
                skipped += 1;
                local
            };
            let start = local.span.offset + local.span.len;
            entry.local = Some(local);
            if slice(self.data, start, entry.compressed_size).is_some() {
                let span = Span {
                    offset: start,
                    len: entry.compressed_size,
                };
                entry.data = Some(span);
                entry.descriptor = descriptor(self.data, entry, start + span.len);
            }
        }
        if skipped > 0 {
            self.warn(
                self.directory.offset,
                self.directory.len,
                format!("extra fields of {skipped} local headers not read: headers overlap"),
            );
        }
    }
}

pub(crate) fn slice(data: &[u8], offset: u64, len: u64) -> Option<&[u8]> {
    let start = usize::try_from(offset).ok()?;
    data.get(start..start.checked_add(usize::try_from(len).ok()?)?)
}

fn has(data: &[u8], offset: Option<u64>, signature: &[u8]) -> bool {
    offset.and_then(|o| slice(data, o, signature.len() as u64)) == Some(signature)
}

fn shifted(offset: u64, base: i64) -> Option<u64> {
    offset.checked_add_signed(base)
}

/// Every end record in the part of the file where one can be, last one first.
fn find_ends(data: &[u8]) -> Vec<EndRecord<'_>> {
    let from = data.len().saturating_sub(END_LEN + 0xffff);
    let mut out = Vec::new();
    for at in (from..=data.len().saturating_sub(END_LEN)).rev() {
        if data[at..].starts_with(END)
            && let Some(end) = end_record(data, at as u64)
        {
            out.push(end);
        }
    }
    out
}

pub(crate) fn end_record(data: &[u8], offset: u64) -> Option<EndRecord<'_>> {
    let mut r = Reader::new(data);
    r.seek(offset).ok()?;
    if r.take(4).ok()? != END {
        return None;
    }
    r.skip(6).ok()?;
    let entries = r.u16().ok()?;
    let directory_size = r.u32().ok()?;
    let directory_offset = r.u32().ok()?;
    let comment_len = r.u16().ok()?;
    let comment = r.take(r.remaining().min(comment_len.into())).ok()?;
    Some(EndRecord {
        span: Span {
            offset,
            len: r.offset() - offset,
        },
        entries,
        directory_size,
        directory_offset,
        comment_len,
        comment,
        zip64: zip64_end(data, offset),
    })
}

fn zip64_end(data: &[u8], end: u64) -> Option<Zip64End> {
    let locator = end.checked_sub(LOCATOR_LEN)?;
    let mut r = Reader::new(data);
    r.seek(locator).ok()?;
    if r.take(4).ok()? != LOCATOR64 {
        return None;
    }
    r.skip(4).ok()?;
    let declared = r.u64().ok()?;
    // The declared offset is wrong when something was put in front, so look
    // directly before the locator as well.
    let offset = [Some(declared), locator.checked_sub(56)]
        .into_iter()
        .flatten()
        .find(|&o| o.checked_add(56).is_some_and(|e| e <= locator) && has(data, Some(o), END64))?;
    r.seek(offset + 32).ok()?;
    Some(Zip64End {
        span: Span {
            offset,
            len: locator - offset,
        },
        locator: Span {
            offset: locator,
            len: LOCATOR_LEN,
        },
        entries: r.u64().ok()?,
        directory_size: r.u64().ok()?,
        directory_offset: r.u64().ok()?,
    })
}

#[derive(Clone, Copy)]
struct Place {
    start: u64,
    base: i64,
    other: Option<u64>,
}

/// Finds the directory an end record belongs to. Most readers count back from
/// the end record, because the offset is wrong when something was put in front.
fn locate(data: &[u8], end: &EndRecord<'_>) -> Option<Place> {
    let (entries, size, offset) = end.resolved();
    let limit = end.start();
    let empty = entries == 0 && size == 0;
    let ok = |at: u64| at <= limit && (empty || has(data, Some(at), CENTRAL));
    let literal = Some(offset).filter(|&o| ok(o));
    if let Some(start) = limit.checked_sub(size).filter(|&s| ok(s)) {
        let base = if empty {
            0
        } else {
            i64::try_from(i128::from(start) - i128::from(offset)).ok()?
        };
        return Some(Place {
            start,
            base,
            other: literal.filter(|&o| o != start && !empty),
        });
    }
    literal.map(|start| Place {
        start,
        base: 0,
        other: None,
    })
}

/// Replaces saturated values with those of a ZIP64 field, which holds only the
/// saturated ones. False when one is missing.
fn apply_zip64(field: Option<ExtraField<'_>>, values: &mut [&mut u64]) -> bool {
    let mut r = Reader::new(field.map_or(&[], |f| f.data));
    let mut complete = true;
    for value in values.iter_mut().filter(|v| ***v == 0xffff_ffff) {
        match r.u64() {
            Ok(v) => **value = v,
            Err(_) => complete = false,
        }
    }
    complete
}

fn central<'a>(r: &mut Reader<'a>, index: usize) -> Result<(Entry<'a>, bool)> {
    let offset = r.offset();
    r.skip(4)?;
    let made_by = r.u16()?;
    let version_needed = r.u16()?;
    let flags = r.u16()?;
    let method = r.u16()?;
    let dos_time = (r.u16()?, r.u16()?);
    let crc32 = r.u32()?;
    let mut compressed_size = u64::from(r.u32()?);
    let mut size = u64::from(r.u32()?);
    let (name_len, extra_len, comment_len) = (r.u16()?, r.u16()?, r.u16()?);
    // Disk number and internal attributes.
    r.skip(4)?;
    let external_attributes = r.u32()?;
    let mut header_offset = u64::from(r.u32()?);
    let raw_name = r.take(name_len.into())?;
    let extra_at = r.offset();
    let raw_extra = r.take(extra_len.into())?;
    let comment = r.take(comment_len.into())?;
    let complete = apply_zip64(
        ExtraFields::new(raw_extra, extra_at).find(|f| f.id == ZIP64),
        &mut [&mut size, &mut compressed_size, &mut header_offset],
    );
    let (name, name_encoding) = names::decode(raw_name, flags & FLAG_UTF8 != 0);
    let entry = Entry {
        index,
        name,
        raw_name,
        name_encoding,
        made_by,
        version_needed,
        flags,
        method,
        dos_time,
        crc32,
        compressed_size,
        size,
        external_attributes,
        header_offset,
        central: Span {
            offset,
            len: r.offset() - offset,
        },
        local: None,
        data: None,
        descriptor: None,
        raw_extra,
        comment,
    };
    Ok((entry, complete))
}

/// Reads a local header without its ZIP64 field.
pub(crate) fn local_header(data: &[u8], offset: u64) -> Option<LocalHeader<'_>> {
    let mut r = Reader::new(data);
    r.seek(offset).ok()?;
    if r.take(4).ok()? != LOCAL {
        return None;
    }
    let version_needed = r.u16().ok()?;
    let flags = r.u16().ok()?;
    let method = r.u16().ok()?;
    let dos_time = (r.u16().ok()?, r.u16().ok()?);
    let crc32 = r.u32().ok()?;
    let compressed_size = r.u32().ok()?.into();
    let size = r.u32().ok()?.into();
    let name_len = r.u16().ok()?;
    let extra_len = r.u16().ok()?;
    let raw_name = r.take(name_len.into()).ok()?;
    let raw_extra = r.take(extra_len.into()).ok()?;
    Some(LocalHeader {
        span: Span {
            offset,
            len: r.offset() - offset,
        },
        version_needed,
        flags,
        method,
        dos_time,
        crc32,
        compressed_size,
        size,
        raw_name,
        raw_extra,
    })
}

pub(crate) fn resolve_local(mut local: LocalHeader<'_>) -> LocalHeader<'_> {
    if local.size == 0xffff_ffff || local.compressed_size == 0xffff_ffff {
        let field = local.extra().find(|f| f.id == ZIP64);
        // Local fields should hold both sizes even if only one needs it.
        if field.is_some_and(|f| f.data.len() >= 16) {
            let mut both = (0xffff_ffff, 0xffff_ffff);
            apply_zip64(field, &mut [&mut both.0, &mut both.1]);
            if local.size == 0xffff_ffff {
                local.size = both.0;
            }
            if local.compressed_size == 0xffff_ffff {
                local.compressed_size = both.1;
            }
        } else {
            apply_zip64(field, &mut [&mut local.size, &mut local.compressed_size]);
        }
    }
    local
}

/// The four layouts in use are told apart by which one matches the directory.
fn descriptor(data: &[u8], entry: &Entry<'_>, at: u64) -> Option<Descriptor> {
    let matches = |signature: bool, zip64: bool| {
        let mut r = Reader::new(data);
        r.seek(at).ok()?;
        if signature && r.take(4).ok()? != DESCRIPTOR {
            return None;
        }
        let crc = r.u32().ok()?;
        let (packed, size) = if zip64 {
            (r.u64().ok()?, r.u64().ok()?)
        } else {
            (r.u32().ok()?.into(), r.u32().ok()?.into())
        };
        let same = crc == entry.crc32 && packed == entry.compressed_size && size == entry.size;
        same.then(|| Descriptor {
            span: Span {
                offset: at,
                len: r.offset() - at,
            },
            signature,
            zip64,
        })
    };
    let local_flags = entry.local.as_ref().map_or(0, |l| l.flags);
    // Without a flag only a signature shows that this is a descriptor: twelve
    // zero bytes would match an empty entry.
    let announced = (entry.flags | local_flags) & FLAG_DESCRIPTOR != 0;
    matches(true, false)
        .or_else(|| matches(true, true))
        .or_else(|| matches(false, false).filter(|_| announced))
        .or_else(|| matches(false, true).filter(|_| announced))
}
