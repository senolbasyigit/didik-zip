//! Extra fields: small tagged records attached to an entry.

use didik_core::{Reader, Span};
use std::fmt;

/// ZIP64 sizes and offset.
pub const ZIP64: u16 = 0x0001;
/// NTFS timestamps.
pub const NTFS: u16 = 0x000a;
/// Unix timestamps in UTC.
pub const TIMES: u16 = 0x5455;
/// A UTF-8 copy of the name.
pub const UNICODE_PATH: u16 = 0x7075;
/// WinZip AES encryption parameters.
pub const AES: u16 = 0x9901;

/// One extra field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExtraField<'a> {
    /// The field's tag.
    pub id: u16,
    /// Where the field is, including its four byte header.
    pub span: Span,
    /// The contents.
    pub data: &'a [u8],
}

impl ExtraField<'_> {
    /// What the tag stands for, when it is a common one.
    pub fn label(&self) -> &'static str {
        match self.id {
            0x0000 => "padding",
            ZIP64 => "zip64",
            NTFS => "ntfs times",
            0x000d => "pkware unix",
            0x0017 => "strong encryption",
            TIMES => "unix times",
            0x5855 => "unix times and owner (old)",
            0x6375 => "unicode comment",
            UNICODE_PATH => "unicode path",
            0x7855 => "unix owner (old)",
            0x7875 => "unix owner",
            AES => "aes encryption",
            0xa220 => "office padding",
            0xcafe => "jar marker",
            0xd935 => "android alignment",
            _ => "unknown",
        }
    }
}

/// Walks extra fields and stops at the first one that does not fit.
#[derive(Debug, Clone)]
pub struct ExtraFields<'a> {
    reader: Reader<'a>,
}

impl<'a> ExtraFields<'a> {
    /// `offset` is the absolute position of `raw`.
    pub fn new(raw: &'a [u8], offset: u64) -> Self {
        Self {
            reader: Reader::new(raw).with_base(offset),
        }
    }
    /// The bytes after the last complete field.
    pub fn rest(&self) -> Span {
        Span {
            offset: self.reader.offset(),
            len: self.reader.remaining() as u64,
        }
    }
}

impl<'a> Iterator for ExtraFields<'a> {
    type Item = ExtraField<'a>;
    fn next(&mut self) -> Option<Self::Item> {
        let mut r = self.reader.clone();
        let offset = r.offset();
        let id = r.u16().ok()?;
        let len = r.u16().ok()?;
        let data = r.take(usize::from(len)).ok()?;
        self.reader = r;
        let span = Span {
            offset,
            len: 4 + u64::from(len),
        };
        Some(ExtraField { id, span, data })
    }
}

/// A calendar time without a time zone of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[allow(missing_docs)]
pub struct DateTime {
    pub year: i64,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
}

impl DateTime {
    /// The two second resolution local time used in headers. `None` when the
    /// fields do not form a date.
    pub fn from_dos(date: u16, time: u16) -> Option<Self> {
        let out = Self {
            year: 1980 + i64::from(date >> 9),
            month: (date >> 5 & 15) as u8,
            day: (date & 31) as u8,
            hour: (time >> 11) as u8,
            minute: (time >> 5 & 63) as u8,
            second: ((time & 31) * 2) as u8,
        };
        let valid = (1..=12).contains(&out.month)
            && out.day >= 1
            && out.hour < 24
            && out.minute < 60
            && out.second < 60;
        valid.then_some(out)
    }
    /// Seconds since 1970 in UTC.
    pub fn from_unix(seconds: i64) -> Self {
        let days = seconds.div_euclid(86400);
        let rest = seconds.rem_euclid(86400);
        // Days are counted from 1 March of year 0, so the leap day comes last.
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        Self {
            year: yoe + era * 400 + i64::from(month <= 2),
            month: month as u8,
            day: (doy - (153 * mp + 2) / 5 + 1) as u8,
            hour: (rest / 3600) as u8,
            minute: (rest / 60 % 60) as u8,
            second: (rest % 60) as u8,
        }
    }
    /// The modification time in UTC from a Unix or NTFS extra field.
    pub fn from_extra(fields: ExtraFields<'_>) -> Option<Self> {
        fields.into_iter().find_map(|field| match field.id {
            TIMES if field.data.first()? & 1 == 1 => {
                let bytes = field.data.get(1..5)?.try_into().ok()?;
                Some(Self::from_unix(i64::from(i32::from_le_bytes(bytes))))
            }
            // Four reserved bytes, then attribute 1 of size 24 holds the times.
            NTFS if field.data.get(4..8)? == [1, 0, 24, 0] => {
                let bytes = field.data.get(8..16)?.try_into().ok()?;
                let ticks = u64::from_le_bytes(bytes);
                Some(Self::from_unix(
                    (ticks / 10_000_000) as i64 - 11_644_473_600,
                ))
            }
            _ => None,
        })
    }
}

impl fmt::Display for DateTime {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
            self.year, self.month, self.day, self.hour, self.minute, self.second
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times() {
        let text = |s| DateTime::from_unix(s).to_string();
        assert_eq!(text(0), "1970-01-01 00:00:00");
        assert_eq!(text(951_782_400), "2000-02-29 00:00:00");
        assert_eq!(text(-1), "1969-12-31 23:59:59");
        assert_eq!(text(1_704_067_199), "2023-12-31 23:59:59");
        assert_eq!(
            DateTime::from_dos(0x5821, 0x6000).unwrap().to_string(),
            "2024-01-01 12:00:00"
        );
        assert_eq!(DateTime::from_dos(0, 0), None);
    }

    #[test]
    fn a_field_that_does_not_fit_is_left_over() {
        let raw = [1, 0, 1, 0, 9, 2, 0, 5, 0, 1];
        let mut fields = ExtraFields::new(&raw, 100);
        let first = fields.next().unwrap();
        assert_eq!((first.id, first.data), (1, &[9u8][..]));
        assert_eq!(
            first.span,
            Span {
                offset: 100,
                len: 5
            }
        );
        assert_eq!(fields.next(), None);
        assert_eq!(
            fields.rest(),
            Span {
                offset: 105,
                len: 5
            }
        );
    }
}
