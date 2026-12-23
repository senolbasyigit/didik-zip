//! Decoding entry names, which ZIP stores as bytes with only a hint of a charset.

use std::borrow::Cow;

/// How the bytes of a name were turned into text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NameEncoding {
    /// Plain ASCII, the same in every reader.
    Ascii,
    /// Marked as UTF-8 by general purpose flag 11.
    Utf8,
    /// Valid UTF-8 without the flag. Readers that follow the specification
    /// show different characters.
    Utf8Unmarked,
    /// Code page 437, the default in the specification.
    Cp437,
}

impl NameEncoding {
    /// A short name for output.
    pub fn label(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Utf8 => "utf-8",
            Self::Utf8Unmarked => "utf-8, not marked",
            Self::Cp437 => "cp437",
        }
    }
}

const CP437: &str = "ÇüéâäàåçêëèïîìÄÅÉæÆôöòûùÿÖÜ¢£¥₧ƒáíóúñÑªº¿⌐¬½¼¡«»░▒▓│┤╡╢╖╕╣║╗╝╜╛┐\
└┴┬├─┼╞╟╚╔╩╦╠═╬╧╨╤╥╙╘╒╓╫╪┘┌█▄▌▐▀αßΓπΣσµτΦΘΩδ∞φε∩≡±≥≤⌠⌡÷≈°∙·√ⁿ²■\u{a0}";

/// Decodes a name. Invalid UTF-8 in a name marked as UTF-8 becomes U+FFFD.
pub fn decode(raw: &[u8], marked_utf8: bool) -> (Cow<'_, str>, NameEncoding) {
    match std::str::from_utf8(raw) {
        Ok(s) if raw.is_ascii() => (s.into(), NameEncoding::Ascii),
        Ok(s) if marked_utf8 => (s.into(), NameEncoding::Utf8),
        Ok(s) => (s.into(), NameEncoding::Utf8Unmarked),
        Err(_) if marked_utf8 => (String::from_utf8_lossy(raw), NameEncoding::Utf8),
        Err(_) => {
            let table: Vec<char> = CP437.chars().collect();
            let text: String = raw
                .iter()
                .map(|&b| match b.checked_sub(0x80) {
                    Some(high) => table[usize::from(high)],
                    None => char::from(b),
                })
                .collect();
            (text.into(), NameEncoding::Cp437)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cp437_covers_the_upper_half() {
        assert_eq!(CP437.chars().count(), 128);
        assert_eq!(
            decode(b"\x87\x81\xff", false).0,
            "Çü\u{a0}".replace('Ç', "ç")
        );
    }

    #[test]
    fn the_flag_decides_only_for_non_ascii() {
        assert_eq!(decode(b"a", true).1, NameEncoding::Ascii);
        assert_eq!(decode("ş".as_bytes(), true).1, NameEncoding::Utf8);
        assert_eq!(decode("ş".as_bytes(), false).1, NameEncoding::Utf8Unmarked);
        assert_eq!(decode(b"a\xff", true).0, "a\u{fffd}");
    }
}
