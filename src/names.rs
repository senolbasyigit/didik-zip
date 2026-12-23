//! Decoding entry names, which ZIP stores as bytes with only a hint of a charset.

use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::OnceLock;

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

/// Combining marks, each with pairs of a letter and its composed form. Covers
/// Latin, Greek and Cyrillic up to U+052F.
#[rustfmt::skip]
const COMPOSED: &[(char, &str)] = &[
    ('\u{300}', "AÀEÈIÌOÒUÙaàeèiìoòuùÜǛüǜNǸnǹЕЀИЍеѐиѝ"),
    ('\u{301}', "AÁEÉIÍOÓUÚYÝaáeéiíoóuúyýCĆcćLĹlĺNŃnńRŔrŕSŚsśZŹzźÜǗüǘGǴgǵÅǺåǻÆǼæǽØǾøǿ̈̈́¨΅ΑΆΕΈΗΉΙΊΟΌΥΎΩΏϊΐαάεέηήιίϋΰοόυύωώϒϓГЃКЌгѓкќ"),
    ('\u{302}', "AÂEÊIÎOÔUÛaâeêiîoôuûCĈcĉGĜgĝHĤhĥJĴjĵSŜsŝWŴwŵYŶyŷ"),
    ('\u{303}', "AÃNÑOÕaãnñoõIĨiĩUŨuũ"),
    ('\u{304}', "AĀaāEĒeēIĪiīOŌoōUŪuūÜǕüǖÄǞäǟȦǠȧǡÆǢæǣǪǬǫǭÖȪöȫÕȬõȭȮȰȯȱYȲyȳИӢиӣУӮуӯ"),
    ('\u{306}', "AĂaăEĔeĕGĞgğIĬiĭOŎoŏUŬuŭУЎИЙийуўЖӁжӂАӐаӑЕӖеӗ"),
    ('\u{307}', "CĊcċEĖeėGĠgġIİZŻzżAȦaȧOȮoȯ"),
    ('\u{308}', "AÄEËIÏOÖUÜaäeëiïoöuüyÿYŸΙΪΥΫιϊυϋϒϔЕЁІЇеёіїАӒаӓӘӚәӛЖӜжӝЗӞзӟИӤиӥОӦоӧӨӪөӫЭӬэӭУӰуӱЧӴчӵЫӸыӹ"),
    ('\u{30a}', "AÅaåUŮuů"),
    ('\u{30b}', "OŐoőUŰuűУӲуӳ"),
    ('\u{30c}', "CČcčDĎdďEĚeěLĽlľNŇnňRŘrřSŠsšTŤtťZŽzžAǍaǎIǏiǐOǑoǒUǓuǔÜǙüǚGǦgǧKǨkǩƷǮʒǯjǰHȞhȟ"),
    ('\u{30f}', "AȀaȁEȄeȅIȈiȉOȌoȍRȐrȑUȔuȕѴѶѵѷ"),
    ('\u{311}', "AȂaȃEȆeȇIȊiȋOȎoȏRȒrȓUȖuȗ"),
    ('\u{31b}', "OƠoơUƯuư"),
    ('\u{326}', "SȘsșTȚtț"),
    ('\u{327}', "CÇcçGĢgģKĶkķLĻlļNŅnņRŖrŗSŞsşTŢtţEȨeȩ"),
    ('\u{328}', "AĄaąEĘeęIĮiįUŲuųOǪoǫ"),
];

fn push_decomposed(out: &mut String, c: char) {
    static TABLE: OnceLock<HashMap<char, (char, char)>> = OnceLock::new();
    let table = TABLE.get_or_init(|| {
        let mut table = HashMap::new();
        for &(mark, pairs) in COMPOSED {
            let mut chars = pairs.chars();
            while let (Some(letter), Some(composed)) = (chars.next(), chars.next()) {
                table.insert(composed, (letter, mark));
            }
        }
        table
    });
    let (mut c, mut marks) = (c, Vec::new());
    while let Some(&(letter, mark)) = table.get(&c) {
        marks.push(mark);
        c = letter;
    }
    out.push(c);
    out.extend(marks.iter().rev());
}

/// The parts of a path that name something: no empty parts and no `.`.
/// Backslashes count as separators, as they do on Windows.
pub fn parts(name: &str) -> impl Iterator<Item = &str> {
    name.split(['/', '\\'])
        .filter(|part| !part.is_empty() && *part != ".")
}

/// The same for all names that are one file on a file system that ignores
/// case, trailing dots and spaces, and Unicode normalisation.
pub fn collision_key(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for part in parts(name) {
        if !out.is_empty() {
            out.push('/');
        }
        for c in part.trim_end_matches(['.', ' ']).chars() {
            if c.is_ascii() {
                out.push(c.to_ascii_lowercase());
            } else {
                c.to_lowercase().for_each(|c| push_decomposed(&mut out, c));
            }
        }
    }
    out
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

    #[test]
    fn collisions() {
        let same = |a, b| collision_key(a) == collision_key(b);
        assert!(same("Dir/A.TXT", "dir\\a.txt"));
        assert!(same("a/./b", "a//b"));
        assert!(same("a.txt. ", "a.txt"));
        assert!(same("\u{15f}", "s\u{327}"));
        assert!(same("\u{1d6}", "u\u{308}\u{304}"));
        assert!(!same("a/b", "ab"));
        assert!(!same("s", "\u{15f}"));
    }
}
