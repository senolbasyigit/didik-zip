//! The signing block Android puts between the entries and the directory.

use didik_core::{Reader, Span};

const MAGIC: &[u8] = b"APK Sig Block 42";

/// An APK signing block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningBlock {
    /// The whole block, including both size fields and the magic.
    pub span: Span,
    /// Identifier and value of every part.
    pub parts: Vec<(u32, Span)>,
    /// False when the parts do not fill the block exactly.
    pub complete: bool,
}

/// Looks for a signing block that ends at `end`.
pub(crate) fn find(data: &[u8], end: u64) -> Option<SigningBlock> {
    let footer = end.checked_sub(24)?;
    let mut r = Reader::new(data);
    r.seek(footer).ok()?;
    let size = r.u64().ok()?;
    if r.take(16).ok()? != MAGIC {
        return None;
    }
    let start = end.checked_sub(size.checked_add(8)?)?;
    r.seek(start).ok()?;
    if start > footer.checked_sub(8)? || r.u64().ok()? != size {
        return None;
    }
    let mut r = r.sub(start + 8, footer - start - 8).ok()?;
    let mut parts = Vec::new();
    while let Some((id, span)) = part(&mut r) {
        parts.push((id, span));
    }
    Some(SigningBlock {
        span: Span {
            offset: start,
            len: end - start,
        },
        parts,
        complete: r.is_empty(),
    })
}

fn part(r: &mut Reader<'_>) -> Option<(u32, Span)> {
    let mut next = r.clone();
    let len = next.u64().ok()?.checked_sub(4)?;
    let id = next.u32().ok()?;
    let span = Span {
        offset: next.offset(),
        len,
    };
    next.skip(len).ok()?;
    *r = next;
    Some((id, span))
}

/// What a part of the block is, when it is a known one.
pub fn part_name(id: u32) -> Option<&'static str> {
    Some(match id {
        0x7109_871a => "signature scheme v2",
        0xf053_68c0 => "signature scheme v3",
        0x1b93_ad61 => "signature scheme v3.1",
        0x4272_6577 => "padding",
        0x6dff_800d => "source stamp",
        0x504b_4453 => "dependency information",
        0x2146_444e => "Play metadata",
        _ => return None,
    })
}
