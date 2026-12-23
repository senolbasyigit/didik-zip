//! Writes ZIP files byte by byte, including wrong ones.
#![allow(dead_code)]

use didik_core::hash::crc32;

#[derive(Clone)]
pub struct Head {
    pub name: Vec<u8>,
    pub flags: u16,
    pub method: u16,
    pub crc: u32,
    pub packed: u32,
    pub size: u32,
    pub extra: Vec<u8>,
}

#[derive(Clone)]
pub struct File {
    /// Bytes in front of the local header that belong to no entry.
    pub before: Vec<u8>,
    pub local: Head,
    pub central: Head,
    pub data: Vec<u8>,
    pub descriptor: Vec<u8>,
    pub made_by: u16,
    pub attributes: u32,
    /// Offset of the local header in the directory, if not the real one.
    pub offset: Option<u32>,
    /// False leaves the entry out of the directory.
    pub listed: bool,
}

impl File {
    pub fn stored(name: impl AsRef<[u8]>, contents: &[u8]) -> Self {
        Self::packed(name, 0, contents.to_vec(), contents)
    }
    /// Deflate with stored blocks only.
    pub fn deflated(name: impl AsRef<[u8]>, contents: &[u8]) -> Self {
        let len = u16::try_from(contents.len()).unwrap();
        let mut data = vec![1];
        data.extend(len.to_le_bytes());
        data.extend((!len).to_le_bytes());
        data.extend(contents);
        Self::packed(name, 8, data, contents)
    }
    pub fn packed(name: impl AsRef<[u8]>, method: u16, data: Vec<u8>, contents: &[u8]) -> Self {
        let head = Head {
            name: name.as_ref().to_vec(),
            flags: 0,
            method,
            crc: crc32(contents),
            packed: data.len() as u32,
            size: contents.len() as u32,
            extra: Vec::new(),
        };
        Self {
            before: Vec::new(),
            local: head.clone(),
            central: head,
            data,
            descriptor: Vec::new(),
            made_by: 3 << 8 | 20,
            attributes: 0o100_644 << 16,
            offset: None,
            listed: true,
        }
    }
    pub fn both(mut self, change: impl Fn(&mut Head)) -> Self {
        change(&mut self.local);
        change(&mut self.central);
        self
    }
    pub fn local(mut self, change: impl Fn(&mut Head)) -> Self {
        change(&mut self.local);
        self
    }
    pub fn central(mut self, change: impl Fn(&mut Head)) -> Self {
        change(&mut self.central);
        self
    }
    /// Moves sizes and CRC behind the data.
    pub fn streamed(self, signature: bool) -> Self {
        let mut out = self.both(|h| h.flags |= 8).local(|h| {
            h.crc = 0;
            h.packed = 0;
            h.size = 0;
        });
        if signature {
            out.descriptor.extend(b"PK\x07\x08");
        }
        for v in [out.central.crc, out.central.packed, out.central.size] {
            out.descriptor.extend(v.to_le_bytes());
        }
        out
    }
}

#[derive(Clone, Default)]
pub struct Zip {
    pub files: Vec<File>,
    /// Bytes between the last entry and the directory.
    pub before_directory: Vec<u8>,
    /// Bytes between the directory and the end record.
    pub before_end: Vec<u8>,
    pub comment: Vec<u8>,
    pub zip64: bool,
    /// Added to the announced number of entries.
    pub count_off_by: u16,
}

impl Zip {
    pub fn new(files: impl IntoIterator<Item = File>) -> Self {
        Self {
            files: files.into_iter().collect(),
            ..Self::default()
        }
    }

    pub fn build(&self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut directory = Vec::new();
        let mut count = 0u16;
        for f in &self.files {
            out.extend(&f.before);
            let at = out.len() as u32;
            out.extend(b"PK\x03\x04\x14\0");
            head(&mut out, &f.local);
            out.extend((f.local.name.len() as u16).to_le_bytes());
            out.extend((f.local.extra.len() as u16).to_le_bytes());
            out.extend(&f.local.name);
            out.extend(&f.local.extra);
            out.extend(&f.data);
            out.extend(&f.descriptor);
            if !f.listed {
                continue;
            }
            count += 1;
            directory.extend(b"PK\x01\x02");
            directory.extend(f.made_by.to_le_bytes());
            directory.extend(b"\x14\0");
            head(&mut directory, &f.central);
            directory.extend((f.central.name.len() as u16).to_le_bytes());
            directory.extend((f.central.extra.len() as u16).to_le_bytes());
            directory.extend([0; 6]);
            directory.extend(f.attributes.to_le_bytes());
            directory.extend(f.offset.unwrap_or(at).to_le_bytes());
            directory.extend(&f.central.name);
            directory.extend(&f.central.extra);
        }
        out.extend(&self.before_directory);
        let start = out.len();
        out.extend(&directory);
        out.extend(&self.before_end);
        let count = count.wrapping_add(self.count_off_by);
        if self.zip64 {
            let at = out.len() as u64;
            out.extend(b"PK\x06\x06");
            out.extend(44u64.to_le_bytes());
            out.extend([45, 0, 45, 0]);
            out.extend([0; 8]);
            out.extend(u64::from(count).to_le_bytes());
            out.extend(u64::from(count).to_le_bytes());
            out.extend((directory.len() as u64).to_le_bytes());
            out.extend((start as u64).to_le_bytes());
            out.extend(b"PK\x06\x07\0\0\0\0");
            out.extend(at.to_le_bytes());
            out.extend(1u32.to_le_bytes());
            out.extend(b"PK\x05\x06\0\0\0\0");
            out.extend([0xff; 12]);
        } else {
            out.extend(b"PK\x05\x06\0\0\0\0");
            out.extend(count.to_le_bytes());
            out.extend(count.to_le_bytes());
            out.extend((directory.len() as u32).to_le_bytes());
            out.extend((start as u32).to_le_bytes());
        }
        out.extend((self.comment.len() as u16).to_le_bytes());
        out.extend(&self.comment);
        out
    }
}

fn head(out: &mut Vec<u8>, h: &Head) {
    out.extend(h.flags.to_le_bytes());
    out.extend(h.method.to_le_bytes());
    out.extend(b"\0\x60\x21\x58");
    for v in [h.crc, h.packed, h.size] {
        out.extend(v.to_le_bytes());
    }
}

pub fn field(id: u16, data: &[u8]) -> Vec<u8> {
    let mut out = id.to_le_bytes().to_vec();
    out.extend((data.len() as u16).to_le_bytes());
    out.extend(data);
    out
}
