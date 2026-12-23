//! Reads ZIP archives without trusting them.
//!
//! A ZIP file describes every entry twice, once in front of the data and once
//! in the central directory at the end. Readers pick different copies, so one
//! file can hold different contents for different programs. This crate keeps
//! both copies, and every fact carries the bytes it came from.
//!
//! ```no_run
//! let data = std::fs::read("app.apk").unwrap();
//! let archive = didik_zip::Archive::parse(&data)?;
//! for entry in archive.entries() {
//!     println!("{:#x} {}", entry.central.offset, entry.name);
//! }
//! if let Some(entry) = archive.by_name("classes.dex").next() {
//!     let dex = archive.read(entry, 64 << 20)?;
//!     println!("{} bytes", dex.len());
//! }
//! # Ok::<(), didik_core::Error>(())
//! ```
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod apk;
pub mod archive;
pub mod extra;
pub mod extract;
pub mod findings;
pub mod names;

pub use archive::{
    Archive, Decoded, Descriptor, EndRecord, Entry, LocalHeader, Warning, Zip64End, method_name,
};
pub use didik_core::Span;
pub use findings::{Evidence, Finding, Options, Report, Severity};

#[cfg(doctest)]
#[doc = include_str!("../README.md")]
struct Readme;
