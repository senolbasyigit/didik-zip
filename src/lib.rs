//! Reads ZIP archives without trusting them.
#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod extra;
pub mod names;

pub use didik_core::Span;
