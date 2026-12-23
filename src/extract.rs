//! Unpacking into a directory without leaving it.

use crate::archive::{Archive, Entry};
use didik_core::path;
use std::fs::{self, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::path::{Path, PathBuf};

/// What happened to one entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// A file with this many bytes was written.
    Written(PathBuf, u64),
    /// The directory exists now.
    Directory(PathBuf),
    /// Nothing was written, for this reason.
    Skipped(String),
}

/// Unpacks every entry it can below `target` and says what it did with each.
///
/// Existing files are never replaced, nothing is written through a symbolic
/// link or junction below `target`, links in the archive are not created, and
/// at most `max_total` bytes are written. Contents are written only after
/// their size and CRC were checked. File modes and times are not restored.
///
/// The check for links and the write are separate steps: `target` must not be
/// a place where someone else can create links at the same time.
///
/// Fails only when `target` itself cannot be used.
pub fn extract(archive: &Archive<'_>, target: &Path, max_total: u64) -> io::Result<Vec<Outcome>> {
    fs::create_dir_all(target)?;
    let mut left = max_total;
    // Overlapping entries could otherwise make this unpack one stretch of the
    // file over and over.
    let mut input = archive.file().len() as u64;
    let outcomes = archive.entries().iter().map(|entry| {
        if entry.compressed_size > input {
            return Outcome::Skipped("entries overlap, more data than the file has".into());
        }
        if entry.size > left {
            return Outcome::Skipped(format!(
                "{} bytes, over the limit of {max_total} in total",
                entry.size
            ));
        }
        input -= entry.compressed_size;
        match one(archive, entry, target) {
            Ok(done) => {
                if let Outcome::Written(_, size) = &done {
                    left -= size;
                }
                done
            }
            Err(reason) => Outcome::Skipped(reason),
        }
    });
    Ok(outcomes.collect())
}

fn one(archive: &Archive<'_>, entry: &Entry<'_>, target: &Path) -> Result<Outcome, String> {
    if entry.is_symlink() {
        return Err("symbolic link, not created".into());
    }
    let relative = path::relative(&entry.name).map_err(|e| e.what)?;
    if entry.is_dir() {
        make_dirs(target, &relative)?;
        return Ok(Outcome::Directory(relative));
    }
    let max = usize::try_from(entry.size).map_err(|_| "too large for this machine")?;
    let data = archive.read(entry, max).map_err(|e| e.to_string())?;
    if let Some(parent) = relative.parent() {
        make_dirs(target, parent)?;
    }
    // `create_new` refuses existing files and does not follow a link there.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(target.join(&relative))
        .map_err(|e| match e.kind() {
            ErrorKind::AlreadyExists => "exists already, not replaced".into(),
            _ => e.to_string(),
        })?;
    file.write_all(&data).map_err(|e| e.to_string())?;
    Ok(Outcome::Written(relative, data.len() as u64))
}

/// Creates directories one by one, so that each can be checked.
fn make_dirs(target: &Path, relative: &Path) -> Result<(), String> {
    let mut path = target.to_owned();
    for part in relative {
        path.push(part);
        match fs::create_dir(&path) {
            Ok(()) => continue,
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e.to_string()),
        }
        // Junctions on Windows count as links here.
        let found = fs::symlink_metadata(&path).map_err(|e| e.to_string())?;
        if !found.is_dir() {
            return Err(format!(
                "{} is a link or a file, not a directory",
                path.display()
            ));
        }
    }
    Ok(())
}
