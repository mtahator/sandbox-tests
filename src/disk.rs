//! How much a run has written. It is watched, not blocked: the overshoot is the speed of writing times the pause.

use std::io;
use std::path::{Path, PathBuf};

use crate::folder::{Kind, walk};
use crate::system::hidden;

/// What a name costs even if nothing is in it: many empty files fill a disk too.
const NAME: u64 = 4096;
/// Most files, folders and other names of a run. A cap of our own.
pub const FILES: usize = 100_000;

/// With less than this free on the disk a run is ended, whatever it was counted for: what hides from the
/// count cannot fill the disk.
pub const FLOOR: u64 = 1 << 30;

/// What was found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Written {
    /// Bytes. `None`: they could not be measured.
    pub bytes: Option<u64>,
    /// Names; counted up to one more than the most.
    pub files: usize,
}

/// What lies below the folders of the run that the program or its output is written to, and below `others`,
/// which need not be there.
#[must_use]
pub fn written(run: &Path, others: &[PathBuf], most: usize) -> Written {
    let (mut sum, mut files, mut seen) = (0u64, 0, true);
    let own = ["out", "tmp", "log", "ask"].map(|part| run.join(part));
    for (root, must) in own
        .iter()
        .map(|p| (p, true))
        .chain(others.iter().map(|p| (p, false)))
    {
        // The real path has no greatest length on Windows.
        let real = std::fs::canonicalize(root).unwrap_or_else(|_| root.clone());
        let whole = walk(root, most + 1 - files, |_, _, path, kind| {
            files += 1;
            seen &= kind != Kind::Unseen;
            let here = real.join(path);
            let bytes = match kind {
                Kind::File(bytes) => bytes,
                // On Windows a file with data can carry the mark of a link.
                Kind::Link => std::fs::symlink_metadata(&here).map_or(0, |about| about.len()),
                _ => 0,
            };
            let more = match kind {
                Kind::File(_) | Kind::Folder | Kind::Link => hidden(&here),
                _ => Some(0),
            };
            seen &= more.is_some();
            let bytes = bytes.saturating_add(more.unwrap_or(0));
            sum = sum.saturating_add(bytes).saturating_add(NAME);
        });
        if files > most {
            break;
        }
        seen &= match whole {
            Ok(whole) => whole,
            Err(e) => !must && e.kind() == io::ErrorKind::NotFound,
        };
    }
    Written {
        bytes: seen.then_some(sum),
        files,
    }
}
