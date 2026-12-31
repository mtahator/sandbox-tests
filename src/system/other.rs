//! Systems without a place. Nothing runs.

use std::io;
use std::path::Path;

use super::{Asked, Caps, Program};

/// Nothing is promised.
pub const STRENGTH: &str = "none";
/// Nothing runs, so nothing is reached.
pub const NOT_COVERED: &[&str] = &[];

/// Name of this system.
#[must_use]
pub fn name() -> String {
    std::env::consts::OS.into()
}

/// Never.
///
/// # Errors
/// Always.
pub fn ready() -> io::Result<Caps> {
    Err(io::Error::other(
        "There is no safe place for this system yet.",
    ))
}

/// Never.
///
/// # Errors
/// Always.
pub fn start(_: &Asked) -> io::Result<Box<dyn Program>> {
    ready()?;
    Err(io::ErrorKind::Unsupported.into())
}

/// Never asked: nothing runs here.
///
/// # Errors
/// Always.
pub fn free(_: &Path) -> io::Result<u64> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Never asked: nothing runs here.
#[must_use]
pub fn hidden(_: &Path) -> Option<u64> {
    Some(0)
}

/// None.
#[must_use]
pub fn programs() -> Vec<std::path::PathBuf> {
    vec![]
}

/// Nothing was made, so nothing is left.
pub fn clean() {}

/// Memory of this computer: not asked for, since nothing runs here.
#[must_use]
pub fn memory() -> u64 {
    0
}
