//! The place itself, one file for each system. What stands below is replaced here and nowhere else.

use std::io;
use std::io::PipeReader;
use std::path::PathBuf;
use std::time::Duration;

use crate::words::{Held, Limits};

#[cfg(windows)]
#[path = "windows.rs"]
mod here;
#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod here;
#[cfg(target_os = "macos")]
#[path = "macos.rs"]
mod here;
#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
#[path = "other.rs"]
mod here;

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod unix;

#[cfg(target_os = "macos")]
pub use here::guard;
pub use here::{NOT_COVERED, STRENGTH, clean, free, hidden, memory, name, programs, ready, start};

/// The parts of a run's folder that its program sees, where they are there, and whether it may write.
/// `log` and `control` are not among them.
pub const PARTS: [(&str, bool); 8] = [
    ("code", false),
    ("own", false),
    ("in", false),
    ("params.json", false),
    ("answer", false),
    ("out", true),
    ("tmp", true),
    ("ask", true),
];

/// What a place is asked to hold.
#[derive(Debug)]
pub struct Asked<'a> {
    /// The folder of the run, with all its parts made.
    pub folder: &'a std::path::Path,
    /// The program.
    pub program: &'a std::path::Path,
    /// Its arguments.
    pub args: &'a [String],
    /// All its variables beside those the place needs.
    pub env: Vec<(String, String)>,
    /// Folders for reading.
    pub libraries: &'a [PathBuf],
    /// The most it may use.
    pub limits: Limits,
}

/// How the caps are held, read back after the start where the system holds them itself.
#[derive(Clone, Copy, Debug, Default)]
pub struct Caps {
    /// Memory.
    pub memory: Held,
    /// Processors.
    pub cpus: Held,
    /// Processes.
    pub processes: Held,
}

/// What the system counts.
#[derive(Clone, Copy, Debug, Default)]
pub struct Counted {
    /// Time of processors.
    pub cpu: Duration,
    /// Most memory at one time.
    pub memory_peak: u64,
    /// Processes alive now. `None`: the place cannot say.
    pub alive: Option<u32>,
    /// The system refused memory or ended a program for it.
    pub memory_hit: bool,
    /// It was ended for too many processes, where the system does not refuse them itself.
    pub crowded: bool,
}

/// A program that is held. Dropping it ends everything it started.
pub trait Program {
    /// Lets it begin. Until then not one step of it has run, and all that holds it has been read back.
    ///
    /// # Errors
    /// The system refused; it never ran.
    fn wake(&mut self) -> io::Result<()>;
    /// Folders beside those of the run that it can write to.
    fn others(&self) -> Vec<PathBuf> {
        vec![]
    }
    /// Its output and its errors, once.
    fn output(&mut self) -> Option<(PipeReader, PipeReader)>;
    /// Waits for the end of the first program, at most so long.
    ///
    /// # Errors
    /// The system cannot be asked.
    fn wait(&mut self, up_to: Duration) -> io::Result<Option<i32>>;
    /// Caps as the system has them.
    fn caps(&self) -> Caps;
    /// What it has used.
    fn counted(&mut self) -> Counted;
    /// Ends everything.
    ///
    /// # Errors
    /// The system refused.
    fn stop(&mut self) -> io::Result<()>;
}
