//! The lines between the app and this program: one JSON object each. The app writes [`Do`], this program
//! writes [`Say`]. A line that is not understood ends the run: guessing is worse.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Raised when an old app would misread this program. The app compares it with its own.
pub const VERSION: u32 = 1;

/// What the app asks for.
#[derive(Debug, Deserialize)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum Do {
    /// Start this. The first line, and only once.
    Run(Run),
    /// End it now, with all it started.
    Stop,
    /// The answer to a request of the program, given back as it is.
    Answer {
        /// Number of the request.
        n: u32,
        /// What the program gets to read.
        answer: serde_json::Value,
        /// A fetched file, put beside the answer as `<n>.data`.
        #[serde(default)]
        file: Option<PathBuf>,
    },
}

/// Who wrote the program.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Who {
    /// Nobody has read it. Needs a system on which the attack tests have passed.
    Agent,
    /// Ours, harmless, to try the place. Only a build with the feature `trial` takes it.
    Trial,
}

/// One program and all that it may have. What is not named here does not exist for it.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Run {
    /// [`VERSION`].
    pub version: u32,
    /// Whose code it is.
    pub who: Who,
    /// The folder of this run, with `code`, `in`, `own` and `params.json`, as far as it has them. `out`,
    /// `tmp`, `log`, `ask` and `answer` are made here. `log` is ours; `log/end.json` is the last line once
    /// more, for an app that was started again.
    pub folder: PathBuf,
    /// The program by its full path; it lies in `libraries` or belongs to the system.
    pub program: PathBuf,
    /// Its arguments. The work folder is that of the run, so the code is `code/…`.
    #[serde(default)]
    pub args: Vec<String>,
    /// Variables beside those the place sets. Nothing is inherited.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Folders for reading only, at the same path inside, such as an environment of Python. They belong
    /// to the app. On Windows they are opened once to a mark that all runs carry.
    #[serde(default)]
    pub libraries: Vec<PathBuf>,
    /// The most it may use.
    pub limits: Limits,
}

/// The most a run may use, all its processes together. Every one is needed.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// Time since the start.
    pub wall_ms: u64,
    /// Memory.
    pub memory_bytes: u64,
    /// Processors.
    pub cpus: f64,
    /// Processes at one time.
    pub processes: u32,
    /// Bytes in the folders it may write.
    pub disk_bytes: u64,
}

/// How a limit is held.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Held {
    /// The system does not let it be passed; read back from the system after the start.
    Blocked,
    /// Looked at again and again; some excess is possible.
    Watched,
    /// Not at all.
    #[default]
    None,
}

/// How each limit is held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct HeldLimits {
    /// Time.
    pub wall_ms: Held,
    /// Memory.
    pub memory_bytes: Held,
    /// Processors.
    pub cpus: Held,
    /// Processes.
    pub processes: Held,
    /// Disk.
    pub disk_bytes: Held,
}

/// Whether this computer has a safe place. The answer of `ql-place check`.
#[derive(Clone, Debug, Serialize)]
pub struct Check {
    /// [`VERSION`].
    pub version: u32,
    /// The version of this program.
    pub program: &'static str,
    /// Number of its code, as `proven.json` names it.
    pub code: &'static str,
    /// The system, as `proven.json` names it.
    pub system: String,
    /// The place can be made here. If not, nothing starts.
    pub ready: bool,
    /// Why not, for a person.
    pub why_not: Option<String>,
    /// Memory of the computer.
    pub memory_bytes: u64,
    /// The attack tests have passed on this system with this very code. Until then no code of an agent runs.
    pub proven: bool,
    /// A build for trials. The app must refuse it.
    pub trial: bool,
    /// How the limit of memory is held here.
    pub memory: Held,
    /// How that of processes is held.
    pub processes: Held,
    /// How that of processors is held.
    pub cpus: Held,
    /// `border` or `separation`, in the words of the maker of what stands below.
    pub strength: &'static str,
    /// What a run can reach all the same; to be shown before a start.
    pub not_covered: Vec<&'static str>,
}

/// What this program tells.
#[derive(Debug, Serialize)]
#[serde(tag = "say", rename_all = "snake_case")]
pub enum Say {
    /// The program runs.
    Started {
        /// How each limit is held.
        limits: HeldLimits,
        /// What it can reach all the same.
        not_covered: Vec<&'static str>,
    },
    /// So much was used by now.
    Usage(Usage),
    /// The program asks for something of the internet. Its text is data and may lie.
    Ask {
        /// Number of the request.
        n: u32,
        /// The object as the program wrote it.
        request: serde_json::Value,
    },
    /// The last line. Nothing of the run is left, unless the reason is `place_lost`.
    Ended(End),
}

/// Used so far.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
pub struct Usage {
    /// Time since the start.
    pub wall_ms: u64,
    /// Time of processors.
    pub cpu_ms: u64,
    /// Most memory at one time.
    pub memory_peak_bytes: u64,
    /// Most bytes seen on the disk.
    pub disk_peak_bytes: u64,
}

/// Why a run ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// By itself; `code` says how.
    Exit,
    /// It was stopped.
    Asked,
    /// It passed the limit in `limit`.
    Limit,
    /// It did not start.
    Launch,
    /// The place cannot say whether something of it is left.
    PlaceLost,
}

/// Which limit was passed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LimitName {
    /// Time.
    WallMs,
    /// Memory.
    MemoryBytes,
    /// Disk.
    DiskBytes,
    /// Processes, where they are watched. Where the system refuses the next one, a run goes on.
    Processes,
}

/// The end of a run.
#[derive(Clone, Debug, Serialize)]
pub struct End {
    /// Why.
    pub reason: Reason,
    /// Exit code, when it ended by itself.
    pub code: Option<i32>,
    /// The limit, when it passed one.
    pub limit: Option<LimitName>,
    /// For a person.
    pub message: String,
    /// When the program began, in milliseconds since 1970. None: it never did.
    pub started_ms: Option<i64>,
    /// When all of it was over.
    pub ended_ms: i64,
    /// Used in all.
    pub usage: Usage,
}

impl End {
    /// An end with a reason and nothing more.
    #[must_use]
    pub fn new(reason: Reason, message: impl Into<String>) -> Self {
        Self {
            reason,
            code: None,
            limit: None,
            message: message.into(),
            started_ms: None,
            ended_ms: now_ms(),
            usage: Usage::default(),
        }
    }
}

/// Milliseconds since 1970.
#[must_use]
pub fn now_ms() -> i64 {
    let since = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    since.map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}
