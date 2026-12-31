//! macOS: rules of Seatbelt, given to the system's `sandbox-exec`, as `openai/codex` and others do it. The
//! rules refuse everything that `macos.sb` and the lines made here do not name.
//!
//! macOS has nothing that holds a group of processes together. So every run gets rules with a mark of its own.
//! A process inherits its rules and can never drop them, whatever session or group it goes to, and the system
//! tells of each process whether its rules allow a thing. That is how all processes of a run are found,
//! counted and ended. A second program of ours, the guard, does this when the helper itself is killed.
#![allow(unsafe_code, reason = "calls to macOS that no safe package offers")]

use std::collections::{HashMap, HashSet};
use std::ffi::{CString, c_char, c_int};
use std::fmt::Write as _;
use std::fs;
use std::io::{self, PipeReader, PipeWriter, Read, Write as _};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::process::{
    Pid, Signal, WaitId, WaitIdOptions, getsid, kill_process, kill_process_group, setsid, waitid,
};

use super::unix::{GATE, for_child, keep_open_files, opened, random, variables, why};
pub use super::unix::{free, ready};
use super::{Asked, Caps, Counted, PARTS, Program};
use crate::words::{Held, Limits};

/// Apple calls `sandbox-exec` deprecated and its language of rules is not documented.
pub const STRENGTH: &str = "separation";
/// What it does not cover, for a person.
pub const NOT_COVERED: &[&str] = &[
    "macOS does not hold the limits of memory and processes itself. They are looked at about a hundred times a second, and a run that uses more is ended; for a moment it can use more.",
    "macOS holds no limit of processors: a run can use all of them, with less right to them than your other programs.",
    "A run can hide a part of what it writes from the count, until only 1 GB is free on the disk; then it is ended.",
    "A run sees the path of its own folder, in which the name of your account may stand.",
    "This place separates a run from your files and the network by a tool that Apple still ships and calls deprecated.",
];

const RULES: &str = include_str!("macos.sb");
/// Between two looks at memory and processes.
const LOOK: Duration = Duration::from_millis(2);
/// Before the rules, since these may only be made smaller: no copy of the memory when a program breaks, and
/// a second, wider wall against a flood of processes, which macOS counts for the whole person.
const LESS: &str = r#"ulimit -c 0; ulimit -u "$1" 2>/dev/null; shift; exec "$@""#;
/// What a run may do with the folders that it only reads, beside reading them. In a folder that it writes no
/// program starts.
const RUNS: &str = "file-map-executable process-exec*";
/// So many processes may the rest of the computer add during a run before that wall stands in the way.
const ROOM: usize = 100;

unsafe extern "C" {
    // In the system's own library. No header names it; Chromium, WebKit and Firefox use it.
    fn sandbox_check(pid: libc::pid_t, operation: *const c_char, kind: c_int, ...) -> c_int;
}

/// Name of the system, its main version and its processor, such as `macos-15-aarch64`.
#[must_use]
pub fn name() -> String {
    let version = told("/usr/bin/sw_vers", &["-productVersion"]);
    let main = version.split('.').next().filter(|v| !v.is_empty());
    // A program for Intel can run on an Apple processor, through Rosetta. That is a system of its own.
    let through = if translated() { "-rosetta" } else { "" };
    format!(
        "macos-{}-{}{through}",
        main.unwrap_or("unknown"),
        std::env::consts::ARCH
    )
}

/// Whether this program is translated for another processor. A Mac that does not know the question does not do it.
fn translated() -> bool {
    let (mut told, mut size): (c_int, _) = (0, size_of::<c_int>());
    // SAFETY: the name ends with a zero, and `told` has the size that is given.
    let asked = unsafe {
        libc::sysctlbyname(
            c"sysctl.proc_translated".as_ptr(),
            (&raw mut told).cast(),
            &raw mut size,
            std::ptr::null_mut(),
            0,
        )
    };
    asked == 0 && told != 0
}

/// Memory of this computer.
#[must_use]
pub fn memory() -> u64 {
    told("/usr/sbin/sysctl", &["-n", "hw.memsize"])
        .parse()
        .unwrap_or(0)
}

fn told(program: &str, args: &[&str]) -> String {
    let said = Command::new(program).args(args).env_clear().output();
    said.map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .unwrap_or_default()
}

/// Bytes of a file that its length does not tell: blocks beyond its end, and what hangs on it by a name, such
/// as the old second part of a file. `None`: it cannot be told.
#[must_use]
pub fn hidden(path: &Path) -> Option<u64> {
    let about = match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Some(0),
        about => about.ok()?,
    };
    let beyond = (about.blocks() * 512).saturating_sub(about.len());
    let file = CString::new(path.as_os_str().as_bytes()).ok()?;
    let how = libc::XATTR_NOFOLLOW | libc::XATTR_SHOWCOMPRESSION;
    // Names of 1 MB together are more than any honest file has.
    let mut names = vec![0u8; 1 << 16];
    // SAFETY: a text that ends with zero, and room as said. Without room the second call tells the size.
    unsafe {
        let mut length =
            libc::listxattr(file.as_ptr(), names.as_mut_ptr().cast(), names.len(), how);
        if length < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ERANGE) {
            names.resize(1 << 20, 0);
            length = libc::listxattr(file.as_ptr(), names.as_mut_ptr().cast(), names.len(), how);
        }
        let Ok(length) = usize::try_from(length) else {
            return match io::Error::last_os_error().raw_os_error() {
                Some(libc::ENOTSUP | libc::ENOENT) => Some(beyond),
                _ => None,
            };
        };
        names[..length]
            .split_inclusive(|byte| *byte == 0)
            .try_fold(beyond, |sum, name| {
                let size = libc::getxattr(
                    file.as_ptr(),
                    name.as_ptr().cast(),
                    std::ptr::null_mut(),
                    0,
                    0,
                    how,
                );
                // It went away while we looked.
                Some(sum.saturating_add(u64::try_from(size).unwrap_or(0)))
            })
    }
}

/// Folders whose programs belong to the system.
#[must_use]
pub fn programs() -> Vec<PathBuf> {
    ["/usr", "/bin"].map(PathBuf::from).into()
}

/// The guard of a killed helper ends its run, so nothing is left.
pub fn clean() {}

/// Waits until the helper is gone, however it went, and then ends what is left of its run. This is a program
/// of its own, outside the rules; the run cannot send it a signal.
#[must_use]
pub fn guard(id: &str) -> bool {
    let Ok(mark) = Mark::new(id) else {
        return false;
    };
    let _ = io::stdin().read_to_end(&mut vec![]);
    mark.end()
}

/// Holds one program, which waits for [`Program::wake`].
///
/// # Errors
/// Something of the place could not be had. Then nothing runs.
pub fn start(asked: &Asked) -> io::Result<Box<dyn Program>> {
    keep_open_files();
    let id = random();
    let mark = Mark::new(&id)?;
    let (rules, given) = rules(asked, &mark)?;
    let guard = alone(Command::new(std::env::current_exe()?).args(["guard", &id]))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;

    let (said, says) = io::pipe()?;
    let (waits, go) = io::pipe()?;
    // These two go to the child, and no other line of ours.
    let (says, waits) = (for_child(says)?, for_child(waits)?);
    let (stdout, out) = io::pipe()?;
    let (stderr, err) = io::pipe()?;
    let home = asked.folder.join("tmp");
    let home = text(&home)?;
    let most = processes_of_this_person() + asked.limits.processes as usize + ROOM;
    let mut command = Command::new("/bin/bash");
    alone(&mut command)
        .args(["-c", LESS, "less", &most.to_string()])
        .args(["/usr/bin/nice", "-n", "5"])
        .args(["/usr/bin/sandbox-exec", "-p", &rules])
        .args(given)
        .args(["/bin/bash", "-c", GATE, "gate"])
        .args([says.as_raw_fd().to_string(), waits.as_raw_fd().to_string()])
        // Its variables come only now: some of them would make the shell of the gate run something else.
        .args(["/usr/bin/env", "-i"])
        .args(variables(
            asked,
            &[
                ("PATH", "/usr/bin:/bin"),
                ("HOME", home),
                ("TMPDIR", home),
                ("TEMP", home),
                ("LANG", "en_US.UTF-8"),
                ("PYTHONDONTWRITEBYTECODE", "1"),
            ],
        )?)
        .arg(asked.program)
        .args(asked.args)
        .env_clear()
        .current_dir(asked.folder)
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err);
    let child = command.spawn()?;
    drop((command, says, waits));
    let mut run = Run {
        child,
        guard,
        mark,
        output: Some((stdout, stderr)),
        go: Some(go),
        limits: asked.limits,
        others: HashSet::new(),
        used: HashMap::new(),
        spent: 0,
        seen: Counted::default(),
        ended: None,
    };
    if !opened(said) {
        let _ = run.stop();
        return Err(why(run.output.take().map(|(_, errors)| errors)));
    }
    // Inside, and waiting. If it cannot be found by its mark, it is dropped here and never ran.
    if !run.mark.on(run.child.id().cast_signed()) {
        return Err(io::Error::other(
            "the program does not stand under the rules of this run",
        ));
    }
    Ok(Box::new(run))
}

/// The same command in a session of its own: no terminal of ours, and a group in which nobody else is.
fn alone(command: &mut Command) -> &mut Command {
    // SAFETY: one call of the system between fork and exec, which takes no memory and no lock.
    unsafe { command.pre_exec(|| setsid().map(|_| ()).map_err(io::Error::from)) }
}

fn text(path: &Path) -> io::Result<&str> {
    path.to_str()
        .ok_or_else(|| io::Error::other("a path is no text"))
}

/// The rules of one run and the values of their parameters. No path stands in the text of the rules.
fn rules(asked: &Asked, mark: &Mark) -> io::Result<(String, Vec<String>)> {
    let mut rules = String::from(RULES);
    let mut given = vec![
        "-D".into(),
        format!("MARK={}", mark.allowed.to_string_lossy()),
    ];
    let mut lines = |path: &Path, what: &str| -> io::Result<()> {
        let name = format!("P{}", given.len() / 2);
        given.extend(["-D".into(), format!("{name}={}", text(path)?)]);
        // Whoever opens a file looks at every folder above it. That shows no other name in them.
        let _ = write!(
            rules,
            "\n(allow file-read-metadata (path-ancestors (param \"{name}\")))\n(allow file-read* {what} (subpath (param \"{name}\")))\n"
        );
        if what.contains("file-write*") {
            // The folder itself stays where it is, and nothing in it gets the rights of another account.
            let _ = write!(
                rules,
                "(deny file-write-unlink (literal (param \"{name}\")))\n(deny file-write-setugid (subpath (param \"{name}\")))\n"
            );
        }
        Ok(())
    };
    for (part, write) in PARTS {
        let path = asked.folder.join(part);
        if path.exists() {
            both(&path, |path| {
                lines(path, if write { "file-write*" } else { RUNS })
            })?;
        }
    }
    for library in asked.libraries {
        if !library.is_absolute() || library.components().count() < 3 {
            return Err(io::Error::other(
                "a folder of libraries is too near to the root",
            ));
        }
        both(library, |path| lines(path, RUNS))?;
    }
    Ok((rules, given))
}

/// Rules are held against the real path; on the way there a link may stand, as `/tmp` is one.
fn both(path: &Path, mut with: impl FnMut(&Path) -> io::Result<()>) -> io::Result<()> {
    let real: PathBuf = fs::canonicalize(path)?;
    with(&real)?;
    if real == path { Ok(()) } else { with(path) }
}

/// The mark of a run: its rules allow the one name and refuse the other. No other rules do both, and a
/// program without rules may do both.
struct Mark {
    allowed: CString,
    refused: CString,
}

impl Mark {
    fn new(id: &str) -> io::Result<Self> {
        Ok(Self {
            allowed: CString::new(format!("ql-place.{id}"))?,
            refused: CString::new(format!("ql-place.{id}.not"))?,
        })
    }

    /// Whether this process stands under the rules of the run.
    fn on(&self, pid: i32) -> bool {
        const GLOBAL_NAME: c_int = 2;
        const NO_REPORT: c_int = 0x4000_0000;
        let ask = |name: &CString| {
            // SAFETY: texts that end with zero, and one more argument, as this kind of question has it.
            unsafe {
                sandbox_check(
                    pid,
                    c"mach-lookup".as_ptr(),
                    GLOBAL_NAME | NO_REPORT,
                    name.as_ptr(),
                )
            }
        };
        ask(&self.allowed) == 0 && ask(&self.refused) == 1
    }

    /// Ends every process of the run. `false`: after five seconds there are still some.
    fn end(&self) -> bool {
        let ours = getsid(None).ok();
        let begun = Instant::now();
        // Whoever stood under other rules once can never come under these, so each is asked only once: a
        // process that always starts the next one and ends is met only by whoever is quicker.
        let mut others = HashSet::new();
        let mut gone = HashSet::new();
        let mut quiet = 0;
        while begun.elapsed() < Duration::from_secs(5) {
            let mut found = false;
            for pid in processes() {
                if others.contains(&pid) {
                    continue;
                }
                if !self.on(pid) {
                    // One that ended before we asked may have been ours, and have started another.
                    if Pid::from_raw(pid).is_some_and(|pid| getsid(Some(pid)).is_ok()) {
                        others.insert(pid);
                    } else {
                        // Only once: a dead one stays in the list until somebody has asked for its end.
                        found |= gone.insert(pid);
                    }
                    continue;
                }
                found = true;
                let Some(pid) = Pid::from_raw(pid) else {
                    continue;
                };
                // The run began in a session of its own, so in its sessions there is nobody else.
                if let (Ok(session), Some(ours)) = (getsid(Some(pid)), ours)
                    && session != ours
                    && let Ok(group) = rustix::process::getpgid(Some(pid))
                {
                    let _ = kill_process_group(group, Signal::KILL);
                }
                let _ = kill_process(pid, Signal::KILL);
            }
            quiet = if found { 0 } else { quiet + 1 };
            if quiet == 2 {
                return true;
            }
            if quiet == 1 {
                others.clear(); // once more from the beginning, for a number that was given anew
            }
            std::thread::sleep(Duration::from_micros(200));
        }
        false
    }
}

/// The numbers of all processes of this computer.
fn processes() -> Vec<i32> {
    let mut all = vec![0i32; 4096];
    loop {
        let bytes = c_int::try_from(size_of_val(&all[..])).unwrap_or(c_int::MAX);
        // SAFETY: room for as many numbers as said.
        let count = unsafe { libc::proc_listallpids(all.as_mut_ptr().cast(), bytes) };
        let count = usize::try_from(count).unwrap_or(0);
        if count < all.len() {
            all.truncate(count);
            all.retain(|pid| *pid > 1);
            return all;
        }
        all.resize(all.len() * 2, 0);
    }
}

fn processes_of_this_person() -> usize {
    const OF_ACCOUNT: u32 = 4; // PROC_UID_ONLY
    let account = rustix::process::getuid().as_raw();
    // SAFETY: without room it only tells how many bytes it would need.
    let bytes = unsafe { libc::proc_listpids(OF_ACCOUNT, account, std::ptr::null_mut(), 0) };
    usize::try_from(bytes).unwrap_or(0) / size_of::<i32>()
}

/// (when it began, time of processors, memory now, most memory at one time) of one process; `None`: it has ended,
/// and its end was asked for.
fn used(pid: i32) -> Option<(u64, u64, u64, u64)> {
    // SAFETY: numbers, and the structure of the version that is asked for.
    unsafe {
        let mut about: libc::rusage_info_v4 = std::mem::zeroed();
        let good = libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V4, (&raw mut about).cast());
        (good == 0).then_some((
            about.ri_proc_start_abstime,
            about.ri_user_time + about.ri_system_time,
            about.ri_phys_footprint,
            about.ri_lifetime_max_phys_footprint,
        ))
    }
}

/// The time that macOS counts in steps of its own clock.
#[allow(deprecated, reason = "else one more package only for this call")]
fn time(steps: u64) -> Duration {
    let mut clock = libc::mach_timebase_info { numer: 0, denom: 0 };
    // SAFETY: room for the answer.
    unsafe {
        libc::mach_timebase_info(&raw mut clock);
    }
    let nanos = u128::from(steps) * u128::from(clock.numer) / u128::from(clock.denom.max(1));
    Duration::from_nanos(u64::try_from(nanos).unwrap_or(u64::MAX))
}

struct Run {
    child: Child,
    guard: Child,
    mark: Mark,
    output: Option<(PipeReader, PipeReader)>,
    /// The other end of the gate.
    go: Option<PipeWriter>,
    limits: Limits,
    /// Processes that do not belong to the run: they never will.
    others: HashSet<i32>,
    /// Time of processors by number and beginning, of those that live.
    used: HashMap<(i32, u64), u64>,
    /// The same of all that have ended.
    spent: u64,
    seen: Counted,
    ended: Option<i32>,
}

impl Run {
    /// Whether the first program is over; its number still belongs to it.
    fn over(&self) -> bool {
        let pid = Pid::from_child(&self.child);
        let how = WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT;
        !matches!(waitid(WaitId::Pid(pid), how), Ok(None))
    }

    /// What the first program had at most in its life, so that none is quicker than the looks.
    fn last(&mut self) {
        if let Some((.., most)) = used(self.child.id().cast_signed()) {
            self.seen.memory_peak = self.seen.memory_peak.max(most);
            self.seen.memory_hit |= most > self.limits.memory_bytes;
        }
    }
}

impl Program for Run {
    fn wake(&mut self) -> io::Result<()> {
        // The first look asks about every process of the computer; the next ones only about new ones.
        self.counted();
        let go = self.go.take();
        go.map_or(Ok(()), |mut go| go.write_all(b"\n"))
    }

    fn output(&mut self) -> Option<(PipeReader, PipeReader)> {
        self.output.take()
    }

    fn wait(&mut self, up_to: Duration) -> io::Result<Option<i32>> {
        let begun = Instant::now();
        loop {
            self.counted();
            if self.seen.memory_hit || self.seen.crowded {
                self.mark.end();
            }
            if self.ended.is_none() && self.over() {
                // Before its end is asked for: after that the system no longer tells what it had.
                self.last();
                self.ended = self
                    .child
                    .try_wait()?
                    .map(|s| s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0)));
            }
            if self.ended.is_some() || begun.elapsed() >= up_to {
                return Ok(self.ended);
            }
            std::thread::sleep(LOOK);
        }
    }

    fn caps(&self) -> Caps {
        Caps {
            memory: Held::Watched,
            processes: Held::Watched,
            cpus: Held::None,
        }
    }

    fn counted(&mut self) -> Counted {
        let all: HashSet<i32> = processes().into_iter().collect();
        // A number that is gone may come again for somebody else.
        self.others.retain(|pid| all.contains(pid));
        let (mut memory, mut alive, mut most) = (0u64, 0, 0);
        let mut now = HashMap::new();
        for pid in all {
            if self.others.contains(&pid) {
                continue;
            }
            if !self.mark.on(pid) {
                self.others.insert(pid);
                continue;
            }
            if let Some((began, steps, bytes, highest)) = used(pid) {
                alive += 1;
                memory = memory.saturating_add(bytes);
                most = most.max(highest);
                now.insert((pid, began), steps);
            }
        }
        let ended = self.used.iter().filter(|(one, _)| !now.contains_key(*one));
        self.spent += ended.map(|(_, steps)| steps).sum::<u64>();
        self.used = now;
        let seen = &mut self.seen;
        seen.cpu = time(self.spent + self.used.values().sum::<u64>());
        // Between two looks one process alone may have had more than all have now.
        let memory = memory.max(most);
        seen.memory_peak = seen.memory_peak.max(memory);
        seen.alive = Some(alive);
        if self.ended.is_none() {
            seen.memory_hit |= memory > self.limits.memory_bytes;
            seen.crowded |= alive > self.limits.processes;
        }
        *seen
    }

    fn stop(&mut self) -> io::Result<()> {
        // It may still wait at the gate, or not even stand under its rules yet.
        self.go = None;
        if self.ended.is_none() {
            let _ = self.child.kill();
        }
        self.mark.end();
        let begun = Instant::now();
        while self.ended.is_none() && begun.elapsed() < Duration::from_secs(5) {
            self.wait(LOOK)?;
        }
        self.counted();
        // The guard looks once more and ends.
        self.guard.stdin = None;
        while self.guard.try_wait()?.is_none() && begun.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(1));
        }
        // Asked once more now that everybody was waited for: one whose use cannot be read is not in the count.
        if self.mark.end() {
            Ok(())
        } else {
            Err(io::Error::other("a process of it did not end"))
        }
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_without_rules_carries_no_mark() -> io::Result<()> {
        let mark = Mark::new("test")?;
        let own = std::process::id().cast_signed();
        assert!(processes().contains(&own));
        assert!(!mark.on(own));
        assert!(used(own).is_some_and(|(_, _, memory, most)| memory > 0 && most >= memory));
        assert!(mark.end(), "nobody carries it");
        Ok(())
    }

    #[test]
    fn a_path_is_a_parameter_and_never_a_rule() -> io::Result<()> {
        let folder = tempfile::tempdir()?;
        let odd = folder.path().join("\") (allow default) (\"");
        fs::create_dir(&odd)?;
        let libraries = [odd];
        let asked = Asked {
            folder: folder.path(),
            program: Path::new("/usr/bin/true"),
            args: &[],
            env: vec![],
            libraries: &libraries,
            limits: Limits {
                wall_ms: 1,
                memory_bytes: 1,
                cpus: 1.0,
                processes: 1,
                disk_bytes: 1,
            },
        };
        let (rules, given) = rules(&asked, &Mark::new("test")?)?;
        assert!(!rules.contains("allow default"));
        assert!(given.iter().any(|word| word.contains("allow default")));
        Ok(())
    }
}
