//! Linux: the system's Bubblewrap in a scope of the person's service manager, with a filter for system
//! calls. An empty root in which only named folders stand, and no network.
//!
//! A gate stands before the program: while it is shut, the limits are read back from the kernel, and only
//! then the program begins.

use std::fmt::Write as _;
use std::fs;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, PipeReader, PipeWriter, Read, Write as _};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use super::{Asked, Caps, Counted, PARTS, Program};
use crate::words::{Held, Limits};

/// Its makers do not call it a border.
pub const STRENGTH: &str = "separation";
/// What it does not cover, for a person.
pub const NOT_COVERED: &[&str] = &[
    "A run can hide a part of what it writes from the count, until only 1 GB is free on the disk; then it is ended.",
    "This place separates a run from your files and the network, but its makers do not call it a security border.",
];

/// A package may bring one of its own, whose path is then fixed when this is built; else it is the system's.
const BWRAP: [Option<&str>; 2] = [option_env!("QL_PLACE_BWRAP"), Some("/usr/bin/bwrap")];
/// The program waits here until we have read back what holds it. If we end before, it reads the end of the
/// line and ends too. Bubblewrap ties its life to ours only after it has begun, hence the first word.
const GATE: &str =
    r#"echo >&"$1"; read -r -u "$2" || exit 97; eval "exec $1>&- $2<&-"; shift 2; exec "$@""#;

/// Name of the system and its release, such as `ubuntu-24.04-x86_64`.
#[must_use]
pub fn name() -> String {
    let text = fs::read_to_string("/etc/os-release").unwrap_or_default();
    let of = |key: &str| {
        text.lines()
            .find_map(|l| l.strip_prefix(key))
            .map_or("unknown", |v| v.trim_matches('"'))
    };
    format!(
        "{}-{}-{}",
        of("ID="),
        of("VERSION_ID="),
        std::env::consts::ARCH
    )
}

/// Memory of this computer.
#[must_use]
pub fn memory() -> u64 {
    let text = fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let all = text.lines().find_map(|l| l.strip_prefix("MemTotal:"));
    let kilo = all.and_then(|v| v.trim().trim_end_matches(" kB").parse::<u64>().ok());
    kilo.unwrap_or(0) * 1024
}

/// Tries the whole way with `true`, a harmless program of the system.
///
/// # Errors
/// What could not be had, for a person.
pub fn ready() -> io::Result<Caps> {
    let folder = std::env::temp_dir().join(format!("ql-place-check-{}", random()));
    fs::create_dir(&folder)?;
    let tried = (|| {
        for part in ["out", "tmp"] {
            fs::create_dir(folder.join(part))?;
        }
        let mut program = start(&Asked {
            folder: &folder,
            program: Path::new("/usr/bin/true"),
            args: &[],
            env: vec![],
            libraries: &[],
            limits: Limits {
                wall_ms: 10_000,
                memory_bytes: 256 << 20,
                cpus: 1.0,
                processes: 32,
                disk_bytes: 1 << 20,
            },
        })?;
        let caps = program.caps();
        program.wake()?;
        match program.wait(Duration::from_secs(10))? {
            Some(0) => program.stop().map(|()| caps),
            end => Err(io::Error::other(format!(
                "a harmless program ended with {end:?} and not with 0"
            ))),
        }
    })();
    let _ = fs::remove_dir_all(&folder);
    tried
}

/// Bytes that are free on the disk of this folder.
///
/// # Errors
/// The system cannot say.
pub fn free(folder: &Path) -> io::Result<u64> {
    let disk = rustix::fs::statvfs(folder)?;
    Ok(disk.f_bavail.saturating_mul(disk.f_frsize))
}

/// Bytes of a file that its length does not tell: none here.
#[must_use]
pub fn hidden(_: &Path) -> u64 {
    0
}

/// Everything of a run ends with its helper, and the scope with the last process: nothing is left.
pub fn clean() {}

fn bubblewrap() -> io::Result<&'static str> {
    BWRAP
        .into_iter()
        .flatten()
        .find(|path| {
            // One that others may change is not ours to trust.
            fs::metadata(path).is_ok_and(|m| m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0)
        })
        .ok_or_else(|| io::Error::other("Bubblewrap is not installed (package `bubblewrap`)"))
}

fn version(of: &str) -> (u32, u32) {
    let told = Command::new(of).arg("--version").env_clear().output();
    let text = told
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default();
    let mut numbers = text
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|n| n.parse().ok());
    (numbers.next().unwrap_or(0), numbers.next().unwrap_or(0))
}

/// Holds one program, which waits for [`Program::wake`].
///
/// # Errors
/// Something of the place could not be had. Then nothing runs.
pub fn start(asked: &Asked) -> io::Result<Box<dyn Program>> {
    super::unix::keep_open_files();
    let rules = filter()?;
    let bwrap = bubblewrap()?;
    let control = asked.folder.join("control");
    fs::create_dir_all(&control)?;
    let (filter_file, words_file) = (control.join("filter"), control.join("arguments"));
    fs::write(&filter_file, rules)?;
    fs::write(&words_file, words(asked, version(bwrap))?)?;

    let (said, says) = io::pipe()?;
    let (waits, go) = io::pipe()?;
    // These two go to the child, and no other line of ours.
    let (says, waits) = (for_child(says)?, for_child(waits)?);
    let (stdout, out) = io::pipe()?;
    let (stderr, err) = io::pipe()?;
    let scope = format!("ql-place-{}.scope", random());
    let limits = &asked.limits;
    let mut command = Command::new("/usr/bin/systemd-run");
    command
        .args([
            "--user",
            "--scope",
            "--quiet",
            "--collect",
            &format!("--unit={scope}"),
        ])
        .args(["-p", "MemorySwapMax=0"])
        // With it the scope stays when a program got no memory, so that this can still be read. Older ones
        // refuse the word for a scope, and there the scope stays anyway.
        .args(if version("/usr/bin/systemctl").0 >= 253 {
            &["-p", "OOMPolicy=continue"][..]
        } else {
            &[]
        })
        .args(["-p", &format!("MemoryMax={}", limits.memory_bytes)])
        .args(["-p", &format!("TasksMax={}", limits.processes)])
        .args(["-p", &format!("CPUQuota={}%", percent(limits.cpus))])
        // The shell opens both files and becomes Bubblewrap, which so starts with no variable of ours and
        // with no argument that names a folder outside. Every program inside can read both of process 1.
        .args(["/usr/bin/env", "-i", "/bin/sh", "-c"])
        .arg(r#"exec 9<"$1" 8<"$2"; shift 2; exec "$@""#)
        .arg("place")
        .args([&filter_file, &words_file])
        .args([bwrap, "--args", "8", "--", "/bin/bash", "-c", GATE, "gate"])
        .args([says.as_raw_fd().to_string(), waits.as_raw_fd().to_string()])
        // Its variables come only now: some of them would make the shell of the gate run something else.
        .args(["/usr/bin/env", "-i"])
        .args(variables(asked)?)
        .arg(asked.program)
        .args(asked.args)
        .stdin(Stdio::null())
        .stdout(out)
        .stderr(err);
    let child = command.spawn()?;
    drop((command, says, waits));
    let mut run = Run {
        child,
        scope,
        group: None,
        output: Some((stdout, stderr)),
        seen: Counted::default(),
        go: Some(go),
        limits: *limits,
        ended: None,
    };
    if !opened(said) {
        return Err(run.why());
    }
    // Inside, and waiting. If anything is not as asked, it is dropped here and never ran.
    let caps = run.caps();
    if [caps.memory, caps.processes] != [Held::Blocked; 2] {
        return Err(io::Error::other(
            "this system does not hold a limit of memory and processes for a person's programs",
        ));
    }
    Ok(Box::new(run))
}

/// All variables of the program, as `env` takes them.
fn variables(asked: &Asked) -> io::Result<Vec<String>> {
    if asked.program.to_string_lossy().contains('=') {
        return Err(io::Error::other("the path of the program holds a `=`"));
    }
    let own = [
        ("PATH", "/usr/bin"),
        ("HOME", "/w/tmp"),
        ("TMPDIR", "/w/tmp"),
        ("TEMP", "/w/tmp"),
        ("LANG", "C.UTF-8"),
        ("PYTHONDONTWRITEBYTECODE", "1"),
    ];
    let given = |name: &str| asked.env.iter().any(|(own, _)| own == name);
    Ok(own
        .into_iter()
        .filter(|(name, _)| !given(name))
        .map(|(name, value)| format!("{name}={value}"))
        .chain(
            asked
                .env
                .iter()
                .map(|(name, value)| format!("{name}={value}")),
        )
        .collect())
}

/// Whether the gate spoke within ten seconds.
fn opened(mut said: PipeReader) -> bool {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(matches!(said.read(&mut [0]), Ok(1)));
    });
    rx.recv_timeout(Duration::from_secs(10)) == Ok(true)
}

/// The same line under a number of 20 or more, open to the child: 8 and 9 are taken below.
fn for_child(line: impl AsFd) -> io::Result<OwnedFd> {
    let line = rustix::io::fcntl_dupfd_cloexec(line, 20)?;
    rustix::io::fcntl_setfd(&line, rustix::io::FdFlags::empty())?;
    Ok(line)
}

/// What Bubblewrap reads from a file, each word ended with zero.
fn words(asked: &Asked, version: (u32, u32)) -> io::Result<Vec<u8>> {
    let mut all: Vec<String> = [
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--unshare-uts",
        "--unshare-cgroup",
        "--unshare-net",
        "--new-session",
        "--die-with-parent",
        "--clearenv",
        "--cap-drop",
        "ALL",
    ]
    .map(String::from)
    .into();
    if version >= (0, 8) {
        all.push("--disable-userns".into()); // older ones do not know it; the filter refuses it too
    }
    all.extend(
        [
            "--ro-bind",
            "/usr",
            "/usr",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
        ]
        .map(String::from),
    );
    for name in ["lib", "lib64", "bin", "sbin"] {
        all.extend([
            "--symlink".into(),
            format!("usr/{name}"),
            format!("/{name}"),
        ]);
    }
    let text = |path: &Path| {
        path.to_str()
            .map(str::to_owned)
            .ok_or_else(|| io::Error::other("a path is no text"))
    };
    for (part, write) in PARTS {
        let path = asked.folder.join(part);
        if path.exists() {
            let how = if write { "--bind" } else { "--ro-bind" };
            all.extend([how.into(), text(&path)?, format!("/w/{part}")]);
        }
    }
    for library in asked.libraries {
        // A home folder or the root would show the person's files under the name of a library.
        if !library.is_absolute() || library.components().count() < 3 {
            return Err(io::Error::other(
                "a folder of libraries is too near to the root",
            ));
        }
        let path = text(library)?;
        all.extend(["--ro-bind".into(), path.clone(), path]);
    }
    all.extend(["--remount-ro", "/", "--chdir", "/w", "--seccomp", "9"].map(String::from));
    if all.iter().any(|word| word.contains('\0')) {
        return Err(io::Error::other("a word holds a zero"));
    }
    Ok(all.iter().flat_map(|w| w.bytes().chain([0])).collect())
}

struct Run {
    child: Child,
    scope: String,
    group: Option<PathBuf>,
    output: Option<(PipeReader, PipeReader)>,
    /// The counters vanish with the last process, so the last look is kept.
    seen: Counted,
    /// The other end of the gate.
    go: Option<PipeWriter>,
    limits: Limits,
    ended: Option<i32>,
}

impl Run {
    /// The folder of the kernel's counters for our scope, and of no other group.
    fn group(&self) -> Option<PathBuf> {
        if self.group.is_some() {
            return self.group.clone();
        }
        let text = fs::read_to_string(format!("/proc/{}/cgroup", self.child.id())).ok()?;
        let path = text.trim().strip_prefix("0::/")?;
        path.ends_with(&self.scope)
            .then(|| Path::new("/sys/fs/cgroup").join(path))
    }

    fn told(&self, file: &str) -> Option<String> {
        fs::read_to_string(self.group()?.join(file)).ok()
    }

    fn number(&self, file: &str, key: Option<&str>) -> Option<u64> {
        let text = self.told(file)?;
        match key {
            None => text.trim().parse().ok(),
            Some(key) => text.lines().find_map(|line| {
                let (name, value) = line.split_once(' ')?;
                (name == key).then(|| value.parse().ok())?
            }),
        }
    }

    /// Why the place did not open, in the words of the system.
    fn why(&mut self) -> io::Error {
        let _ = self.stop();
        let mut text = String::new();
        if let Some((_, errors)) = self.output.take() {
            let _ = errors.take(2000).read_to_string(&mut text);
        }
        let text = text.trim();
        let mut why = String::from("this system did not open the place");
        if !text.is_empty() {
            let _ = write!(why, ": {text}");
        }
        io::Error::other(why)
    }
}

impl Program for Run {
    fn wake(&mut self) -> io::Result<()> {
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
            if self.ended.is_none() {
                self.ended = self
                    .child
                    .try_wait()?
                    .map(|s| s.code().unwrap_or_else(|| 128 + s.signal().unwrap_or(0)));
            }
            if self.ended.is_some() || begun.elapsed() >= up_to {
                return Ok(self.ended);
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    fn caps(&self) -> Caps {
        let held = |yes| if yes { Held::Blocked } else { Held::None };
        // The kernel rounds down to whole pages, of at most 64 KiB.
        let most = self.limits.memory_bytes;
        let memory = self.number("memory.max", None);
        let memory = memory.is_some_and(|n| n <= most && most - n < 64 << 10);
        // Without the file there is no count of swap; that is fine only where there is no swap.
        let swap = self
            .number("memory.swap.max", None)
            .map_or_else(no_swap, |n| n == 0);
        let quota = format!("{} 100000", percent(self.limits.cpus) * 1000);
        Caps {
            memory: held(memory && swap),
            processes: held(self.number("pids.max", None) == Some(self.limits.processes.into())),
            cpus: held(self.told("cpu.max").is_some_and(|t| t.trim() == quota)),
        }
    }

    fn counted(&mut self) -> Counted {
        self.group = self.group();
        let cpu = self
            .number("cpu.stat", Some("usage_usec"))
            .map(Duration::from_micros);
        self.seen.cpu = self.seen.cpu.max(cpu.unwrap_or_default());
        let peak = self
            .number("memory.peak", None)
            .or_else(|| self.number("memory.current", None));
        self.seen.memory_peak = self.seen.memory_peak.max(peak.unwrap_or(0));
        self.seen.memory_hit |= self
            .number("memory.events", Some("oom_kill"))
            .is_some_and(|n| n > 0);
        let alive = self
            .number("pids.current", None)
            .and_then(|n| u32::try_from(n).ok());
        // No group any more: its last process has ended.
        let gone = self.group.as_ref().is_some_and(|g| !g.exists());
        self.seen.alive = alive.or(gone.then_some(0));
        self.seen
    }

    fn stop(&mut self) -> io::Result<()> {
        let killed = self
            .group()
            .is_some_and(|g| fs::write(g.join("cgroup.kill"), "1").is_ok());
        if !killed && self.ended.is_none() {
            // Bubblewrap takes everything inside with it.
            let _ = self.child.kill();
        }
        let begun = Instant::now();
        while begun.elapsed() < Duration::from_secs(5) {
            if self.wait(Duration::ZERO)?.is_some() && self.counted().alive.unwrap_or(0) == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn no_swap() -> bool {
    // The first line is the heading.
    fs::read_to_string("/proc/swaps").is_ok_and(|text| text.lines().count() <= 1)
}

fn percent(cpus: f64) -> u64 {
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "between 1 and 102,400"
    )]
    let percent = (cpus * 100.0).clamp(1.0, 102_400.0) as u64;
    percent
}

fn random() -> String {
    let part = || RandomState::new().hash_one(std::process::id());
    format!("{:016x}{:016x}", part(), part())
}

/// Refused calls of x86-64: other programs, mounts, new spaces, keys, the kernel itself, and ways around a
/// filter (`io_uring`).
const REFUSED: [u32; 34] = [
    101, 155, 161, 165, 166, 167, 168, 169, 175,
    176, // ptrace, roots, mounts, swap, reboot, modules
    246, 248, 249, 250, 272, 298, 304, 308, 310,
    311, // kexec, keys, unshare, perf, handles, setns, memory
    313, 320, 321, 323, 425, 426, 427, 428, 429,
    430, // modules, kexec, bpf, userfaultfd, io_uring, mounts
    431, 432, 433, 442,
];
/// `AF_UNIX`, `AF_INET`, `AF_INET6`, `AF_NETLINK`: all of them end within the run's own empty network.
const FAMILIES: [u32; 4] = [1, 2, 10, 16];

// The words of the kernel for such a filter.
const LOAD: u16 = 0x20;
const EQUAL: u16 = 0x15;
const ANY_BIT: u16 = 0x45;
const AT_LEAST: u16 = 0x35;
const ANSWER: u16 = 0x06;
const ALLOW: u32 = 0x7FFF_0000;
const REFUSE: u32 = 0x0005_0001;
const MISSING: u32 = 0x0005_0026;
const KILL: u32 = 0x8000_0000;

/// The filter in the form of the kernel: a wrong kind of call ends the program, a refused one gives an error.
fn filter() -> io::Result<Vec<u8>> {
    if std::env::consts::ARCH != "x86_64" {
        return Err(io::Error::other(
            "the filter for system calls knows only x86-64",
        ));
    }
    let mut code = vec![
        (LOAD, 0, 0, 4),
        (EQUAL, 1, 0, 0xC000_003E),
        (ANSWER, 0, 0, KILL),
        (LOAD, 0, 0, 0),
        (AT_LEAST, 0, 1, 0x4000_0000),
        (ANSWER, 0, 0, REFUSE),
    ];
    for call in REFUSED {
        code.extend([(EQUAL, 0, 1, call), (ANSWER, 0, 0, REFUSE)]);
    }
    // `clone3` hides its flags behind an address: "no such call" makes the C library use `clone`.
    code.extend([(EQUAL, 0, 1, 435), (ANSWER, 0, 0, MISSING)]);
    code.extend([
        (EQUAL, 0, 4, 56), // clone: no new spaces
        (LOAD, 0, 0, 16),
        (ANY_BIT, 0, 1, 0x7E02_0000),
        (ANSWER, 0, 0, REFUSE),
        (ANSWER, 0, 0, ALLOW),
    ]);
    code.extend([(EQUAL, 0, 6, 41), (LOAD, 0, 0, 16)]); // socket
    for (step, family) in (0u8..).zip(FAMILIES) {
        code.push((EQUAL, 4 - step, 0, family));
    }
    code.extend([(ANSWER, 0, 0, REFUSE), (ANSWER, 0, 0, ALLOW)]);
    Ok(code
        .into_iter()
        .flat_map(|(code, yes, no, value): (u16, u8, u8, u32)| {
            let mut line = [0; 8];
            line[..2].copy_from_slice(&code.to_le_bytes());
            line[2..4].copy_from_slice(&[yes, no]);
            line[4..].copy_from_slice(&value.to_le_bytes());
            line
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The same bytes as `filter_program()` in `attacks/place/trial_linux.py`.
    #[test]
    fn the_filter_is_the_one_of_the_attack_tests() -> io::Result<()> {
        assert_eq!(filter()?, include_bytes!("../../tests/filter.bin"));
        Ok(())
    }

    #[test]
    fn a_library_may_not_be_a_home() {
        let limits = Limits {
            wall_ms: 1,
            memory_bytes: 1,
            cpus: 1.0,
            processes: 1,
            disk_bytes: 1,
        };
        let home = [PathBuf::from("/home")];
        let asked = Asked {
            folder: Path::new("/r"),
            program: Path::new("/usr/bin/true"),
            args: &[],
            env: vec![],
            libraries: &home,
            limits,
        };
        assert!(words(&asked, (0, 9)).is_err());
    }
}
