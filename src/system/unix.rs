//! What Linux and macOS share: the harmless trial, the gate before a program, and a few looks at the system.
#![allow(
    unsafe_code,
    reason = "a line that was left open is known only by its number"
)]

use std::fs;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, PipeReader, Read};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::path::Path;
use std::sync::mpsc;
use std::time::Duration;

use super::{Asked, Caps};
use crate::words::Limits;

/// The program waits here until we have read back what holds it. If we end before, it reads the end of the
/// line and ends too. Its first word says that it is inside.
pub const GATE: &str =
    r#"echo >&"$1"; read -r -u "$2" || exit 97; eval "exec $1>&- $2<&-"; shift 2; exec "$@""#;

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
        let mut program = super::start(&Asked {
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

/// Whoever started this program may have left files open in it, and a child would get them too. From here on
/// each of them closes when another program begins. Lines that are made open later stay open.
pub fn keep_open_files() {
    let open: Vec<i32> = fs::read_dir("/dev/fd")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .filter(|number| *number > 2)
        .collect();
    for number in open {
        // SAFETY: only a mark is set on it. One that is closed by now gives an error, which changes nothing.
        let line = unsafe { BorrowedFd::borrow_raw(number) };
        let _ = rustix::io::fcntl_setfd(line, rustix::io::FdFlags::CLOEXEC);
    }
}

/// All variables of the program, as `env` takes them: `own`, then what the caller wants.
pub fn variables(asked: &Asked, own: &[(&str, &str)]) -> io::Result<Vec<String>> {
    if asked.program.to_string_lossy().contains('=') {
        return Err(io::Error::other("the path of the program holds a `=`"));
    }
    let given = |name: &str| asked.env.iter().any(|(own, _)| own == name);
    let own = own.iter().filter(|(name, _)| !given(name));
    Ok(own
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
pub fn opened(mut said: PipeReader) -> bool {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(matches!(said.read(&mut [0]), Ok(1)));
    });
    rx.recv_timeout(Duration::from_secs(10)) == Ok(true)
}

/// The same line under a number of 20 or more, open to the child: the low ones are taken by the shells.
pub fn for_child(line: impl AsFd) -> io::Result<OwnedFd> {
    let line = rustix::io::fcntl_dupfd_cloexec(line, 20)?;
    rustix::io::fcntl_setfd(&line, rustix::io::FdFlags::empty())?;
    Ok(line)
}

/// Why the place did not open, in the words of the system.
pub fn why(errors: Option<PipeReader>) -> io::Error {
    let mut text = String::new();
    if let Some(errors) = errors {
        let _ = errors.take(2000).read_to_string(&mut text);
    }
    let text = text.trim();
    let colon = if text.is_empty() { "" } else { ": " };
    io::Error::other(format!("this system did not open the place{colon}{text}"))
}

/// A name that nobody guesses. The standard library takes the keys of these from the system.
pub fn random() -> String {
    let part = || RandomState::new().hash_one(std::process::id());
    format!("{:016x}{:016x}", part(), part())
}
