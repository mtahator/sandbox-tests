//! One run: checked, started once, watched, ended, and its end told.

use std::fs::{self, File};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::time::{Duration, Instant};

use crate::asks::{self, Answer, Reader};
use crate::disk::{self, FILES, FLOOR, Written};
use crate::output::{CLOSES, KEPT, keep};
use crate::proven::{CODE, proven};
use crate::system::{self, Asked, Counted, Program};
use crate::words::{
    Check, Do, End, Held, HeldLimits, LimitName, Limits, Reason, Run, Say, Usage, VERSION, Who,
    now_ms,
};

/// Between two looks at the program.
const STEP: Duration = Duration::from_millis(50);
/// Between two looks at the disk. What is written in between is the overshoot.
const MEASURE: Duration = Duration::from_millis(500);
/// Between two looks at what is still free on the disk.
const LOOK: Duration = Duration::from_millis(100);
/// Without a word from the looks at the disk for so long, a run is ended: what it writes is not known, and perhaps
/// it holds up the look itself. Counted in turns of [`STEP`], not by the clock: a computer that slept was silent too.
const SILENT: [u32; 2] = [60 * 20, 10 * 20];
/// So many looks at the disk one after the other must fail before a run is ended for it: files come and go.
const BLIND: u32 = 3;
/// Between two lines about the usage.
const TELL: Duration = Duration::from_secs(2);
/// Whether this build takes harmless trial programs.
const TRIAL: bool = cfg!(feature = "trial");
/// The folders that must be new.
const MADE: [&str; 5] = ["out", "tmp", "log", "ask", "answer"];

/// Whether this computer has a safe place, tried now.
#[must_use]
pub fn check() -> Check {
    let system = system::name();
    let ready = system::ready();
    let caps = ready.as_ref().copied().unwrap_or_default();
    Check {
        version: VERSION,
        program: env!("CARGO_PKG_VERSION"),
        code: CODE,
        proven: proven(&system),
        system,
        ready: ready.is_ok(),
        memory: caps.memory,
        processes: caps.processes,
        cpus: caps.cpus,
        why_not: ready.err().map(|e| e.to_string()),
        memory_bytes: system::memory(),
        trial: TRIAL,
        strength: system::STRENGTH,
        not_covered: system::NOT_COVERED.to_vec(),
    }
}

/// Whether code of this kind may run at all. There is no other way past this.
fn allowed(who: Who, proven: bool, trial: bool) -> Result<(), &'static str> {
    match who {
        Who::Agent if proven => Ok(()),
        Who::Agent => Err(
            "The safe place has not been proven on this system yet, so no code of an agent runs here.",
        ),
        Who::Trial if trial => Ok(()),
        Who::Trial => Err("This program takes no trials."),
    }
}

fn sensible(limits: &Limits) -> bool {
    limits.wall_ms > 0
        && limits.memory_bytes >= 1 << 20
        && limits.processes > 0
        && limits.disk_bytes > 0
        && limits.cpus.is_finite()
        && limits.cpus > 0.0
}

/// Whether each folder of libraries is one, and is neither above the person's own folder nor near the runs. A
/// run may read all of it, so the app names only folders that it filled itself.
fn libraries(run: &Run) -> Result<(), String> {
    let real = |path: &Path| fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()));
    let (folder, home) = (real(&run.folder)?, std::env::home_dir());
    let home = home
        .ok_or("The home of this person is not known.")
        .and_then(|home| {
            fs::canonicalize(home).map_err(|_| "The home of this person cannot be looked at.")
        })?;
    for library in &run.libraries {
        let path = real(library)?;
        if !library.is_absolute() || !path.is_dir() {
            return Err(format!(
                "`{}` is no folder of libraries.",
                library.display()
            ));
        }
        if home.starts_with(&path) || folder.starts_with(&path) || path.starts_with(&folder) {
            return Err(format!(
                "`{}` holds more than libraries.",
                library.display()
            ));
        }
    }
    Ok(())
}

/// Whether a path lies on a disk of this computer. Asked before anything looks at it: on Windows a look at
/// `\\computer\share` already speaks to that computer.
fn here(path: &Path) -> bool {
    #[cfg(windows)]
    if let Some(std::path::Component::Prefix(prefix)) = path.components().next() {
        use std::path::Prefix::{Disk, VerbatimDisk};
        return path.is_absolute() && matches!(prefix.kind(), Disk(_) | VerbatimDisk(_));
    }
    path.is_absolute()
}

/// Whether the program lies in a folder of libraries or belongs to the system.
fn program(run: &Run) -> Result<(), String> {
    let real = fs::canonicalize(&run.program).map_err(|e| format!("The program: {e}"))?;
    let system = system::programs();
    let mut folders = run.libraries.iter().chain(&system);
    if folders.any(|folder| fs::canonicalize(folder).is_ok_and(|folder| real.starts_with(folder))) {
        return Ok(());
    }
    Err("The program lies neither in the libraries nor in the system.".into())
}

/// Makes the folders of a run. One that has run already is refused: one start, one execution.
fn folders(run: &Path) -> Result<(), String> {
    let plain =
        |path: &Path| fs::symlink_metadata(path).is_ok_and(|m| m.is_dir() && !m.is_symlink());
    if !run.is_absolute() || !plain(run) {
        return Err("The folder of the run is not there.".into());
    }
    // No other account reaches what a run leaves, whatever rights the run gives to it.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(run, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("The folder of the run: {e}"))?;
    }
    for given in ["code", "in"] {
        let path = run.join(given);
        if !path.exists() {
            fs::create_dir(&path).map_err(|e| format!("{given}: {e}"))?;
        }
        if !plain(&path) {
            return Err(format!("`{given}` is not a folder."));
        }
    }
    for name in MADE {
        fs::create_dir(run.join(name)).map_err(|e| match e.kind() {
            io::ErrorKind::AlreadyExists => "This run has been started before.".into(),
            _ => format!("{name}: {e}"),
        })?;
    }
    Ok(())
}

/// Runs one program from the first line to the last. `say` gets every line.
pub fn run(run: &Run, from: &Receiver<Do>, say: &mut dyn FnMut(Say)) {
    let mut alive = None;
    let end = begin(run, from, say, &mut alive).unwrap_or_else(|why| End::new(Reason::Launch, why));
    // Only in a folder that this call made: a second start must not write over the end of the first.
    if alive.is_some() {
        let written = serde_json::to_vec(&end).map_err(io::Error::from);
        let _ = written.and_then(|text| fs::write(run.folder.join("log/end.json"), text));
    }
    say(Say::Ended(end));
}

/// `alive` gets a file that stays locked as long as this program lives, so that an app that was started
/// again sees whether somebody still holds the run.
fn begin(
    run: &Run,
    from: &Receiver<Do>,
    say: &mut dyn FnMut(Say),
    alive: &mut Option<File>,
) -> Result<End, String> {
    if run.version != VERSION {
        return Err("The app speaks another version of these lines.".into());
    }
    allowed(run.who, proven(&system::name()), TRIAL)?;
    if !sensible(&run.limits) {
        return Err("Every limit must be more than zero, and memory at least 1 MiB.".into());
    }
    if run
        .env
        .iter()
        .any(|(k, v)| k.is_empty() || k.contains(['=', '\0']) || v.contains('\0'))
        || run.args.iter().any(|a| a.contains('\0'))
    {
        return Err("A variable or an argument holds a sign that it cannot have.".into());
    }
    let mut paths = run.libraries.iter().chain([&run.folder, &run.program]);
    if !paths.all(|path| here(path)) {
        return Err("A path does not lie on a disk of this computer.".into());
    }
    libraries(run)?;
    program(run)?;
    folders(&run.folder)?;
    let file =
        |name| File::create(run.folder.join("log").join(name)).map_err(|e| format!("The log: {e}"));
    let sign = file("alive")?;
    sign.lock().map_err(|e| format!("The log: {e}"))?;
    *alive = Some(sign);
    let (stdout, stderr) = (file("stdout.log")?, file("stderr.log")?);
    let mut program = system::start(&Asked {
        folder: &run.folder,
        program: &run.program,
        args: &run.args,
        env: run
            .env
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
        libraries: &run.libraries,
        limits: run.limits,
    })
    .map_err(|e| format!("There is no safe place for this run: {e}"))?;
    // Making the place takes a while. Whoever stopped it by now must not see it start.
    match from.try_recv() {
        Err(TryRecvError::Empty) => {}
        _ => return Ok(End::new(Reason::Asked, "It was stopped before it started.")),
    }
    let caps = program.caps();
    program
        .wake()
        .map_err(|e| format!("There is no safe place for this run: {e}"))?;
    let (began, started_ms) = (Instant::now(), now_ms());
    let log = program.output().map_or(vec![], |(out, err)| {
        vec![
            keep(Box::new(out), stdout, KEPT),
            keep(Box::new(err), stderr, KEPT),
        ]
    });
    say(Say::Started {
        limits: HeldLimits {
            wall_ms: Held::Watched,
            memory_bytes: caps.memory,
            cpus: caps.cpus,
            processes: caps.processes,
            disk_bytes: Held::Watched,
        },
        not_covered: system::NOT_COVERED.to_vec(),
    });
    let mut watch = Watch {
        run,
        began,
        open: vec![],
        usage: Usage::default(),
        others: program.others(),
        files: 0,
        unseen: 0,
        full: false,
    };
    let end = watch.stay(program, &log, from, say);
    if end.reason != Reason::PlaceLost {
        // Nothing of the run is left that could change it. Links in it are not followed. On Windows a look
        // at the disk that is not over yet can hold it for a moment.
        let tmp = run.folder.join("tmp");
        for _ in 0..20 {
            if crate::folder::remove(&tmp).is_ok() {
                break;
            }
            std::thread::sleep(STEP);
        }
    }
    Ok(End {
        started_ms: Some(started_ms),
        ended_ms: now_ms(),
        ..end
    })
}

struct Watch<'a> {
    run: &'a Run,
    began: Instant,
    /// Requests without an answer.
    open: Vec<u32>,
    usage: Usage,
    /// Folders beside those of the run that it can write to.
    others: Vec<PathBuf>,
    files: usize,
    /// So many times in a row what was written could not be measured.
    unseen: u32,
    /// Almost nothing is free on the disk any more.
    full: bool,
}

/// Measures the disk again and again until nobody listens. On a thread of its own: many files take long,
/// and the clock and a stop must not wait for them.
fn measuring(run: PathBuf, others: Vec<PathBuf>) -> io::Result<Receiver<Written>> {
    let (tx, rx) = channel();
    std::thread::Builder::new().spawn(move || {
        while tx.send(measure(&run, &others)).is_ok() {
            std::thread::sleep(MEASURE);
        }
    })?;
    Ok(rx)
}

/// Looks at what is free apart from that: a walk through many files takes too long for it.
fn filling(run: PathBuf) -> io::Result<Receiver<bool>> {
    let (tx, rx) = channel();
    std::thread::Builder::new().spawn(move || {
        while tx.send(full(&run)).is_ok() {
            std::thread::sleep(LOOK);
        }
    })?;
    Ok(rx)
}

fn measure(run: &Path, others: &[PathBuf]) -> Written {
    disk::written(run, others, FILES)
}

/// Whether almost nothing is free on the disk of the run any more, or nobody knows.
fn full(run: &Path) -> bool {
    system::free(run).map_or(true, |free| free < FLOOR)
}

fn over(limit: LimitName, what: &str) -> End {
    End {
        limit: Some(limit),
        ..End::new(Reason::Limit, format!("It used more {what} than allowed."))
    }
}

fn lost(why: impl std::fmt::Display) -> End {
    End::new(
        Reason::PlaceLost,
        format!("Whether something of the run is left is not known: {why}"),
    )
}

impl Watch<'_> {
    fn stay(
        &mut self,
        mut program: Box<dyn Program>,
        log: &[Receiver<File>],
        from: &Receiver<Do>,
        say: &mut dyn FnMut(Say),
    ) -> End {
        let first = self.first_end(&mut *program, from, say);
        // The first program is over; what it started may not be. Everything is ended before the end is told.
        let closed = program.stop();
        let counted = program.counted();
        self.count(counted);
        self.found(&measure(&self.run.folder, &self.others));
        self.full |= full(&self.run.folder);
        if self.unseen > 0 {
            // Nothing changes there any more: looking again would not help.
            self.unseen = BLIND;
        }
        drop(program);
        let silent = !log.is_empty() && log.iter().all(|l| l.recv_timeout(CLOSES).is_ok());
        let mut end = match (closed, counted.alive) {
            (Err(e), _) => lost(e),
            (_, Some(n)) if n > 0 => lost(format!("{n} of its processes did not end")),
            _ if !silent => lost("something still holds its output open"),
            _ if first.reason == Reason::Exit => self.passed().unwrap_or(first),
            _ => first,
        };
        end.usage = self.usage;
        end
    }

    /// Until the first program is over or must end. Who came first is the reason.
    fn first_end(
        &mut self,
        program: &mut dyn Program,
        from: &Receiver<Do>,
        say: &mut dyn FnMut(Say),
    ) -> End {
        let mut told = Instant::now();
        let folder = &self.run.folder;
        // Everything that opens what the program can reach has a thread of its own. This loop holds the clock and
        // the stop, so it must never wait for a file.
        let threads = || -> io::Result<_> {
            let measured = measuring(folder.clone(), self.others.clone())?;
            let asked = Reader::new(folder).listen()?;
            Ok((
                measured,
                filling(folder.clone())?,
                asked,
                asks::post(folder)?,
            ))
        };
        let (measured, filled, asked, (answers, wrong)) = match threads() {
            Ok(all) => all,
            Err(e) => return End::new(Reason::Launch, format!("The run cannot be watched: {e}")),
        };
        let mut silent = [0_u32; 2];
        let mut last = 0;
        loop {
            match program.wait(STEP) {
                // Where the memory is only watched, a program can be over before the watch has seen it.
                Ok(Some(0))
                    if !(program.caps().memory == Held::Watched
                        && program.counted().memory_hit) =>
                {
                    return exit(0);
                }
                // A program that got no memory ends in its own way; the reason is the limit.
                Ok(Some(_)) if program.counted().memory_hit => {
                    return over(LimitName::MemoryBytes, "memory");
                }
                Ok(Some(_)) if program.counted().crowded => {
                    return over(LimitName::Processes, "processes");
                }
                Ok(Some(code)) => return exit(code),
                Ok(None) => {}
                Err(e) => return lost(e),
            }
            if let Some(end) = self.told(from, &answers) {
                return end;
            }
            if let Ok(e) = wrong.try_recv() {
                return End::new(Reason::Asked, format!("An answer went wrong: {e}"));
            }
            if self.began.elapsed() >= Duration::from_millis(self.run.limits.wall_ms) {
                return over(LimitName::WallMs, "time");
            }
            loop {
                let (n, request) = match asked.try_recv() {
                    Ok(one) => one,
                    Err(TryRecvError::Disconnected) if last < asks::MOST => {
                        return End::new(Reason::Asked, "Requests cannot be read any more.");
                    }
                    Err(_) => break,
                };
                last = n;
                match request {
                    Ok(request) => {
                        self.open.push(n);
                        say(Say::Ask { n, request });
                    }
                    Err(why) => {
                        let answer = asks::refusal("bad_input", why);
                        let _ = answers.send(Answer {
                            n,
                            answer,
                            file: None,
                        });
                    }
                }
            }
            for found in measured.try_iter() {
                self.found(&found);
                silent[0] = 0;
            }
            for full in filled.try_iter() {
                self.full = full;
                silent[1] = 0;
            }
            for (turns, most) in silent.iter_mut().zip(SILENT) {
                *turns += 1;
                if *turns > most {
                    self.unseen = BLIND;
                }
            }
            if let Some(end) = self.passed() {
                return end;
            }
            if told.elapsed() >= TELL {
                self.count(program.counted());
                say(Say::Usage(self.usage));
                told = Instant::now();
            }
        }
    }

    /// Hears all that the app has said by now: a stop must not wait behind many answers.
    fn told(&mut self, from: &Receiver<Do>, answers: &Sender<Answer>) -> Option<End> {
        loop {
            match from.try_recv() {
                Ok(Do::Answer { n, answer, file }) => {
                    let Some(at) = self.open.iter().position(|open| *open == n) else {
                        return Some(End::new(
                            Reason::Asked,
                            format!("An answer went wrong: nobody waits for answer {n}"),
                        ));
                    };
                    self.open.swap_remove(at);
                    if answers.send(Answer { n, answer, file }).is_err() {
                        return Some(End::new(
                            Reason::Asked,
                            "Answers cannot be written any more.",
                        ));
                    }
                }
                Ok(Do::Stop | Do::Run(_)) => {
                    return Some(End::new(Reason::Asked, "It was stopped, as you asked."));
                }
                // Nobody is there any more to stop it or to answer it.
                Err(TryRecvError::Disconnected) => {
                    return Some(End::new(
                        Reason::Asked,
                        "It was stopped, because the app ended.",
                    ));
                }
                Err(TryRecvError::Empty) => return None,
            }
        }
    }

    fn found(&mut self, written: &Written) {
        self.files = self.files.max(written.files);
        self.unseen = written.bytes.map_or(self.unseen + 1, |_| 0);
        let peak = &mut self.usage.disk_peak_bytes;
        *peak = written.bytes.map_or(*peak, |bytes| bytes.max(*peak));
    }

    fn count(&mut self, counted: Counted) {
        let ms = |d: Duration| u64::try_from(d.as_millis()).unwrap_or(u64::MAX);
        let u = &mut self.usage;
        u.memory_peak_bytes = u.memory_peak_bytes.max(counted.memory_peak);
        u.cpu_ms = u.cpu_ms.max(ms(counted.cpu));
        u.wall_ms = ms(self.began.elapsed());
    }

    /// Whether more was written than allowed, or nobody knows how much.
    fn passed(&self) -> Option<End> {
        let end = |message: String| End {
            message,
            ..over(LimitName::DiskBytes, "disk space")
        };
        if self.files > FILES {
            Some(end(format!("It wrote more than {FILES} files.")))
        } else if self.usage.disk_peak_bytes > self.run.limits.disk_bytes {
            Some(over(LimitName::DiskBytes, "disk space"))
        } else if self.full {
            Some(end(
                "The disk of this computer is almost full, so it was stopped.".into(),
            ))
        } else if self.unseen >= BLIND {
            Some(end(
                "What it wrote could not be measured, so it was stopped.".into(),
            ))
        } else {
            None
        }
    }
}

fn exit(code: i32) -> End {
    End {
        code: Some(code),
        ..End::new(Reason::Exit, format!("The program ended with code {code}."))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_of_another_computer_is_not_even_looked_at() {
        for path in [
            "relative",
            r"\\computer\share\p.exe",
            r"\\?\UNC\computer\share\p.exe",
            r"\\.\pipe\p",
        ] {
            assert!(!here(Path::new(path)), "{path}");
        }
        assert!(here(&std::env::temp_dir()));
    }

    #[test]
    fn code_of_an_agent_needs_a_proven_system_whatever_the_build() {
        assert!(allowed(Who::Agent, false, false).is_err());
        assert!(allowed(Who::Agent, false, true).is_err());
        assert!(allowed(Who::Agent, true, false).is_ok());
        assert!(allowed(Who::Trial, true, false).is_err());
    }

    #[test]
    fn a_folder_is_used_once() -> io::Result<()> {
        let run = tempfile::tempdir()?;
        assert_eq!(folders(run.path()), Ok(()));
        assert_eq!(
            folders(run.path()),
            Err("This run has been started before.".into())
        );
        assert!(folders(Path::new("beside")).is_err());
        Ok(())
    }

    #[test]
    fn a_library_is_neither_a_home_nor_the_run() -> io::Result<()> {
        let folder = tempfile::tempdir()?;
        let (own, env) = (folder.path().join("run"), folder.path().join("env"));
        fs::create_dir(&own)?;
        fs::create_dir(&env)?;
        let with = |library: &Path| Run {
            version: VERSION,
            who: Who::Trial,
            folder: own.clone(),
            program: env.clone(),
            args: vec![],
            env: std::collections::BTreeMap::new(),
            libraries: vec![library.into()],
            limits: Limits {
                wall_ms: 1,
                memory_bytes: 1 << 20,
                cpus: 1.0,
                processes: 1,
                disk_bytes: 1,
            },
        };
        assert_eq!(libraries(&with(&env)), Ok(()));
        let home = std::env::home_dir().ok_or(io::ErrorKind::NotFound)?;
        for wrong in [&home, &own, folder.path(), &own.join("none")] {
            assert!(libraries(&with(wrong)).is_err(), "{}", wrong.display());
        }
        Ok(())
    }

    #[test]
    fn a_limit_of_nothing_is_no_limit() {
        let good = Limits {
            wall_ms: 1,
            memory_bytes: 1 << 20,
            cpus: 0.5,
            processes: 1,
            disk_bytes: 1,
        };
        assert!(sensible(&good));
        assert!(!sensible(&Limits {
            cpus: f64::NAN,
            ..good
        }));
        assert!(!sensible(&Limits {
            processes: 0,
            ..good
        }));
    }
}
