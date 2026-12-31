//! Windows: a less-privileged `AppContainer` in a job object, with a screen of its own, and a token in which
//! the person's sign-in can only refuse. No administrator, no account, no rule of the firewall.
//!
//! The program is made asleep, what holds it is read back, and only then it is woken.
//!
//! What a run needs of the system and what is taken back at its end: a profile of the app identity (a folder
//! below `%LOCALAPPDATA%\Packages` and an entry in the person's registry), and rights on the run's own folders.
#![allow(unsafe_code, reason = "calls to Windows; the only file with them")]
#![allow(
    clippy::cast_possible_truncation,
    reason = "Windows takes the sizes of its own small structures as 32 bits"
)]

use std::ffi::{OsStr, OsString, c_void};
use std::fs::File;
use std::hash::{BuildHasher, RandomState};
use std::io::{self, PipeReader, PipeWriter};
use std::mem::{size_of, size_of_val, zeroed};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::ptr::{null, null_mut};
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    ERROR_ALREADY_EXISTS, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_EOF, ERROR_INVALID_PARAMETER,
    ERROR_PATH_NOT_FOUND, GetLastError, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
    LocalFree, SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    GetNamedSecurityInfoW, SDDL_REVISION_1, SE_FILE_OBJECT,
};
use windows_sys::Win32::Security::Isolation::{
    CreateAppContainerProfile, DeleteAppContainerProfile,
};
use windows_sys::Win32::Security::{
    AccessCheck, CreateRestrictedToken, DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE,
    DeriveCapabilitySidsFromName, DuplicateTokenEx, FreeSid, GENERIC_MAPPING,
    GetSecurityDescriptorDacl, GetTokenInformation, PRIVILEGE_SET, PSID, SECURITY_ATTRIBUTES,
    SECURITY_CAPABILITIES, SID_AND_ATTRIBUTES, SecurityIdentification, SetTokenInformation,
    TOKEN_ADJUST_DEFAULT, TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_QUERY,
    TokenDefaultDacl, TokenImpersonation, TokenIsAppContainer, TokenLogonSid, TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    FindClose, FindFirstStreamW, FindNextStreamW, FindStreamInfoStandard, GetDiskFreeSpaceExW,
    WIN32_FIND_STREAM_DATA,
};
use windows_sys::Win32::System::IO::{CreateIoCompletionPort, GetQueuedCompletionStatus};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, IsProcessInJob, JOB_OBJECT_CPU_RATE_CONTROL_ENABLE,
    JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT_ACTIVE_PROCESS,
    JOB_OBJECT_LIMIT_BREAKAWAY_OK, JOB_OBJECT_LIMIT_JOB_MEMORY, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK, JOBOBJECT_ASSOCIATE_COMPLETION_PORT,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_UI_RESTRICTIONS,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOBOBJECTINFOCLASS, JobObjectAssociateCompletionPortInformation,
    JobObjectBasicAccountingInformation, JobObjectBasicUIRestrictions,
    JobObjectCpuRateControlInformation, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::StationsAndDesktops::{
    CloseDesktop, CloseWindowStation, CreateDesktopW, CreateWindowStationW,
    GetProcessWindowStation, GetUserObjectInformationW, SetProcessWindowStation, UOI_NAME,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemWindowsDirectoryW, GetVersionExW, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    OSVERSIONINFOEXW,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateMutexW,
    CreateProcessAsUserW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetCurrentProcess, GetExitCodeProcess, InitializeProcThreadAttributeList, OpenMutexW,
    OpenProcessToken, PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROC_THREAD_ATTRIBUTE_JOB_LIST,
    PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, PROCESS_INFORMATION, ResumeThread,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::{Asked, Caps, Counted, PARTS, Program};
use crate::words::{Held, Limits};

/// Microsoft counts the `AppContainer` among the borders it mends.
pub const STRENGTH: &str = "border";
/// What it does not cover, for a person.
pub const NOT_COVERED: &[&str] = &[
    "A run can read what every account of this computer may read of Windows itself: the installed programs, the numbers of the accounts, and the variables of the whole computer, where a key is sometimes kept. Not your own settings and variables.",
    "A run can read every folder of libraries that was opened to runs before, also that of another project.",
    "A run can read the names of the pipes that other programs have open, not what is in them.",
    "Two runs at the same time can leave short texts for each other.",
    "A run can hide a part of what it writes from the count, until only 1 GB is free on the disk; then it is ended.",
];

/// First letters of all our app identities.
const PREFIX: &str = "ql-place-";
/// Our own mark that stands for the libraries: a run that carries it may read them.
const LIBRARIES: &str = "qlPlaceLibraries";
/// Our own mark that lets a program start on the hidden station, and nothing more.
const STATION: &str = "qlPlaceStation";
/// Windows' name for whoever signed in through a telephone line: nobody today. A run may open only what is also open
/// to this name, to everyone or to all users of the computer. So the person's own settings stay shut, which the
/// capability `registryRead` would open. Windows takes no name of our own here, and no identity of an app.
const INSIDE: &str = "S-1-5-1";
const EVERYONE: &str = "S-1-1-0";
const ALL_USERS: &str = "S-1-5-32-545";
/// Read, write and delete, and not execute: a program that a run writes does not start from there.
const WRITE: &str = "(OI)(CI)(R,W,D,DC)";
/// Every restriction of windows, clipboard, sessions and settings that a job knows.
const NO_WINDOWS: u32 = 0xFF;
const MEMORY_MESSAGES: [u32; 2] = [9, 10]; // of one process, of the job
const BUILTIN_ADMINISTRATORS: &str = "S-1-5-32-544";
/// Windows' names for all apps, and for all with the less-privileged kind among them.
const ALL_APPS: &str = "S-1-15-2-1";
const LESS_PRIVILEGED_APPS: &str = "S-1-15-2-2";
const SE_GROUP_ENABLED: u32 = 4;
const OPT_OUT_OF_ALL_PACKAGES: u32 = 1;

/// Kind, build and processor of this Windows, such as `windows-server-26100-x86_64`. A server and a desktop
/// share the number of the build, and what holds on one is not shown for the other.
#[must_use]
pub fn name() -> String {
    // The registry would need one more library; `ver` tells the same and starts nothing of others.
    let told = Command::new(tool("cmd"))
        .args(["/d", "/c", "ver"])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
    let text = told.map(|o| String::from_utf8_lossy(&o.stdout).into_owned());
    let build = text.ok().and_then(|text| {
        let number = text.split(['[', ']']).nth(1)?.rsplit(' ').next()?;
        number.split('.').nth(2).map(str::to_owned)
    });
    let build = build.as_deref().unwrap_or("unknown");
    format!("windows-{}-{build}-{}", kind(), std::env::consts::ARCH)
}

/// Whether this Windows is made for a desk or is a server.
fn kind() -> &'static str {
    const SIZE: u32 = size_of::<OSVERSIONINFOEXW>() as u32;
    const DESKTOP: u8 = 1; // VER_NT_WORKSTATION
    let mut about = OSVERSIONINFOEXW {
        dwOSVersionInfoSize: SIZE,
        ..OSVERSIONINFOEXW::default()
    };
    // SAFETY: the structure says its own size, and the longer form is allowed here.
    if unsafe { GetVersionExW((&raw mut about).cast()) } == 0 {
        return "unknown";
    }
    if about.wProductType == DESKTOP {
        "desktop"
    } else {
        "server"
    }
}

/// Memory of this computer.
#[must_use]
pub fn memory() -> u64 {
    let mut state = MEMORYSTATUSEX {
        dwLength: size_of::<MEMORYSTATUSEX>() as u32,
        ..Default::default()
    };
    // SAFETY: the structure with its own size.
    unsafe { GlobalMemoryStatusEx(&raw mut state) };
    state.ullTotalPhys
}

/// Tries the whole way with a harmless program of Windows: identity, rights, screen, job, limits, end.
///
/// # Errors
/// What could not be had, for a person.
pub fn ready() -> io::Result<Caps> {
    let folder = std::env::temp_dir().join(format!("ql-place-check-{}", random()));
    std::fs::create_dir(&folder).map_err(at("a folder to try in"))?;
    let tried = (|| {
        for part in ["out", "tmp"] {
            std::fs::create_dir(folder.join(part))?;
        }
        let mut program = start(&Asked {
            folder: &folder,
            program: &tool("cmd"),
            args: &["/d".into(), "/c".into(), "exit".into(), "7".into()],
            env: vec![],
            libraries: &[],
            limits: Limits {
                wall_ms: 10_000,
                memory_bytes: 256 << 20,
                cpus: 1.0,
                processes: 4,
                disk_bytes: 1 << 20,
            },
        })?;
        program.wake()?;
        let end = program.wait(Duration::from_secs(10))?;
        program.stop()?;
        let caps = program.caps();
        if end != Some(7) {
            return Err(other(format!(
                "a harmless program ended with {end:?} and not with 7"
            )));
        }
        if [caps.memory, caps.cpus, caps.processes] != [Held::Blocked; 3] {
            return Err(other("a limit does not hold"));
        }
        Ok(caps)
    })();
    let _ = std::fs::remove_dir_all(&folder);
    tried
}

/// Bytes that are free on the disk of this folder.
///
/// # Errors
/// Windows cannot say.
pub fn free(folder: &Path) -> io::Result<u64> {
    let folder = wide(folder);
    let mut free = 0;
    // SAFETY: a text that ends with zero, and room for one number.
    check(unsafe { GetDiskFreeSpaceExW(folder.as_ptr(), &raw mut free, null_mut(), null_mut()) })?;
    Ok(free)
}

/// Bytes in the streams of a file or folder beside the first one: its length does not tell them.
/// `None`: they cannot be told.
#[must_use]
pub fn hidden(path: &Path) -> Option<u64> {
    let path = wide(path);
    // SAFETY: only numbers and letters.
    let mut found: WIN32_FIND_STREAM_DATA = unsafe { zeroed() };
    let mut sum = 0u64;
    // SAFETY: a text that ends with zero, room for one answer of this kind, and a search that is closed once.
    unsafe {
        let search = FindFirstStreamW(
            path.as_ptr(),
            FindStreamInfoStandard,
            (&raw mut found).cast(),
            0,
        );
        if search == INVALID_HANDLE_VALUE {
            // No streams; a disk that knows none; it went away while we looked.
            const NONE: [u32; 4] = [
                ERROR_HANDLE_EOF,
                ERROR_INVALID_PARAMETER,
                ERROR_FILE_NOT_FOUND,
                ERROR_PATH_NOT_FOUND,
            ];
            return NONE.contains(&GetLastError()).then_some(0);
        }
        loop {
            // The first one has no name: `::$DATA`.
            if found.cStreamName[1] != u16::from(b':') {
                sum = sum.saturating_add(u64::try_from(found.StreamSize).unwrap_or(0));
            }
            if FindNextStreamW(search, (&raw mut found).cast()) == 0 {
                break;
            }
        }
        FindClose(search);
    }
    Some(sum)
}

/// Folders whose programs belong to the system.
#[must_use]
pub fn programs() -> Vec<PathBuf> {
    vec![system_root()]
}

/// Takes back the identities that killed helpers left. One whose helper lives, or may live, is not touched.
/// Rights of a dead identity on folders of its run may stay: nobody can ever carry that identity again.
pub fn clean() {
    let Some(packages) = std::env::var_os("LOCALAPPDATA").map(|l| Path::new(&l).join("Packages"))
    else {
        return;
    };
    for entry in std::fs::read_dir(packages).into_iter().flatten().flatten() {
        let name = entry.file_name();
        let Some(name) = name.to_str().filter(|n| n.starts_with(PREFIX)) else {
            continue;
        };
        if !may_be_alive(name) {
            let wide = wide(name);
            // SAFETY: a text that ends with zero.
            unsafe { DeleteAppContainerProfile(wide.as_ptr()) };
        }
    }
}

/// Holds one program, which sleeps until [`Program::wake`].
///
/// # Errors
/// Something of the place could not be had. Then nothing runs.
pub fn start(asked: &Asked) -> io::Result<Box<dyn Program>> {
    let name = format!("{PREFIX}{}", random());
    // Dropped in the order of `Run`, also when a later step fails.
    let sign = sign_of_life(&name).map_err(at("the sign of life"))?;
    let identity = Identity::new(&name).map_err(at("the identity"))?;
    let libraries = capability(LIBRARIES).map_err(at("a mark"))?;
    for library in asked.libraries {
        open_library(library, &libraries.text()?)?;
    }
    let mut rights = Rights {
        who: identity.sid.text()?,
        folders: vec![],
    };
    // The folder of the run itself, but nothing in it by inheritance: `log` stays shut.
    rights.allow(asked.folder, "(RX)")?;
    for (part, write) in PARTS {
        let path = asked.folder.join(part);
        let folder = path.is_dir();
        if folder || path.is_file() {
            rights.allow(
                &path,
                match (folder, write) {
                    (true, true) => WRITE,
                    (true, false) => "(OI)(CI)(RX)",
                    (false, _) => "(R)",
                },
            )?;
        }
    }
    let station = capability(STATION)?;
    let screen = Screen::new(&name, &rights.who, &station.text()?).map_err(at("the screen"))?;
    let (job, port) = job(&asked.limits).map_err(at("the job"))?;
    let (stdout, out) = io::pipe()?;
    let (stderr, err) = io::pipe()?;
    // `registryRead`: without it Python does not start in the less-privileged kind. What it would open of the
    // person's own settings, the token shuts again (`INSIDE`).
    let marks = [capability("registryRead")?, libraries, station];
    let process = launch(
        asked,
        &name,
        &identity.sid,
        &marks,
        &screen,
        &job,
        [out, err],
    )
    .map_err(at("the start"))?;
    let run = Run {
        thread: Some(process.thread),
        profile: std::env::var_os("LOCALAPPDATA")
            .map(|l| Path::new(&l).join("Packages").join(&name)),
        process: process.process,
        job,
        port,
        output: Some((stdout, stderr)),
        memory_hit: false,
        limits: asked.limits,
        _screen: screen,
        _rights: rights,
        _identity: identity,
        _sign: sign,
    };
    // It still sleeps. If anything is not as asked, it is dropped here and never ran.
    run.held().map_err(at("reading back"))?;
    Ok(Box::new(run))
}

/// Fields are dropped from the first to the last: the job ends all, then what they used is taken away.
struct Run {
    /// Its first thread, as long as it sleeps.
    thread: Option<OwnedHandle>,
    /// The folder that Windows made for the identity; the run may write there too.
    profile: Option<PathBuf>,
    process: OwnedHandle,
    job: OwnedHandle,
    port: OwnedHandle,
    output: Option<(PipeReader, PipeReader)>,
    memory_hit: bool,
    limits: Limits,
    _screen: Screen,
    _rights: Rights,
    _identity: Identity,
    _sign: OwnedHandle,
}

impl Run {
    /// Reads back what holds the sleeping program.
    fn held(&self) -> io::Result<()> {
        let token = token_of(self.process.as_raw_handle(), TOKEN_QUERY | TOKEN_DUPLICATE)?;
        let (mut yes, mut size) = (0u32, 0);
        // SAFETY: the answer is one number, and its size is given.
        check(unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenIsAppContainer,
                (&raw mut yes).cast(),
                size_of::<u32>() as u32,
                &raw mut size,
            )
        })?;
        if yes == 0 {
            return Err(other("the program is not in an app container"));
        }
        // Windows decides itself. What is open to all apps must refuse it, and what is open to the
        // less-privileged kind must not: without the second, the first refusal would mean nothing.
        if enters(&token, [EVERYONE, ALL_APPS])?
            || !enters(&token, [EVERYONE, LESS_PRIVILEGED_APPS])?
        {
            return Err(other("the program is not of the less-privileged kind"));
        }
        // So are the person's own settings: open to the account and to this kind of app, to nobody else.
        if enters(&token, [&own_account()?, LESS_PRIVILEGED_APPS])? {
            return Err(other("the settings of the person are open to the program"));
        }
        let mut inside = 0;
        // SAFETY: our own handles.
        check(unsafe {
            IsProcessInJob(
                self.process.as_raw_handle(),
                self.job.as_raw_handle(),
                &raw mut inside,
            )
        })?;
        let ui: JOBOBJECT_BASIC_UI_RESTRICTIONS = ask(&self.job, JobObjectBasicUIRestrictions)?;
        let has: JOBOBJECT_EXTENDED_LIMIT_INFORMATION =
            ask(&self.job, JobObjectExtendedLimitInformation)?;
        let flags = has.BasicLimitInformation.LimitFlags;
        let leaves = JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK;
        let caps = self.caps();
        if inside == 0
            || ui.UIRestrictionsClass & NO_WINDOWS != NO_WINDOWS
            || flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE == 0
            || flags & leaves != 0
            || has.JobMemoryLimit as u64 != pages(self.limits.memory_bytes)
            || has.BasicLimitInformation.ActiveProcessLimit != self.limits.processes
            || [caps.memory, caps.processes, caps.cpus] != [Held::Blocked; 3]
        {
            return Err(other("Windows does not hold the limits as they were set"));
        }
        Ok(())
    }
}

impl Program for Run {
    fn wake(&mut self) -> io::Result<()> {
        if let Some(thread) = self.thread.take() {
            // SAFETY: our own handle of the first thread.
            if unsafe { ResumeThread(thread.as_raw_handle()) } == u32::MAX {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    fn others(&self) -> Vec<PathBuf> {
        self.profile.iter().cloned().collect()
    }

    fn output(&mut self) -> Option<(PipeReader, PipeReader)> {
        self.output.take()
    }

    fn wait(&mut self, up_to: Duration) -> io::Result<Option<i32>> {
        let ms = u32::try_from(up_to.as_millis()).unwrap_or(u32::MAX - 1);
        // SAFETY: our own handle of the process.
        match unsafe { WaitForSingleObject(self.process.as_raw_handle(), ms) } {
            WAIT_OBJECT_0 => {
                let mut code = 0u32;
                // SAFETY: as above, and room for one number.
                check(unsafe { GetExitCodeProcess(self.process.as_raw_handle(), &raw mut code) })?;
                Ok(Some(code.cast_signed()))
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(io::Error::last_os_error()),
        }
    }

    fn caps(&self) -> Caps {
        let held = |yes| if yes { Held::Blocked } else { Held::None };
        let limits = ask::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(
            &self.job,
            JobObjectExtendedLimitInformation,
        );
        let rate = ask::<JOBOBJECT_CPU_RATE_CONTROL_INFORMATION>(
            &self.job,
            JobObjectCpuRateControlInformation,
        );
        let flag = |flag| {
            limits
                .as_ref()
                .is_ok_and(|l| l.BasicLimitInformation.LimitFlags & flag != 0)
        };
        let hard = JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP;
        Caps {
            memory: held(flag(JOB_OBJECT_LIMIT_JOB_MEMORY)),
            processes: held(flag(JOB_OBJECT_LIMIT_ACTIVE_PROCESS)),
            cpus: held(rate.is_ok_and(|r| {
                // SAFETY: a number in every form of this union.
                r.ControlFlags & hard == hard
                    && unsafe { r.Anonymous.CpuRate } == share(self.limits.cpus)
            })),
        }
    }

    fn counted(&mut self) -> Counted {
        self.memory_hit |= self.messages();
        let limits = ask::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>(
            &self.job,
            JobObjectExtendedLimitInformation,
        );
        let used = ask::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>(
            &self.job,
            JobObjectBasicAccountingInformation,
        );
        let time = |n: i64| Duration::from_nanos(u64::try_from(n).unwrap_or(0).saturating_mul(100));
        Counted {
            cpu: used.as_ref().map_or(Duration::ZERO, |u| {
                time(u.TotalUserTime + u.TotalKernelTime)
            }),
            memory_peak: limits.map_or(0, |l| l.PeakJobMemoryUsed as u64),
            alive: used.ok().map(|u| u.ActiveProcesses),
            memory_hit: self.memory_hit,
            crowded: false,
        }
    }

    fn stop(&mut self) -> io::Result<()> {
        // SAFETY: our own job.
        check(unsafe { TerminateJobObject(self.job.as_raw_handle(), 1) })?;
        // Windows ends them one after the other, soon after the call.
        let begun = Instant::now();
        while begun.elapsed() < Duration::from_secs(5) {
            let used: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION =
                ask(&self.job, JobObjectBasicAccountingInformation)?;
            if used.ActiveProcesses == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

impl Run {
    /// Whether Windows said by now that memory was refused.
    fn messages(&self) -> bool {
        let (mut kind, mut key, mut data) = (0u32, 0usize, null_mut());
        let mut hit = false;
        // SAFETY: our own port, room for the three answers, no waiting. `data` is a number of a process here.
        while unsafe {
            GetQueuedCompletionStatus(
                self.port.as_raw_handle(),
                &raw mut kind,
                &raw mut key,
                &raw mut data,
                0,
            )
        } != 0
        {
            hit |= MEMORY_MESSAGES.contains(&kind);
        }
        hit
    }
}

struct Launched {
    process: OwnedHandle,
    thread: OwnedHandle,
}

/// Makes the program, asleep, inside the job and the container from its first moment.
fn launch(
    asked: &Asked,
    name: &str,
    identity: &Sid,
    marks: &[Sid; 3],
    screen: &Screen,
    job: &OwnedHandle,
    [out, err]: [PipeWriter; 2],
) -> io::Result<Launched> {
    let nothing = File::open("NUL")?;
    let handles = [
        nothing.as_raw_handle(),
        out.as_raw_handle(),
        err.as_raw_handle(),
    ];
    for handle in handles {
        // SAFETY: our own open handles.
        check(unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) })?;
    }
    let mut rows = marks.each_ref().map(|sid| SID_AND_ATTRIBUTES {
        Sid: sid.0,
        Attributes: SE_GROUP_ENABLED,
    });
    let container = SECURITY_CAPABILITIES {
        AppContainerSid: identity.0,
        Capabilities: rows.as_mut_ptr(),
        CapabilityCount: rows.len() as u32,
        Reserved: 0,
    };
    let jobs = [job.as_raw_handle()];
    let mut list = Attributes::new(4)?;
    list.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    list.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;
    list.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &container)?;
    list.set(
        PROC_THREAD_ATTRIBUTE_ALL_APPLICATION_PACKAGES_POLICY,
        &OPT_OUT_OF_ALL_PACKAGES,
    )?;

    let mut desktop = wide(&screen.name);
    // SAFETY: numbers and pointers; all zero is the empty form of both.
    let (mut start, mut made): (STARTUPINFOEXW, PROCESS_INFORMATION) =
        unsafe { (zeroed(), zeroed()) };
    start.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    start.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    [
        start.StartupInfo.hStdInput,
        start.StartupInfo.hStdOutput,
        start.StartupInfo.hStdError,
    ] = handles;
    start.StartupInfo.lpDesktop = desktop.as_mut_ptr();
    start.lpAttributeList = list.0.as_mut_ptr().cast();

    let token = lesser_token(identity)?;
    let program = wide(asked.program);
    let mut line = wide(command_line(asked.program, asked.args)?);
    let variables = variables(asked, name)?;
    let folder = wide(asked.folder);
    // SAFETY: every pointer is to something above that lives until the call is over; texts end with zero.
    check(unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            program.as_ptr(),
            line.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_UNICODE_ENVIRONMENT
                | CREATE_NO_WINDOW
                | CREATE_SUSPENDED,
            variables.as_ptr().cast(),
            folder.as_ptr(),
            (&raw const start).cast(),
            &raw mut made,
        )
    })?;
    // SAFETY: two new handles, ours alone.
    Ok(unsafe {
        Launched {
            process: OwnedHandle::from_raw_handle(made.hProcess),
            thread: OwnedHandle::from_raw_handle(made.hThread),
        }
    })
}

/// The least that programs of Windows need. No variable of the caller is handed on.
fn variables(asked: &Asked, name: &str) -> io::Result<Vec<u16>> {
    let root = system_root();
    let tmp = asked.folder.join("tmp");
    // Windows moves LOCALAPPDATA and TEMP of an app container to this place and does not make it.
    std::fs::create_dir_all(tmp.join("Packages").join(name).join(r"AC\Temp"))?;
    let shown = |path: &Path| path.to_string_lossy().into_owned();
    let mut all: Vec<(String, String)> = [
        ("HOME", shown(&tmp)),
        ("LOCALAPPDATA", shown(&tmp)),
        (
            "NUMBER_OF_PROCESSORS",
            format!("{}", asked.limits.cpus.ceil()),
        ),
        ("PATH", shown(&root.join("System32"))),
        ("PYTHONDONTWRITEBYTECODE", "1".into()),
        ("PYTHONUTF8", "1".into()),
        ("SystemRoot", shown(&root)),
        ("TEMP", shown(&tmp)),
        ("TMP", shown(&tmp)),
        ("USERPROFILE", shown(&tmp)),
        ("windir", shown(&root)),
    ]
    .map(|(k, v)| (k.to_owned(), v))
    .into();
    all.retain(|(k, _)| !asked.env.iter().any(|(own, _)| own.eq_ignore_ascii_case(k)));
    all.extend(asked.env.iter().cloned());
    all.sort_by_key(|(k, _)| k.to_uppercase());
    let mut block: Vec<u16> = all
        .iter()
        .flat_map(|(k, v)| wide(format!("{k}={v}")))
        .collect();
    block.push(0);
    Ok(block)
}

/// Program and arguments as one line, in the form that C programs take apart.
fn command_line(program: &Path, args: &[String]) -> io::Result<String> {
    let program = program
        .to_str()
        .ok_or_else(|| other("the path of the program is no text"))?;
    let mut line = format!("\"{program}\"");
    for arg in args {
        line.push(' ');
        if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '"']) {
            line.push_str(arg);
            continue;
        }
        line.push('"');
        let mut slashes = 0;
        for c in arg.chars() {
            if c == '"' {
                line.extend(std::iter::repeat_n('\\', slashes + 1));
            }
            slashes = if c == '\\' { slashes + 1 } else { 0 };
            line.push(c);
        }
        line.extend(std::iter::repeat_n('\\', slashes));
        line.push('"');
    }
    Ok(line)
}

/// The job: its limits, no windows, the end of all when our handle closes, and a port that tells of refused memory.
fn job(limits: &Limits) -> io::Result<(OwnedHandle, OwnedHandle)> {
    // SAFETY: a new job without a name.
    let job = owned(unsafe { CreateJobObjectW(null(), null()) })?;
    // SAFETY: only numbers; zero is "nothing set".
    let mut most: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    most.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_JOB_MEMORY
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    most.BasicLimitInformation.ActiveProcessLimit = limits.processes;
    most.JobMemoryLimit = usize::try_from(pages(limits.memory_bytes)).map_err(other)?;
    set(&job, JobObjectExtendedLimitInformation, &most)?;
    let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
        UIRestrictionsClass: NO_WINDOWS,
    };
    set(&job, JobObjectBasicUIRestrictions, &ui)?;
    let mut rate = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
        ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL_ENABLE | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP,
        ..Default::default()
    };
    rate.Anonymous.CpuRate = share(limits.cpus);
    set(&job, JobObjectCpuRateControlInformation, &rate)?;
    // SAFETY: a new port that belongs to no file.
    let port = owned(unsafe { CreateIoCompletionPort(INVALID_HANDLE_VALUE, null_mut(), 0, 1) })?;
    let tells = JOBOBJECT_ASSOCIATE_COMPLETION_PORT {
        CompletionKey: null_mut(),
        CompletionPort: port.as_raw_handle(),
    };
    set(&job, JobObjectAssociateCompletionPortInformation, &tells)?;
    Ok((job, port))
}

/// Whole pages: Windows keeps the limit of a job in them.
fn pages(bytes: u64) -> u64 {
    bytes & !4095
}

/// Processors as Windows counts them: parts of ten thousand of the whole computer.
fn share(cpus: f64) -> u32 {
    #[allow(
        clippy::cast_precision_loss,
        reason = "numbers of processors are small"
    )]
    let all = std::thread::available_parallelism().map_or(1.0, |n| n.get() as f64);
    #[allow(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "between 1 and 10,000"
    )]
    let share = (10_000.0 * cpus / all).clamp(1.0, 10_000.0) as u32;
    share
}

fn set<T>(job: &OwnedHandle, class: JOBOBJECTINFOCLASS, value: &T) -> io::Result<()> {
    // SAFETY: `T` is the structure of this class at every call above, with its own size.
    check(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            class,
            std::ptr::from_ref(value).cast(),
            size_of::<T>() as u32,
        )
    })
}

fn ask<T>(job: &OwnedHandle, class: JOBOBJECTINFOCLASS) -> io::Result<T> {
    // SAFETY: `T` is the structure of this class at every call above: numbers, for which zero is fine.
    unsafe {
        let mut answer: T = zeroed();
        check(QueryInformationJobObject(
            job.as_raw_handle(),
            class,
            (&raw mut answer).cast(),
            size_of::<T>() as u32,
            null_mut(),
        ))?;
        Ok(answer)
    }
}

/// The list of what a process is made with.
struct Attributes(Vec<u64>);

impl Attributes {
    fn new(most: u32) -> io::Result<Self> {
        let mut size = 0usize;
        // SAFETY: the first call only tells the size; the second gets that much room, well aligned.
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), most, 0, &raw mut size);
            let mut room = vec![0u64; size.div_ceil(8)];
            check(InitializeProcThreadAttributeList(
                room.as_mut_ptr().cast(),
                most,
                0,
                &raw mut size,
            ))?;
            Ok(Self(room))
        }
    }

    /// `value` must live until the process is made: Windows keeps only its address.
    fn set<T>(&mut self, what: u32, value: &T) -> io::Result<()> {
        // SAFETY: a list made above; the callers keep `value`.
        check(unsafe {
            UpdateProcThreadAttribute(
                self.0.as_mut_ptr().cast(),
                0,
                what as usize,
                std::ptr::from_ref(value).cast(),
                size_of_val(value),
                null_mut(),
                null(),
            )
        })
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: made in `new`.
        unsafe { DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast()) };
    }
}

/// Our token, in which the identity of the sign-in and the administrators can only refuse. The person's
/// screen is open to the sign-in and not to the account. And it opens only what is open to `INSIDE`, to everyone or
/// to all users too.
fn lesser_token(identity: &Sid) -> io::Result<OwnedHandle> {
    // SAFETY: a handle that is always there.
    let own = token_of(
        unsafe { GetCurrentProcess() },
        TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT,
    )?;
    let sign_in = token_words(&own, TokenLogonSid)?;
    let administrators = sid(BUILTIN_ADMINISTRATORS)?;
    // SAFETY: `TokenLogonSid` answers with TOKEN_GROUPS: a number, then rows; there is one for a sign-in.
    let refuse = unsafe {
        let groups = &*sign_in
            .as_ptr()
            .cast::<windows_sys::Win32::Security::TOKEN_GROUPS>();
        if groups.GroupCount == 0 {
            return Err(other("this sign-in has no identity"));
        }
        [groups.Groups[0].Sid, administrators.0].map(|sid| SID_AND_ATTRIBUTES {
            Sid: sid,
            Attributes: 0,
        })
    };
    let names = [sid(INSIDE)?, sid(EVERYONE)?, sid(ALL_USERS)?];
    let only = names.each_ref().map(|sid| SID_AND_ATTRIBUTES {
        Sid: sid.0,
        Attributes: 0,
    });
    let mut less = null_mut();
    // SAFETY: two and three rows, whose identities live in `sign_in`, `administrators` and `names`.
    check(unsafe {
        CreateRestrictedToken(
            own.as_raw_handle(),
            DISABLE_MAX_PRIVILEGE,
            2,
            refuse.as_ptr(),
            0,
            null(),
            only.len() as u32,
            only.as_ptr(),
            &raw mut less,
        )
    })?;
    let less = owned(less)?;
    // What the program makes without a word about rights, it must be able to open again.
    let own = Security::new(&format!(
        "D:(A;;GA;;;{})(A;;GA;;;SY)(A;;GA;;;{})(A;;GA;;;{INSIDE})",
        own_account()?,
        identity.text()?
    ))?;
    let (mut there, mut usual, mut list) = (0, 0, null_mut());
    // SAFETY: rights that live until the end of this function, and room for every answer.
    check(unsafe {
        GetSecurityDescriptorDacl(
            own.0.lpSecurityDescriptor,
            &raw mut there,
            &raw mut list,
            &raw mut usual,
        )
    })?;
    let usual = TOKEN_DEFAULT_DACL { DefaultDacl: list };
    // SAFETY: Windows copies the list, which lives in `own`.
    check(unsafe {
        SetTokenInformation(
            less.as_raw_handle(),
            TokenDefaultDacl,
            (&raw const usual).cast(),
            size_of::<TOKEN_DEFAULT_DACL>() as u32,
        )
    })?;
    Ok(less)
}

/// Whether a program with this token would be let in where only these two may read.
fn enters(token: &OwnedHandle, [one, two]: [&str; 2]) -> io::Result<bool> {
    const READ: u32 = 1;
    let door = Security::new(&format!("O:SYG:SYD:(A;;{READ};;;{one})(A;;{READ};;;{two})"))?;
    let mapping = GENERIC_MAPPING {
        GenericRead: READ,
        GenericWrite: 2,
        GenericExecute: 4,
        GenericAll: 7,
    };
    let mut same = null_mut();
    // SAFETY: a handle of ours; the copy is only good for asking.
    check(unsafe {
        DuplicateTokenEx(
            token.as_raw_handle(),
            TOKEN_QUERY,
            null(),
            SecurityIdentification,
            TokenImpersonation,
            &raw mut same,
        )
    })?;
    let same = owned(same)?;
    let mut privileges = PRIVILEGE_SET::default();
    let mut size = size_of::<PRIVILEGE_SET>() as u32;
    let (mut given, mut yes) = (0, 0);
    // SAFETY: rights that live until the call is over, and room for every answer.
    check(unsafe {
        AccessCheck(
            door.0.lpSecurityDescriptor,
            same.as_raw_handle(),
            READ,
            &raw const mapping,
            &raw mut privileges,
            &raw mut size,
            &raw mut given,
            &raw mut yes,
        )
    })?;
    Ok(yes != 0)
}

fn token_of(process: HANDLE, rights: u32) -> io::Result<OwnedHandle> {
    let mut token = null_mut();
    // SAFETY: a process of ours, room for one handle.
    check(unsafe { OpenProcessToken(process, rights, &raw mut token) })?;
    owned(token)
}

/// An answer of a token, as aligned words.
fn token_words(token: &OwnedHandle, class: i32) -> io::Result<Vec<u64>> {
    let mut size = 0u32;
    // SAFETY: the first call only tells the size; the second gets at least that much.
    unsafe {
        GetTokenInformation(token.as_raw_handle(), class, null_mut(), 0, &raw mut size);
        let mut room = vec![0u64; (size as usize).div_ceil(8).max(1)];
        let have = u32::try_from(room.len() * 8).map_err(other)?;
        check(GetTokenInformation(
            token.as_raw_handle(),
            class,
            room.as_mut_ptr().cast(),
            have,
            &raw mut size,
        ))?;
        Ok(room)
    }
}

/// The account that runs this program, as text.
fn own_account() -> io::Result<String> {
    // SAFETY: as in `lesser_token`.
    let token = token_of(unsafe { GetCurrentProcess() }, TOKEN_QUERY)?;
    let user = token_words(&token, TokenUser)?;
    // SAFETY: `TokenUser` answers with TOKEN_USER, whose identity lies behind it in the same room.
    let sid = unsafe {
        (*user
            .as_ptr()
            .cast::<windows_sys::Win32::Security::TOKEN_USER>())
        .User
        .Sid
    };
    text_of(sid)
}

/// Look at the attributes of the station and use its table of short texts. Measured on Windows Server 2025 and
/// Windows 11: without the second one `user32` does not load, and with it Python's `ctypes` and `ssl`.
const STATION_RIGHTS: u32 = 0x20022;

/// A window station that is never shown and a desktop in it for one run.
struct Screen {
    name: String,
    station: isize,
    desktop: isize,
}

impl Screen {
    fn new(name: &str, who: &str, station_mark: &str) -> io::Result<Self> {
        let me = own_account()?;
        // Without an administrator Windows names the station, one for each sign-in, so runs share it and not
        // the desktop. So a run gets as little as programs need: not the clipboard, not the pictures, not the
        // names of the desktops. Two runs at once can leave each other short texts there. The mark is the same for all runs,
        // since the rights of a station that is there already are not changed by the call.
        let rights = Security::new(&format!(
            "D:P(A;;GA;;;{me})(A;;{STATION_RIGHTS:#x};;;{station_mark})(A;;{STATION_RIGHTS:#x};;;{INSIDE})"
        ))?;
        // SAFETY: rights that live until the call is over; the same for the desktop below. The station of this
        // program is changed for one call and put back; no other thread makes windows.
        unsafe {
            let station = CreateWindowStationW(null(), 0, 0x37F, &raw const rights.0);
            if station.is_null() {
                return Err(io::Error::last_os_error());
            }
            let mut screen = Self {
                name: String::new(),
                station: station as isize,
                desktop: 0,
            };
            let mut text = [0u16; 256];
            check(GetUserObjectInformationW(
                station,
                UOI_NAME,
                text.as_mut_ptr().cast(),
                size_of_val(&text) as u32,
                null_mut(),
            ))?;
            let length = text.iter().position(|c| *c == 0).unwrap_or(text.len());
            screen.name = format!("{}\\{name}", String::from_utf16_lossy(&text[..length]));
            let rights = Security::new(&format!(
                "D:P(A;;GA;;;{me})(A;;0x1FF;;;{who})(A;;0x1FF;;;{INSIDE})"
            ))?;
            let before = GetProcessWindowStation();
            check(SetProcessWindowStation(station))?;
            let wide = wide(name);
            let desktop =
                CreateDesktopW(wide.as_ptr(), null(), null(), 0, 0x1FF, &raw const rights.0);
            let made = if desktop.is_null() {
                Err(io::Error::last_os_error())
            } else {
                screen.desktop = desktop as isize;
                Ok(())
            };
            check(SetProcessWindowStation(before))?;
            made.map(|()| screen)
        }
    }
}

impl Drop for Screen {
    fn drop(&mut self) {
        // SAFETY: made in `new` and closed once; nothing of the run is left that uses them.
        unsafe {
            if self.desktop != 0 {
                CloseDesktop(self.desktop as *mut c_void);
            }
            CloseWindowStation(self.station as *mut c_void);
        }
    }
}

/// Who may open something that is about to be made.
struct Security(SECURITY_ATTRIBUTES);

impl Security {
    fn new(sddl: &str) -> io::Result<Self> {
        let text = wide(sddl);
        let mut made = null_mut();
        // SAFETY: a text that ends with zero, room for one address.
        check(unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                text.as_ptr(),
                1,
                &raw mut made,
                null_mut(),
            )
        })?;
        Ok(Self(SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: made,
            bInheritHandle: 0,
        }))
    }
}

impl Drop for Security {
    fn drop(&mut self) {
        // SAFETY: Windows made it for us to free.
        unsafe { LocalFree(self.0.lpSecurityDescriptor) };
    }
}

/// An identity that Windows made for us, freed with `LocalFree`.
struct Sid(PSID);

impl Sid {
    fn text(&self) -> io::Result<String> {
        text_of(self.0)
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: made by a call that says so.
        unsafe { LocalFree(self.0) };
    }
}

fn sid(text: &str) -> io::Result<Sid> {
    let text = wide(text);
    let mut sid = null_mut();
    // SAFETY: a text that ends with zero, room for one address.
    check(unsafe { ConvertStringSidToSidW(text.as_ptr(), &raw mut sid) })?;
    Ok(Sid(sid))
}

fn text_of(sid: PSID) -> io::Result<String> {
    let mut text = null_mut();
    // SAFETY: an identity that lives; the text ends with zero and is freed here.
    unsafe {
        check(ConvertSidToStringSidW(sid, &raw mut text))?;
        let mut length = 0;
        while *text.add(length) != 0 {
            length += 1;
        }
        let shown = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(shown)
    }
}

/// The identity that stands for a mark, also for one of our own.
fn capability(name: &str) -> io::Result<Sid> {
    let name = wide(name);
    let (mut groups, mut group_count, mut sids, mut count) = (null_mut(), 0u32, null_mut(), 0u32);
    // SAFETY: a text that ends with zero, room for the answers; what is not kept is freed.
    unsafe {
        check(DeriveCapabilitySidsFromName(
            name.as_ptr(),
            &raw mut groups,
            &raw mut group_count,
            &raw mut sids,
            &raw mut count,
        ))?;
        for i in 0..group_count as usize {
            LocalFree(*groups.add(i));
        }
        LocalFree(groups.cast());
        let first = if count == 0 { null_mut() } else { *sids };
        for i in 1..count as usize {
            LocalFree(*sids.add(i));
        }
        LocalFree(sids.cast());
        if first.is_null() {
            return Err(other("Windows gave no identity for a mark"));
        }
        Ok(Sid(first))
    }
}

/// The app identity of one run, with the profile without which Windows starts nothing for it.
struct Identity {
    name: Vec<u16>,
    sid: Container,
}

impl Identity {
    fn new(name: &str) -> io::Result<Self> {
        let name = wide(name);
        let mut sid = null_mut();
        // SAFETY: texts that end with zero, room for one address.
        let result = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                null(),
                0,
                &raw mut sid,
            )
        };
        if result < 0 {
            return Err(other(format!("Windows made no app identity ({result:#x})")));
        }
        Ok(Self {
            name,
            sid: Container(Sid(sid)),
        })
    }
}

impl Drop for Identity {
    fn drop(&mut self) {
        // SAFETY: a text that ends with zero.
        unsafe { DeleteAppContainerProfile(self.name.as_ptr()) };
    }
}

/// An identity that is freed with `FreeSid` and not with `LocalFree`.
struct Container(Sid);

impl std::ops::Deref for Container {
    type Target = Sid;
    fn deref(&self) -> &Sid {
        &self.0
    }
}

impl Drop for Container {
    fn drop(&mut self) {
        // SAFETY: made by `CreateAppContainerProfile`. The `Sid` within then frees an empty address: nothing.
        unsafe { FreeSid(self.0.0) };
        self.0.0 = null_mut();
    }
}

/// Rights of one run on its own folders, taken back at the end.
struct Rights {
    who: String,
    folders: Vec<PathBuf>,
}

impl Rights {
    fn allow(&mut self, folder: &Path, what: &str) -> io::Result<()> {
        self.folders.push(folder.to_owned());
        let [run, inside] = [&self.who, INSIDE].map(|who| format!("*{who}:{what}"));
        icacls(folder, &["/grant", &run, &inside])
    }
}

impl Drop for Rights {
    fn drop(&mut self) {
        for folder in &self.folders {
            let run = format!("*{}", self.who);
            let _ = icacls(folder, &["/remove", &run, &format!("*{INSIDE}")]);
        }
    }
}

/// Opens a folder of libraries to our mark, once; later runs find the rights already there.
fn open_library(folder: &Path, mark: &str) -> io::Result<()> {
    let there = rights_of(folder)?;
    if [mark, INSIDE]
        .iter()
        .all(|who| there.contains(&format!(";;;{who})")))
    {
        return Ok(());
    }
    let [mark, inside] = [mark, INSIDE].map(|who| format!("*{who}:(OI)(CI)RX"));
    icacls(folder, &["/grant", &mark, &inside])
}

/// Who may do what with a folder, in the short form of Windows, which is the same in every language.
fn rights_of(folder: &Path) -> io::Result<String> {
    let folder = wide(folder);
    let (mut all, mut text) = (null_mut(), null_mut());
    // SAFETY: a text that ends with zero and room for one address each; both are freed once. The text that
    // comes ends with zero.
    unsafe {
        let error = GetNamedSecurityInfoW(
            folder.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &raw mut all,
        );
        if error != 0 {
            return Err(io::Error::from_raw_os_error(error.cast_signed()));
        }
        let told = check(ConvertSecurityDescriptorToStringSecurityDescriptorW(
            all,
            SDDL_REVISION_1,
            DACL_SECURITY_INFORMATION,
            &raw mut text,
            null_mut(),
        ));
        LocalFree(all);
        told?;
        let mut length = 0;
        while *text.add(length) != 0 {
            length += 1;
        }
        let rights = String::from_utf16_lossy(std::slice::from_raw_parts(text, length));
        LocalFree(text.cast());
        Ok(rights)
    }
}

fn icacls(folder: &Path, what: &[&str]) -> io::Result<()> {
    // `/L`: a link in the folder is changed itself, never what it leads to.
    let told = Command::new(tool("icacls"))
        .arg(folder)
        .args(what)
        .args(["/L", "/Q"])
        .creation_flags(CREATE_NO_WINDOW)
        .output()?;
    if told.status.success() {
        return Ok(());
    }
    let why = String::from_utf8_lossy(&told.stderr).trim().to_owned();
    Err(other(format!(
        "the rights on {} could not be set: {why}",
        folder.display()
    )))
}

/// An object that is gone as soon as this helper ends, however it ends. A run cannot make one with this name.
fn sign_of_life(name: &str) -> io::Result<OwnedHandle> {
    let rights = Security::new(&format!("D:P(A;;GA;;;{})", own_account()?))?;
    let name = wide(format!("Global\\{name}"));
    // SAFETY: a text that ends with zero, rights that live until the call is over; the error is read at once.
    let (sign, before) = unsafe {
        let sign = CreateMutexW(&raw const rights.0, 0, name.as_ptr());
        (sign, GetLastError() == ERROR_ALREADY_EXISTS)
    };
    let sign = owned(sign)?;
    if before {
        return Err(other("somebody else holds the name of this run"));
    }
    Ok(sign)
}

/// `false` only when Windows says that there is no such object. Every other answer counts as alive.
fn may_be_alive(name: &str) -> bool {
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let name = wide(format!("Global\\{name}"));
    // SAFETY: a text that ends with zero; the error is read at once.
    unsafe {
        let handle = OpenMutexW(SYNCHRONIZE, 0, name.as_ptr());
        if handle.is_null() {
            return GetLastError() != ERROR_FILE_NOT_FOUND;
        }
        drop(OwnedHandle::from_raw_handle(handle));
    }
    true
}

/// Told by Windows itself: a variable of the caller could name another folder, and so another system.
fn system_root() -> PathBuf {
    let mut text = [0u16; 260];
    // SAFETY: room for as many letters as said.
    let length =
        unsafe { GetSystemWindowsDirectoryW(text.as_mut_ptr(), text.len() as u32) } as usize;
    if length == 0 || length > text.len() {
        return PathBuf::from(r"C:\Windows");
    }
    PathBuf::from(OsString::from_wide(&text[..length]))
}

/// By its full path: a bare name would also be looked for in the current folder.
fn tool(name: &str) -> PathBuf {
    system_root().join("System32").join(format!("{name}.exe"))
}

/// A name that nobody guesses. The standard library takes the keys of these from the system.
fn random() -> String {
    let part = || RandomState::new().hash_one(std::process::id());
    format!("{:016x}{:016x}", part(), part())
}

fn wide(text: impl AsRef<OsStr>) -> Vec<u16> {
    text.as_ref().encode_wide().chain([0]).collect()
}

fn owned(handle: HANDLE) -> io::Result<OwnedHandle> {
    if handle.is_null() || handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: a new handle, ours alone.
    Ok(unsafe { OwnedHandle::from_raw_handle(handle) })
}

fn check(good: i32) -> io::Result<()> {
    if good == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

/// Puts the name of the step before the words of Windows.
fn at(step: &str) -> impl FnOnce(io::Error) -> io::Error {
    move |e| other(format!("{step}: {e}"))
}

fn other(why: impl Into<Box<dyn std::error::Error + Send + Sync>>) -> io::Error {
    io::Error::other(why)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn arguments_come_out_as_they_went_in() -> io::Result<()> {
        let args = ["a", "", "a b", r#"say "x""#, r"c:\a b\", r#"\\""#].map(String::from);
        assert_eq!(
            command_line(Path::new("p.exe"), &args)?,
            r#""p.exe" a "" "a b" "say \"x\"" "c:\a b\\" "\\\\\"""#
        );
        Ok(())
    }
}
