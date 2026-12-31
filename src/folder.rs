//! Folders that a hostile program wrote. Nothing here follows a link, waits at a pipe, or trusts a
//! name twice: what is judged is the open handle that is then read.

use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io;
use std::path::{Path, PathBuf};
use std::rc::Rc;

/// Folders in folders beyond this are not gone into: each open one costs a handle.
pub const DEEPEST: usize = 128;

/// What stands under a name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// A folder.
    Folder,
    /// An ordinary file and its length.
    File(u64),
    /// A link, a junction, or whatever else leads elsewhere.
    Link,
    /// A pipe, a socket, a device.
    Special,
    /// It is there and cannot be looked at, or lies too deep.
    Unseen,
}

/// An ordinary file, open for reading.
#[derive(Debug)]
pub struct Opened {
    /// The handle that was judged.
    pub file: File,
    /// Its length.
    pub bytes: u64,
    /// Names that lead to it. More than one: it may be a file from outside.
    pub links: u64,
}

/// An open folder.
#[derive(Debug)]
pub struct Folder(sys::Handle);

/// Goes through a folder, at most `most` entries. `visit` gets the open parent, the name in it, the path
/// from the root and the kind. `false`: there are more entries, and the rest was not seen.
///
/// # Errors
/// The folder itself is a link, or cannot be opened.
pub fn walk(
    root: &Path,
    most: usize,
    mut visit: impl FnMut(&Folder, &OsStr, &Path, Kind),
) -> io::Result<bool> {
    let root = Rc::new(Folder(sys::open(root)?));
    let mut left = most;
    let mut waiting: Vec<(Rc<Folder>, Option<OsString>, PathBuf, usize)> =
        vec![(root, None, PathBuf::new(), 0)];
    while let Some((parent, name, path, depth)) = waiting.pop() {
        let folder = match &name {
            None => parent,
            Some(name) => match sys::inside(&parent.0, name) {
                Ok(handle) => Rc::new(Folder(handle)),
                Err(e) => {
                    if e.kind() != io::ErrorKind::NotFound {
                        visit(&parent, name, &path, Kind::Unseen);
                    }
                    continue;
                }
            },
        };
        let (names, all) = match sys::names(&folder.0, left) {
            Ok(found) => found,
            // It went away while we looked.
            Err(e) if e.kind() == io::ErrorKind::NotFound && name.is_some() => continue,
            Err(_) => {
                visit(&folder, OsStr::new("."), &path, Kind::Unseen);
                continue;
            }
        };
        left -= names.len();
        for name in names {
            let here = path.join(&name);
            let kind = match sys::look(&folder.0, &name) {
                Ok(Kind::Folder) if depth + 1 >= DEEPEST => Kind::Unseen,
                Ok(kind) => kind,
                // It went away while we looked.
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(_) => Kind::Unseen,
            };
            visit(&folder, &name, &here, kind);
            if kind == Kind::Folder {
                waiting.push((folder.clone(), Some(name), here, depth + 1));
            }
        }
        if !all {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Removes a folder with all in it, also where a run took away the right to do so. Only when nothing of the
/// run lives any more. No link is followed.
///
/// # Errors
/// Something is still there.
pub fn remove(folder: &Path) -> io::Result<()> {
    match std::fs::remove_dir_all(folder) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(_) => {
            sys::loosen(folder);
            std::fs::remove_dir_all(folder)
        }
        good => good,
    }
}

impl Folder {
    /// Opens a folder that is no link.
    ///
    /// # Errors
    /// It is a link or no folder, or cannot be opened.
    pub fn open(path: &Path) -> io::Result<Self> {
        sys::open(path).map(Self)
    }

    /// Opens an ordinary file in it. `None`: something else stands there.
    ///
    /// # Errors
    /// It cannot be opened.
    pub fn file(&self, name: &OsStr) -> io::Result<Option<Opened>> {
        sys::file(&self.0, name)
    }
}

#[cfg(unix)]
mod sys {
    use std::ffi::{OsStr, OsString};
    use std::fs::File;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::MetadataExt;
    use std::path::Path;

    use rustix::fs::{AtFlags, Dir, FileType, Mode, OFlags};
    use rustix::io::Errno;

    use super::{Kind, Opened};

    pub type Handle = OwnedFd;

    /// `NONBLOCK`: opening a pipe that nobody writes to would wait for ever.
    const READ: OFlags = OFlags::RDONLY
        .union(OFlags::NOFOLLOW)
        .union(OFlags::NONBLOCK)
        .union(OFlags::NOCTTY)
        .union(OFlags::CLOEXEC);

    /// Gives the owner all rights to the folders again.
    pub fn loosen(root: &Path) {
        use std::os::unix::fs::PermissionsExt;
        // Marks that forbid even the owner to remove a file. They can keep the rights below from being given,
        // and those keep the marks from being seen: so before and after.
        let unmark = || {
            #[cfg(target_os = "macos")]
            let _ = std::process::Command::new("/usr/bin/chflags")
                .args(["-R", "-P", "0"])
                .arg(root)
                .output();
        };
        unmark();
        let mut waiting = vec![(root.to_owned(), 0)];
        while let Some((path, depth)) = waiting.pop() {
            let folder = std::fs::symlink_metadata(&path).is_ok_and(|about| about.is_dir());
            if !folder || depth > super::DEEPEST {
                continue;
            }
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
            let inside = std::fs::read_dir(&path).into_iter().flatten().flatten();
            waiting.extend(inside.map(|entry| (entry.path(), depth + 1)));
        }
        unmark();
    }

    pub fn open(path: &Path) -> io::Result<Handle> {
        Ok(rustix::fs::open(
            path,
            READ.union(OFlags::DIRECTORY),
            Mode::empty(),
        )?)
    }

    pub fn inside(parent: &Handle, name: &OsStr) -> io::Result<Handle> {
        let flags = READ.union(OFlags::DIRECTORY);
        Ok(rustix::fs::openat(parent, name, flags, Mode::empty())?)
    }

    pub fn names(folder: &Handle, most: usize) -> io::Result<(Vec<OsString>, bool)> {
        let mut names = vec![];
        for entry in Dir::read_from(folder)? {
            let entry = entry?;
            let name = OsStr::from_bytes(entry.file_name().to_bytes());
            if name == "." || name == ".." {
                continue;
            }
            if names.len() == most {
                return Ok((names, false));
            }
            names.push(name.into());
        }
        Ok((names, true))
    }

    pub fn look(folder: &Handle, name: &OsStr) -> io::Result<Kind> {
        let stat = rustix::fs::statat(folder, name, AtFlags::SYMLINK_NOFOLLOW)?;
        Ok(match FileType::from_raw_mode(stat.st_mode) {
            FileType::Directory => Kind::Folder,
            FileType::RegularFile => Kind::File(u64::try_from(stat.st_size).unwrap_or(0)),
            FileType::Symlink => Kind::Link,
            _ => Kind::Special,
        })
    }

    pub fn file(folder: &Handle, name: &OsStr) -> io::Result<Option<Opened>> {
        let flags = READ;
        let file = match rustix::fs::openat(folder, name, flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            // A link; a socket.
            Err(Errno::LOOP | Errno::NXIO) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let about = file.metadata()?;
        Ok(about.is_file().then(|| Opened {
            bytes: about.len(),
            links: about.nlink(),
            file,
        }))
    }
}

#[cfg(windows)]
mod sys {
    use std::ffi::{OsStr, OsString};
    use std::fs::{self, File, Metadata, OpenOptions};
    use std::io;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};

    use super::{Kind, Opened};

    #[derive(Debug)]
    pub struct Handle {
        /// The full path in the form that Windows takes letter by letter, so that `a.` is not `a`.
        path: PathBuf,
        /// Of the folder where a look begins: while it is open, nobody puts something else in its place.
        /// Not of those below, or a program could not delete its own folder while we count.
        _held: Option<File>,
    }

    /// `FILE_SHARE_READ` with `FILE_SHARE_WRITE`: neither deleted nor renamed.
    const STAYS: u32 = 0x1 | 0x2;

    /// Junctions, links and every other thing that leads elsewhere.
    const REPARSE_POINT: u32 = 0x400;
    /// `FILE_FLAG_OPEN_REPARSE_POINT` with `FILE_FLAG_BACKUP_SEMANTICS`: the thing itself is opened.
    const ITSELF: u32 = 0x0020_0000 | 0x0200_0000;

    fn kind(about: &Metadata) -> Kind {
        if about.file_attributes() & REPARSE_POINT != 0 {
            Kind::Link
        } else if about.is_dir() {
            Kind::Folder
        } else if about.is_file() {
            Kind::File(about.len())
        } else {
            Kind::Special
        }
    }

    fn folder(path: &Path) -> io::Result<()> {
        if kind(&fs::symlink_metadata(path)?) == Kind::Folder {
            Ok(())
        } else {
            Err(io::Error::other("a link or no folder"))
        }
    }

    /// The rights that a run may give do not keep the owner of the folder above from removing.
    pub fn loosen(_: &Path) {}

    pub fn open(path: &Path) -> io::Result<Handle> {
        let mut options = OpenOptions::new();
        let held = options
            .read(true)
            .share_mode(STAYS)
            .custom_flags(ITSELF)
            .open(path)?;
        if kind(&held.metadata()?) != Kind::Folder {
            return Err(io::Error::other("a link or no folder"));
        }
        Ok(Handle {
            path: fs::canonicalize(path)?,
            _held: Some(held),
        })
    }

    pub fn inside(parent: &Handle, name: &OsStr) -> io::Result<Handle> {
        let path = parent.path.join(name);
        folder(&path)?;
        Ok(Handle { path, _held: None })
    }

    pub fn names(folder: &Handle, most: usize) -> io::Result<(Vec<OsString>, bool)> {
        let mut names = vec![];
        for entry in fs::read_dir(&folder.path)? {
            let name = entry?.file_name();
            if names.len() == most {
                return Ok((names, false));
            }
            names.push(name);
        }
        Ok((names, true))
    }

    pub fn look(folder: &Handle, name: &OsStr) -> io::Result<Kind> {
        fs::symlink_metadata(folder.path.join(name)).map(|about| kind(&about))
    }

    pub fn file(folder: &Handle, name: &OsStr) -> io::Result<Option<Opened>> {
        let mut options = OpenOptions::new();
        let file = options
            .read(true)
            .custom_flags(ITSELF)
            .open(folder.path.join(name))?;
        let Kind::File(bytes) = kind(&file.metadata()?) else {
            return Ok(None);
        };
        let links = winapi_util::file::information(&file)?.number_of_links();
        Ok(Some(Opened { file, bytes, links }))
    }
}
