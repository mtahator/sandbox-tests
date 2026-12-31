//! What Linux and macOS share.
#![allow(
    unsafe_code,
    reason = "a line that was left open is known only by its number"
)]

use std::fs;
use std::os::fd::BorrowedFd;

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
