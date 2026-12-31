//! What a program prints. We read a pipe and write the file: a program that held the file itself could
//! empty it afterwards.

use std::io::{Read, Write};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;

/// Most bytes kept of one stream.
pub const KEPT: u64 = 64 << 20;
/// After the end of a run its pipe must close within this. If not, something of it still lives.
pub const CLOSES: Duration = Duration::from_secs(3);

/// Reads to the end on a thread of its own and keeps the first `most` bytes; the rest is read and thrown
/// away, so that the program is not held up. What was written to comes back when the pipe closes.
#[must_use]
pub fn keep<W: Write + Send + 'static>(
    mut from: Box<dyn Read + Send>,
    mut to: W,
    most: u64,
) -> Receiver<W> {
    let (tx, rx) = channel();
    // If there is no thread, the other end of the channel is gone, and that is seen.
    let _ = std::thread::Builder::new().spawn(move || {
        // A full disk ends the log and not the reading.
        let _ = std::io::copy(&mut (&mut from).take(most), &mut to);
        if std::io::copy(&mut from, &mut std::io::sink()).is_ok_and(|rest| rest > 0) {
            let _ = to.write_all(b"\n[There was more. It was not kept.]\n");
        }
        let _ = to.flush();
        let _ = tx.send(to);
    });
    rx
}
