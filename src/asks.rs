//! Requests of a run to the internet. The run has no network: it writes `ask/<n>.json`, with n = 1, 2, 3 …,
//! the app decides and fetches, and `answer/<n>.json` appears, which the run can only read. No socket,
//! no pipe, nothing that a program could speak past us.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, Sender, channel, sync_channel};
use std::time::Duration;

use crate::folder::Folder;

/// Most bytes of one request.
pub const LARGEST: u64 = 16 << 10;
/// Most requests of one run.
pub const MOST: u32 = 1000;
/// Most levels of a request. The app reads it inside a line of its own, and its reader has an end too.
const DEEPEST: usize = 32;
/// Looks at a file that is no JSON yet: it may be half written.
const PATIENCE: u32 = 40;
/// Between two looks for a request.
const PAUSE: Duration = Duration::from_millis(50);

/// A request with its number, or why it cannot be taken.
pub type Asked = (u32, Result<serde_json::Value, &'static str>);

/// Reads the requests of one run. The files belong to the program, and it can hold up whoever opens one, for ever
/// on Windows. So this works on a thread of its own ([`Reader::listen`]), and nothing that ends the run waits for it.
#[derive(Debug)]
pub struct Reader {
    ask: PathBuf,
    /// The number that comes next.
    next: u32,
    looked: u32,
}

impl Reader {
    /// For a run that begins.
    #[must_use]
    pub fn new(run: &Path) -> Self {
        Self {
            ask: run.join("ask"),
            next: 1,
            looked: 0,
        }
    }

    /// Looks again and again until nobody listens or all requests came, of which the last is number [`MOST`].
    ///
    /// # Errors
    /// The system gives no thread.
    pub fn listen(mut self) -> io::Result<Receiver<Asked>> {
        let (tx, rx) = sync_channel(16);
        std::thread::Builder::new().spawn(move || {
            while self.next <= MOST {
                let Some(asked) = self.look() else {
                    std::thread::sleep(PAUSE);
                    continue;
                };
                if tx.send(asked).is_err() {
                    return;
                }
            }
        })?;
        Ok(rx)
    }

    /// Looks for the next request.
    fn look(&mut self) -> Option<Asked> {
        let n = self.next;
        let found = match self.read(n) {
            // Not there, or not to be opened while the program still writes it.
            Read1::Away => return None,
            Read1::Good(request) => Ok(request),
            Read1::Half if self.looked < PATIENCE => {
                self.looked += 1;
                return None;
            }
            Read1::Half => Err("The request is not one JSON object."),
            Read1::Bad(why) => Err(why),
        };
        (self.next, self.looked) = (n + 1, 0);
        Some((n, found))
    }

    fn read(&self, n: u32) -> Read1 {
        let name = format!("{n}.json");
        let Ok(folder) = Folder::open(&self.ask) else {
            return Read1::Away;
        };
        let opened = match folder.file(OsStr::new(&name)) {
            Ok(Some(opened)) => opened,
            Ok(None) => return Read1::Bad("The request is not an ordinary file."),
            Err(_) => return Read1::Away,
        };
        if opened.links > 1 {
            return Read1::Bad("The request has a second name.");
        }
        let mut text = vec![];
        if opened
            .file
            .take(LARGEST + 1)
            .read_to_end(&mut text)
            .is_err()
        {
            return Read1::Half;
        }
        if text.len() as u64 > LARGEST {
            return Read1::Bad("The request is too long.");
        }
        match serde_json::from_slice::<serde_json::Value>(&text) {
            Ok(request) if request.is_object() && deeper(&request, DEEPEST) => {
                Read1::Bad("The request has too many levels.")
            }
            Ok(request) if request.is_object() => Read1::Good(request),
            _ => Read1::Half,
        }
    }
}

/// One answer for the run. `file`: a fetched file that belongs to it.
#[derive(Debug)]
pub struct Answer {
    /// Number of the request.
    pub n: u32,
    /// What the run reads.
    pub answer: serde_json::Value,
    /// Copied beside it first, so that whoever sees the answer finds it.
    pub file: Option<PathBuf>,
}

/// Writes the answers of one run, one after the other, on a thread of its own: a file may be large, and the
/// program may open what is written and hold it up. What comes back are only errors.
///
/// # Errors
/// The system gives no thread.
pub fn post(run: &Path) -> io::Result<(Sender<Answer>, Receiver<io::Error>)> {
    let folder = run.join("answer");
    let (tx, answers) = channel::<Answer>();
    let (wrong, errors) = channel();
    std::thread::Builder::new().spawn(move || {
        for one in answers {
            if let Err(e) = write(&folder, one)
                && wrong.send(e).is_err()
            {
                return;
            }
        }
    })?;
    Ok((tx, errors))
}

fn write(folder: &Path, one: Answer) -> io::Result<()> {
    let n = one.n;
    let brought = one
        .file
        .map(|file| fs::copy(file, folder.join(format!("{n}.data"))));
    let answer = match brought {
        Some(Err(_)) => refusal("not_available", "The file could not be brought."),
        _ => one.answer,
    };
    let half = folder.join(format!("{n}.half"));
    fs::write(&half, serde_json::to_vec(&answer)?)?;
    fs::rename(half, folder.join(format!("{n}.json")))
}

/// An answer that says no.
#[must_use]
pub fn refusal(kind: &str, message: &str) -> serde_json::Value {
    serde_json::json!({ "error": { "kind": kind, "message": message } })
}

/// Whether it has more levels than these. Its reader took it, so it has few enough to be gone through.
fn deeper(what: &serde_json::Value, levels: usize) -> bool {
    match what {
        serde_json::Value::Array(all) => {
            levels == 0 || all.iter().any(|one| deeper(one, levels - 1))
        }
        serde_json::Value::Object(all) => {
            levels == 0 || all.values().any(|one| deeper(one, levels - 1))
        }
        _ => false,
    }
}

enum Read1 {
    Away,
    Half,
    Bad(&'static str),
    Good(serde_json::Value),
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn reader() -> io::Result<(tempfile::TempDir, Reader)> {
        let run = tempfile::tempdir()?;
        fs::create_dir(run.path().join("ask"))?;
        fs::create_dir(run.path().join("answer"))?;
        let reader = Reader::new(run.path());
        Ok((run, reader))
    }

    fn refused(asked: Option<&Asked>, number: u32) -> bool {
        matches!(asked, Some((n, Err(_))) if *n == number)
    }

    #[test]
    fn a_request_is_handed_out_once() -> io::Result<()> {
        let (run, mut reader) = reader()?;
        assert_eq!(reader.look(), None);
        fs::write(run.path().join("ask/1.json"), r#"{"request":"show"}"#)?;
        assert_eq!(reader.look(), Some((1, Ok(json!({"request":"show"})))));
        assert_eq!(reader.look(), None);
        Ok(())
    }

    #[test]
    fn an_answer_comes_after_its_file_or_says_that_there_is_none() -> io::Result<()> {
        let (run, _) = reader()?;
        let file = run.path().join("fetched");
        fs::write(&file, "bytes")?;
        let (answers, errors) = post(run.path())?;
        for (n, file) in [(1, file), (2, run.path().join("gone"))] {
            let answer = json!({"ok":{}});
            let one = Answer {
                n,
                answer,
                file: Some(file),
            };
            answers.send(one).map_err(io::Error::other)?;
        }
        drop(answers);
        assert!(errors.recv().is_err(), "all is written, and no error came");
        let text = |name| fs::read_to_string(run.path().join("answer").join(name));
        assert_eq!(text("1.data")?, "bytes");
        assert_eq!(text("1.json")?, r#"{"ok":{}}"#);
        assert!(text("2.json")?.contains("not_available"));
        Ok(())
    }

    #[test]
    fn half_a_request_is_waited_for_and_then_refused() -> io::Result<()> {
        let (run, mut reader) = reader()?;
        fs::write(run.path().join("ask/1.json"), r#"{"request":"#)?;
        for _ in 0..PATIENCE {
            assert_eq!(reader.look(), None);
        }
        assert!(refused(reader.look().as_ref(), 1));
        Ok(())
    }

    #[test]
    fn a_request_that_is_too_long_or_has_two_names_is_refused() -> io::Result<()> {
        let (run, mut reader) = reader()?;
        let long = format!(
            r#"{{"a":"{}"}}"#,
            "x".repeat(usize::try_from(LARGEST).map_err(io::Error::other)?)
        );
        fs::write(run.path().join("ask/1.json"), long)?;
        assert!(refused(reader.look().as_ref(), 1));
        fs::hard_link(run.path().join("ask/1.json"), run.path().join("ask/2.json"))?;
        assert!(refused(reader.look().as_ref(), 2));
        let deep = format!(r#"{{"a":{}{}}}"#, "[".repeat(100), "]".repeat(100));
        fs::write(run.path().join("ask/3.json"), deep)?;
        assert!(refused(reader.look().as_ref(), 3));
        Ok(())
    }
}
