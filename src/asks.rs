//! Requests of a run to the internet. The run has no network: it writes `ask/<n>.json`, with n = 1, 2, 3 …,
//! the app decides and fetches, and `answer/<n>.json` appears, which the run can only read. No socket,
//! no pipe, nothing that a program could speak past us.

use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::folder::Folder;

/// Most bytes of one request.
pub const LARGEST: u64 = 16 << 10;
/// Most requests of one run.
pub const MOST: u32 = 1000;
/// Most levels of a request. The app reads it inside a line of its own, and its reader has an end too.
const DEEPEST: usize = 32;
/// Looks at a file that is no JSON yet: it may be half written.
const PATIENCE: u32 = 40;

/// What a look at the next request gave.
#[derive(Debug, PartialEq)]
pub enum Next {
    /// None.
    Nothing,
    /// One, with its number.
    Ask(u32, serde_json::Value),
    /// One that cannot be taken; an answer that says so is already there.
    Refused(u32),
}

/// The two folders of one run.
#[derive(Debug)]
pub struct Asks {
    ask: PathBuf,
    answer: PathBuf,
    /// The number that comes next.
    next: u32,
    looked: u32,
    /// Asked and not answered.
    open: Vec<u32>,
}

impl Asks {
    /// For a run that begins.
    #[must_use]
    pub fn new(run: &Path) -> Self {
        Self {
            ask: run.join("ask"),
            answer: run.join("answer"),
            next: 1,
            looked: 0,
            open: vec![],
        }
    }

    /// Looks for the next request.
    ///
    /// # Errors
    /// An answer cannot be written.
    pub fn look(&mut self) -> io::Result<Next> {
        let n = self.next;
        if n > MOST {
            return Ok(Next::Nothing);
        }
        let why = match self.read(n) {
            // Not there, or not to be opened while the program still writes it.
            Read1::Away => return Ok(Next::Nothing),
            Read1::Good(request) => {
                (self.next, self.looked) = (n + 1, 0);
                self.open.push(n);
                return Ok(Next::Ask(n, request));
            }
            Read1::Half if self.looked < PATIENCE => {
                self.looked += 1;
                return Ok(Next::Nothing);
            }
            Read1::Half => "The request is not one JSON object.",
            Read1::Bad(why) => why,
        };
        (self.next, self.looked) = (n + 1, 0);
        self.open.push(n);
        let error = serde_json::json!({ "error": { "kind": "bad_input", "message": why } });
        self.answer(n, &error)?;
        Ok(Next::Refused(n))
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

    /// Where a fetched file goes. It is copied there before the answer, so that whoever sees the answer
    /// finds it.
    #[must_use]
    pub fn data(&self, n: u32) -> PathBuf {
        self.answer.join(format!("{n}.data"))
    }

    /// Puts an answer where the run can read it.
    ///
    /// # Errors
    /// Nobody asked with this number, or it cannot be written.
    pub fn answer(&mut self, n: u32, answer: &serde_json::Value) -> io::Result<()> {
        let Some(at) = self.open.iter().position(|open| *open == n) else {
            return Err(io::Error::other(format!("nobody waits for answer {n}")));
        };
        let half = self.answer.join(format!("{n}.half"));
        fs::write(&half, serde_json::to_vec(answer)?)?;
        fs::rename(half, self.answer.join(format!("{n}.json")))?;
        self.open.swap_remove(at);
        Ok(())
    }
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

    fn asks() -> io::Result<(tempfile::TempDir, Asks)> {
        let run = tempfile::tempdir()?;
        fs::create_dir(run.path().join("ask"))?;
        fs::create_dir(run.path().join("answer"))?;
        let asks = Asks::new(run.path());
        Ok((run, asks))
    }

    #[test]
    fn a_request_is_handed_out_once_and_answered_once() -> io::Result<()> {
        let (run, mut asks) = asks()?;
        assert_eq!(asks.look()?, Next::Nothing);
        fs::write(run.path().join("ask/1.json"), r#"{"request":"show"}"#)?;
        assert_eq!(asks.look()?, Next::Ask(1, json!({"request":"show"})));
        assert_eq!(asks.look()?, Next::Nothing);
        let file = run.path().join("fetched");
        fs::write(&file, "bytes")?;
        fs::copy(&file, asks.data(1))?;
        asks.answer(1, &json!({"ok":{}}))?;
        assert_eq!(
            fs::read_to_string(run.path().join("answer/1.data"))?,
            "bytes"
        );
        assert_eq!(
            fs::read_to_string(run.path().join("answer/1.json"))?,
            r#"{"ok":{}}"#
        );
        assert!(asks.answer(1, &json!({})).is_err());
        assert!(asks.answer(2, &json!({})).is_err());
        Ok(())
    }

    #[test]
    fn half_a_request_is_waited_for_and_then_refused() -> io::Result<()> {
        let (run, mut asks) = asks()?;
        fs::write(run.path().join("ask/1.json"), r#"{"request":"#)?;
        for _ in 0..PATIENCE {
            assert_eq!(asks.look()?, Next::Nothing);
        }
        assert_eq!(asks.look()?, Next::Refused(1));
        assert!(fs::read_to_string(run.path().join("answer/1.json"))?.contains("bad_input"));
        Ok(())
    }

    #[test]
    fn a_request_that_is_too_long_or_a_folder_is_refused() -> io::Result<()> {
        let (run, mut asks) = asks()?;
        let long = format!(
            r#"{{"a":"{}"}}"#,
            "x".repeat(usize::try_from(LARGEST).map_err(io::Error::other)?)
        );
        fs::write(run.path().join("ask/1.json"), long)?;
        assert_eq!(asks.look()?, Next::Refused(1));
        fs::hard_link(run.path().join("ask/1.json"), run.path().join("ask/2.json"))?;
        assert_eq!(asks.look()?, Next::Refused(2));
        let deep = format!(r#"{{"a":{}{}}}"#, "[".repeat(100), "]".repeat(100));
        fs::write(run.path().join("ask/3.json"), deep)?;
        assert_eq!(asks.look()?, Next::Refused(3));
        Ok(())
    }
}
