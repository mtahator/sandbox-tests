//! The whole program, spoken to in lines as the app does. Only harmless programs run here: they print, write
//! to their own folder, wait, and ask. None tries to reach anything; that is the attack suite, and it runs
//! on throw-away machines only.
#![allow(clippy::unwrap_used, clippy::panic, reason = "a test")]

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

struct Helper {
    child: Child,
    to: Option<ChildStdin>,
    from: BufReader<ChildStdout>,
}

impl Helper {
    fn new() -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_ql-place"))
            .arg("run")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        Self {
            to: child.stdin.take(),
            from: BufReader::new(child.stdout.take().unwrap()),
            child,
        }
    }

    fn tell(&mut self, line: &Value) {
        writeln!(self.to.as_ref().unwrap(), "{line}").unwrap();
    }

    /// The next line of this kind; `usage` in between is passed over.
    fn hear(&mut self, kind: &str) -> Value {
        loop {
            let mut line = String::new();
            assert!(
                self.from.read_line(&mut line).unwrap() > 0,
                "no `{kind}` came"
            );
            let said: Value = serde_json::from_str(&line).unwrap();
            if said["say"] == kind {
                return said;
            }
            assert_eq!(said["say"], "usage", "in place of `{kind}`: {said}");
        }
    }
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[cfg(windows)]
fn shell(windows: &str, _linux: &str) -> (Value, Value) {
    let root = std::env::var("SystemRoot").unwrap();
    (
        json!(format!(r"{root}\System32\cmd.exe")),
        json!(["/d", "/c", windows]),
    )
}
#[cfg(not(windows))]
fn shell(_windows: &str, linux: &str) -> (Value, Value) {
    (json!("/bin/bash"), json!(["-c", linux]))
}

fn asked(folder: &Path, who: &str, (program, args): (Value, Value), wall_ms: u64) -> Value {
    json!({ "do": "run", "version": 1, "who": who, "folder": folder, "program": program, "args": args,
        "limits": { "wall_ms": wall_ms, "memory_bytes": 256 << 20, "cpus": 1.0, "processes": 16,
            "disk_bytes": 10 << 20 } })
}

#[test]
fn code_of_an_agent_does_not_run_on_a_system_that_is_not_proven() {
    let told = Command::new(env!("CARGO_BIN_EXE_ql-place"))
        .arg("check")
        .output()
        .unwrap();
    let check: Value = serde_json::from_slice(&told.stdout).unwrap();
    if check["proven"] == true {
        eprintln!("NOT TRIED: {} is proven", check["system"]);
        return;
    }
    let run = tempfile::tempdir().unwrap();
    let mut helper = Helper::new();
    helper.tell(&asked(
        run.path(),
        "agent",
        shell("echo hello", "echo hello"),
        10_000,
    ));
    let end = helper.hear("ended");
    assert_eq!(end["reason"], "launch");
    assert!(
        end["message"].as_str().unwrap().contains("not been proven"),
        "{end}"
    );
    assert!(!run.path().join("out").exists(), "nothing was made");
}

#[test]
fn a_first_line_that_is_not_understood_starts_nothing() {
    let mut helper = Helper::new();
    helper.tell(&json!({ "do": "run", "surprise": true }));
    assert_eq!(helper.hear("ended")["reason"], "launch");
}

/// Here the place is ready or it says why; nothing starts without it.
#[cfg(feature = "trial")]
mod trial {
    use super::*;

    fn ready() -> bool {
        let told = Command::new(env!("CARGO_BIN_EXE_ql-place"))
            .arg("check")
            .output()
            .unwrap();
        let check: Value = serde_json::from_slice(&told.stdout).unwrap();
        assert_eq!(check["trial"], true);
        if check["ready"] == true {
            return true;
        }
        eprintln!("NOT TRIED, no place here: {}", check["why_not"]);
        // Then a start must say so too, and no program may run.
        let run = tempfile::tempdir().unwrap();
        let mut helper = Helper::new();
        helper.tell(&asked(
            run.path(),
            "trial",
            shell("echo x> out\\made", "echo x > out/made"),
            10_000,
        ));
        assert_eq!(helper.hear("ended")["reason"], "launch");
        assert!(!run.path().join("out/made").exists());
        // A machine that must have a place says so, or a broken place would look like a missing one.
        assert!(
            std::env::var_os("QL_MUST_BE_READY").is_none(),
            "{}",
            check["why_not"]
        );
        false
    }

    #[test]
    fn a_harmless_program_prints_reads_and_writes() {
        if !ready() {
            return;
        }
        let run = tempfile::tempdir().unwrap();
        fs::create_dir(run.path().join("in")).unwrap();
        fs::write(run.path().join("in/a.txt"), "given").unwrap();
        let mut helper = Helper::new();
        let program = shell(
            r"echo hello& type in\a.txt> out\made.txt& exit 3",
            "echo hello; cat in/a.txt > out/made.txt; exit 3",
        );
        helper.tell(&asked(run.path(), "trial", program, 20_000));
        let started = helper.hear("started");
        let held = if cfg!(target_os = "macos") {
            "watched"
        } else {
            "blocked"
        };
        assert_eq!(started["limits"]["memory_bytes"], held);
        assert_eq!(started["limits"]["processes"], held);
        let end = helper.hear("ended");
        assert_eq!(
            (&end["reason"], &end["code"]),
            (&json!("exit"), &json!(3)),
            "{end}"
        );
        assert_eq!(
            fs::read_to_string(run.path().join("out/made.txt")).unwrap(),
            "given"
        );
        assert_eq!(
            fs::read_to_string(run.path().join("log/stdout.log"))
                .unwrap()
                .trim(),
            "hello"
        );
        assert!(end["started_ms"].as_i64().unwrap() <= end["ended_ms"].as_i64().unwrap());
        let kept = fs::read(run.path().join("log/end.json")).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&kept).unwrap()["code"], 3);
        assert!(!run.path().join("tmp").exists(), "nothing of `tmp` stays");
        assert!(
            end["usage"]["memory_peak_bytes"].as_u64().unwrap() > 0,
            "{end}"
        );

        // The same folder a second time: one start, one execution.
        let mut again = Helper::new();
        again.tell(&asked(run.path(), "trial", shell("echo", "echo"), 20_000));
        assert!(
            again.hear("ended")["message"]
                .as_str()
                .unwrap()
                .contains("before")
        );
    }

    #[test]
    fn time_that_is_over_ends_it() {
        if !ready() {
            return;
        }
        let run = tempfile::tempdir().unwrap();
        let mut helper = Helper::new();
        let wait = shell(
            "for /L %i in (0,0,1) do @rem",
            "while :; do sleep 0.1; done",
        );
        helper.tell(&asked(run.path(), "trial", wait, 1_500));
        helper.hear("started");
        let begun = Instant::now();
        let end = helper.hear("ended");
        assert_eq!(
            (&end["reason"], &end["limit"]),
            (&json!("limit"), &json!("wall_ms")),
            "{end}"
        );
        assert!(begun.elapsed() < Duration::from_secs(8));
    }

    #[test]
    fn stop_ends_it_and_so_does_an_app_that_is_gone() {
        if !ready() {
            return;
        }
        for by_word in [true, false] {
            let run = tempfile::tempdir().unwrap();
            let mut helper = Helper::new();
            let wait = shell(
                "for /L %i in (0,0,1) do @rem",
                "while :; do sleep 0.1; done",
            );
            helper.tell(&asked(run.path(), "trial", wait, 60_000));
            helper.hear("started");
            if by_word {
                helper.tell(&json!({ "do": "stop" }));
            } else {
                helper.to = None;
            }
            assert_eq!(helper.hear("ended")["reason"], "asked");
        }
    }

    /// The program writes its own small clock. After the helper was killed, the clock must stand still.
    #[test]
    fn a_killed_helper_takes_its_program_with_it() {
        if !ready() {
            return;
        }
        let run = tempfile::tempdir().unwrap();
        let mut helper = Helper::new();
        let clock = shell(
            "for /L %i in (0,0,1) do @echo x> out\\clock.txt",
            "while :; do date +%s%N > out/clock.txt; sleep 0.05; done",
        );
        helper.tell(&asked(run.path(), "trial", clock, 60_000));
        helper.hear("started");
        let file = run.path().join("out/clock.txt");
        let begun = Instant::now();
        while !file.exists() && begun.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(file.exists(), "the clock never went");
        helper.child.kill().unwrap();
        helper.child.wait().unwrap();
        std::thread::sleep(Duration::from_secs(1));
        let at = fs::metadata(&file).unwrap().modified().unwrap();
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!(
            fs::metadata(&file).unwrap().modified().unwrap(),
            at,
            "it still goes"
        );
    }

    #[test]
    fn a_request_goes_out_and_its_answer_comes_in() {
        if !ready() {
            return;
        }
        let run = tempfile::tempdir().unwrap();
        let mut helper = Helper::new();
        let program = shell(
            r"echo {}> ask\1.json& for /L %i in (0,0,1) do @if exist answer\1.json (type answer\1.json> out\got.json& type answer\1.data> out\got.data& exit 0)",
            "echo '{}' > ask/1.json; until [ -e answer/1.json ]; do sleep 0.05; done; cat answer/1.json > out/got.json; cat answer/1.data > out/got.data",
        );
        helper.tell(&asked(run.path(), "trial", program, 20_000));
        helper.hear("started");
        let ask = helper.hear("ask");
        assert_eq!((&ask["n"], &ask["request"]), (&json!(1), &json!({})));
        let fetched = tempfile::NamedTempFile::new().unwrap();
        fs::write(fetched.path(), "bytes").unwrap();
        helper.tell(
            &json!({ "do": "answer", "n": 1, "answer": { "ok": {} }, "file": fetched.path() }),
        );
        assert_eq!(helper.hear("ended")["code"], 0);
        let got = |name: &str| fs::read_to_string(run.path().join("out").join(name)).unwrap();
        assert_eq!(
            (got("got.json").as_str(), got("got.data").as_str()),
            (r#"{"ok":{}}"#, "bytes")
        );
    }

    fn all_sixty(helper: &mut Helper, run: &Path) {
        for n in 1..=60 {
            let mut line = String::new();
            while !line.contains(r#""say":"ask""#) {
                line.clear();
                let read = helper.from.read_line(&mut line).unwrap();
                let words =
                    |name| fs::read_to_string(run.join("log").join(name)).unwrap_or_default();
                assert!(
                    read > 0 && !line.contains(r#""say":"ended""#),
                    "request {n} did not come: {line}{}{}",
                    words("stdout.log"),
                    words("stderr.log")
                );
            }
        }
    }

    /// Many requests at once: 60 of 15 KB, more than a pipe holds.
    fn many(run: &Path, wall_ms: u64) -> Helper {
        fs::create_dir(run.join("in")).unwrap();
        fs::write(
            run.join("in/a.json"),
            json!({ "q": "x".repeat(15_000) }).to_string(),
        )
        .unwrap();
        let mut helper = Helper::new();
        let program = shell(
            r"(for /L %i in (1,1,60) do @copy in\a.json ask\%i.json)& for /L %i in (0,0,1) do @rem",
            "for i in {1..60}; do cat in/a.json > ask/$i.json; done; while :; do sleep 0.1; done",
        );
        helper.tell(&asked(run, "trial", program, wall_ms));
        helper.hear("started");
        helper
    }

    #[test]
    fn an_app_that_does_not_read_holds_up_nothing() {
        if !ready() {
            return;
        }
        let run = tempfile::tempdir().unwrap();
        let mut helper = many(run.path(), 3_000);
        std::thread::sleep(Duration::from_secs(8));
        // How many a busy machine writes in that time is not the question, only that a pipe does not hold them.
        let (mut asks, mut end) = (0, Value::Null);
        while end.is_null() {
            let mut line = String::new();
            assert!(helper.from.read_line(&mut line).unwrap() > 0, "no end came");
            let said: Value = serde_json::from_str(&line).unwrap();
            match said["say"].as_str() {
                Some("ask") => asks += 1,
                Some("ended") => end = said,
                _ => {}
            }
        }
        assert!(asks >= 5, "only {asks} requests came");
        assert_eq!(end["limit"], "wall_ms", "{end}");
        let took = end["ended_ms"].as_i64().unwrap() - end["started_ms"].as_i64().unwrap();
        assert!(took < 7_000, "{end}");
    }

    #[test]
    fn a_stop_does_not_wait_behind_answers() {
        if !ready() {
            return;
        }
        let run = tempfile::tempdir().unwrap();
        let mut helper = many(run.path(), 60_000);
        all_sixty(&mut helper, run.path());
        let begun = Instant::now();
        for n in 1..=60 {
            helper.tell(&json!({ "do": "answer", "n": n, "answer": { "ok": {} } }));
        }
        helper.tell(&json!({ "do": "stop" }));
        assert_eq!(helper.hear("ended")["reason"], "asked");
        assert!(
            begun.elapsed() < Duration::from_millis(2_500),
            "{:?}",
            begun.elapsed()
        );
    }
}
