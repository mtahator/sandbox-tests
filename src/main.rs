//! `ql-place check`: one line that says whether this computer has a safe place.
//! `ql-place run`: reads lines from the app, the first one `run`, and tells what happens in lines.
//! `ql-place clean`: takes away what a killed helper left.

use std::io::{BufRead, Write};
use std::process::ExitCode;
use std::sync::mpsc;
use std::time::Duration;

use ql_place::words::{Do, End, Reason, Say};
use ql_place::{run, system};

/// So long an app that does not read may take for the last lines. The end stands in `log/end.json` too.
const LAST: Duration = Duration::from_secs(30);

fn line(what: &impl serde::Serialize) -> bool {
    let Ok(mut text) = serde_json::to_string(what) else {
        return false;
    };
    text.push('\n');
    let mut out = std::io::stdout().lock();
    out.write_all(text.as_bytes())
        .and_then(|()| out.flush())
        .is_ok()
}

fn main() -> ExitCode {
    let good = match std::env::args().nth(1).as_deref() {
        Some("check") => line(&run::check()),
        Some("clean") => {
            system::clean();
            true
        }
        Some("run") => hold(),
        // Not for people: `run` starts it on macOS, to end the program if `run` itself is killed.
        #[cfg(target_os = "macos")]
        Some("guard") => std::env::args().nth(2).is_some_and(|id| system::guard(&id)),
        _ => {
            eprintln!("Usage: ql-place check | run | clean");
            false
        }
    };
    if good {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn hold() -> bool {
    let (tx, rx) = mpsc::channel();
    // Ends with the program. A line that is not understood closes the channel, and that ends the run.
    std::thread::spawn(move || {
        for line in std::io::stdin().lock().lines().map_while(Result::ok) {
            let Ok(what) = serde_json::from_str::<Do>(&line) else {
                eprintln!("ql-place: a line was not understood");
                return;
            };
            if tx.send(what).is_err() {
                return;
            }
        }
    });
    if let Ok(Do::Run(asked)) = rx.recv() {
        // An app that reads slowly must not hold up the clock and the stop, so the lines have a thread of their own.
        // What waits is small: at most 1000 requests, and a line about the usage every two seconds.
        let (say, lines) = mpsc::channel::<Say>();
        let (done, over) = mpsc::channel::<()>();
        std::thread::spawn(move || {
            // A line that cannot be written means that the app is gone; its end of our input tells the same.
            while lines.recv().is_ok_and(|say| line(&say)) {}
            drop(done);
        });
        run::run(&asked, &rx, &mut |what| {
            let _ = say.send(what);
        });
        drop(say);
        let _ = over.recv_timeout(LAST);
        true
    } else {
        line(&Say::Ended(End::new(
            Reason::Launch,
            "The first line must say what to run.",
        )));
        false
    }
}
