# How to update the safe place

One rule: **a new version starts as "not proven" everywhere, and each system gets it only after the same attack tests are green there.** Until then the old version stays on that system.

## What can change

| Part | Who looks after it | What we do |
|---|---|---|
| Windows (AppContainer, job, desktop) | Microsoft, by the person's own updates | Nothing to ship. After a new build of Windows the place says "not proven" there until the tests have run on it |
| Bubblewrap, systemd, Linux | The distribution | Nothing to ship. `check` tries it at every start |
| Seatbelt, `sandbox-exec` (macOS) | Apple, by the person's own updates | Nothing to ship. `check` tries it at every start. A new **main** version of macOS (15, 26) says "not proven" until the tests have run on it; a small update does not, so run the tests again when one comes out |
| `windows-sys`, `winapi-util`, `rustix`, `serde`, `serde_json` | Their projects | A new number in `Cargo.toml` and `Cargo.lock` |
| `ql-place` itself | We | A new version |
| All of one system's part | – | Another file behind `src/system/mod.rs`. Nothing else knows what stands below |

## Steps
1. Change the number (`version` in `Cargo.toml`, always; the dependency, if it is one). Build: `cargo update -p NAME --precise NUMBER`, then `cargo test --features trial`.
2. Leave `proven.json` alone. Its lines name the number of the code they were made for (`code`, from `build.rs`: all of `src`, `Cargo.toml`, `Cargo.lock`), so they do not count for the new one, also when somebody forgets step 1.
3. Push the change and start the workflow `attacks` by hand. It runs on throw-away machines only.
4. For each system with a green `judge`, add one line to `proven.json`:
   `{"system": "ubuntu-22.04-x86_64", "program": "0.2.0", "code": "…", "result": "https://github.com/…/actions/runs/…"}`. The name of the system and the code are the ones that `ql-place check` prints there. This line is the only change allowed after the tests.
5. Build without the feature `trial` and ship it. **Where a system is red, that system keeps the old program**: the app takes the path of the helper as a setting, one for each system.

## When a test is red
- **`attack got through`**: the new version is not taken on that system. If the old version is open too, its line in `proven.json` goes as well, at once.
- **`control failed`** or **`harness broke`**: nothing is known. Mend the test, never the list of expectations alone; then run again.
- A gap goes into the list of known gaps only with its reason, and, where a person should know it before a start, into `NOT_COVERED` of that system. Whether a system with a known gap counts as proven is a decision of the people who ship it.

## If the project below should be replaced
Write a new file for the face in `src/system/mod.rs` (`ready`, `start`, `clean`, `name`, `memory`, `STRENGTH`, `NOT_COVERED`), change the number, and follow the same steps. The app, its lines and the attack tests stay as they are.
