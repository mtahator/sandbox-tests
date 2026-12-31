# ql-place

A small program that runs one other program in a safe place: no network, only the folders it was given, limits for time, memory, processors, processes and disk, and an end that takes everything with it. It speaks with its caller in lines of JSON, so a crash or a hang here never touches the caller.

**State: proven on six systems** by [one run of the attack tests](https://github.com/mtahator/sandbox-tests/actions/runs/53047004920) on one version of the code (the list names its number): Ubuntu 22.04 (x86-64), Windows Server 2022 and 2025 (x86-64), Windows 11 build 26200 (arm64), macOS 15 (Apple and Intel processors). On each Windows an administrator and an ordinary account were tried. On every other system, also **another build of Windows 11 or one on x86-64**, the program refuses code of an agent until the same tests are green there ([`attacks`](attacks/README.md)). Attacks that are known to stay open, and those that prove nothing, stand in `KNOWN` of [`expected.py`](attacks/expected.py).

## What stands below

| System | Made of | Kind |
|---|---|---|
| Windows 10 and 11 | A less-privileged AppContainer, a job object, a window station and desktop of its own, a token that can only refuse and opens nothing that is open to the person alone. All of it is Windows itself; no administrator, account, service or firewall rule | border |
| Linux, x86-64 | The system's [Bubblewrap](https://github.com/containers/bubblewrap), a scope of the user's systemd, a filter for system calls | separation |
| macOS, by its main version | Rules of Seatbelt that refuse everything they do not name, through the system's `sandbox-exec`; a guard that ends the run if the helper is killed | separation |

Where the place cannot be made, or the limits of memory and processes (on Windows also of processors) cannot be read back, nothing runs; on macOS there are no such limits to read back, only that the program stands under its rules. A limit of processors that Linux does not hold is reported as `none`. There is no way around that and no switch for it.

**macOS holds less.** It has nothing that keeps a group of processes together. Memory and processes are looked at every few milliseconds, and a run that uses more is ended (`watched`); for a moment it can use more, and a program that was quicker than the watch is reported as over its limit afterwards. Processors are not limited at all (`none`), a run only gets less right to them. Apple calls `sandbox-exec` deprecated and does not document its language of rules, so an update of macOS may change it; it still ships, and `openai/codex` and Chromium build on the same rules. Locks and shared memory with a name are refused, since they stay after a run: the pools of Python's `multiprocessing` do not work there, and old builds of OpenMP may not start.

**Small things a program will notice on Windows:** there are no sockets, so `asyncio` cannot be imported; and on Windows Server `NUL` cannot be opened by its name (`>nul`, `os.devnull`), which works on Windows 11.

## Use

```
ql-place check      one line: ready or not and why, proven or not, what a run can reach all the same
ql-place run        reads lines, the first one says what to run
ql-place clean      takes away what a killed helper left
```

```
> {"do":"run","version":1,"who":"agent","folder":"/runs/7","program":"/env/bin/python3","args":["code/main.py"],
   "libraries":["/env"],"limits":{"wall_ms":60000,"memory_bytes":1073741824,"cpus":1,"processes":32,"disk_bytes":104857600}}
< {"say":"started","limits":{…how each one is held…},"not_covered":[…]}
< {"say":"ask","n":1,"request":{…}}
> {"do":"answer","n":1,"answer":{…},"file":"/store/abc"}
> {"do":"stop"}
< {"say":"ended","reason":"exit","code":0,…}
```

Each `run` line is one line; it is broken here to be read. The full list is [`src/words.rs`](src/words.rs).

**The folder of a run.** The caller lays `code`, `in`, `own` and `params.json`; the program reads them and cannot change them. The helper makes `out`, `tmp` and `ask`, which the program may write, `answer`, which it may only read, and `log`, which it never sees. A folder is used once.

**Asking for the internet.** The program has no network. It writes `ask/<n>.json.part` and renames it to `ask/<n>.json`; the caller decides, and the answer comes as `answer/<n>.json`, a fetched file as `answer/<n>.data`. What a program asks is data and may lie.

**The end.** When the caller goes away, the run ends. When the helper is killed, Windows closes the job and Bubblewrap dies with its parent, so the program ends too.

## What it changes on Windows
A profile of the run's identity (a folder below `%LOCALAPPDATA%\Packages` and its entry in the person's registry), removed at the end or by `clean`; rights of that identity on the run's own folder, taken back at the end; and a reading right on each folder in `libraries` for a mark of our own and for the name `DIALUP` (whoever signed in through a telephone line), which stays. The run's own folder is open to that name too while it runs: the program may open only what is open to it, to everyone or to all users, and so not the person's settings. After a killed helper, rights of its dead identity may stay on that run's own folder.

## Licence
The files here are our own: [LICENSE.md](LICENSE.md). What the program is built with: [THIRD-PARTY.md](THIRD-PARTY.md).

## Update
[`UPDATE.md`](UPDATE.md): a new version, the same tests, and the old version stays where they fail.
