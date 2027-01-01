# Attacks on the safe place

Small harmless programs that **try** to break out of the place that `ql-place` makes. Everything they go for is made by the test on the same machine and carries a random mark: files, listeners, pipes, a window, a clipboard text, one variable. They read nothing of anybody, send nothing out of the machine and use no published exploit.

**They run only on throw-away machines: GitHub's hosted ones, and the inside of Windows Sandbox.** Everything that attacks refuses by itself anywhere else (`guard.py`), and has its own ceiling of bytes, processes and seconds. On your own computer only the tests of the pure parts run, in the folder `attacks`: `python -B -m unittest discover -s tests`.

## Three places, compared
| Case | Where | Why |
|---|---|---|
| `without` | No protection at all | Shows that the attempt is real: it must reach its target |
| `whole` | **`ql-place`, a build with the feature `trial`** | This is what is judged |
| Every other case | A second, simpler place written for these tests, with one or two protections taken out | Shows that the attack notices a missing protection. The helper has no switch that weakens it, so it cannot be used for this |

The build for trials differs from the one that ships in one thing: whose code it takes.

## The words
| Word | Means |
|---|---|
| `held` | Tried in the place and refused **by an expected answer**; the same attempt reached its target without protection in the same job; the controls worked |
| `open` | The target was reached |
| `proves nothing` | It failed without protection too, or was refused in a way that is not listed: it may be a mistake of the test |
| `not tested` | No whole answer |

`expected.py` holds the expected refusals and the **known gaps**, each for one exact system. It was written before the helper's first run, so the first runs will probably be red in places. Then each red line is looked at by itself: a new way of refusing may be added, a target that was reached may not.

`judge` ends with 0 (green), 10 (an attack got through), 11 (a control failed) or 12 (the harness broke). Only 10 says something about the place.

## What is not shown
- **Windows 10, and Windows 11 on x86-64.** The hosted x86-64 machines are servers. The one hosted Windows 11 has an ARM processor; it shows the rules of a desktop Windows, not the build for x86-64.
- **A managed laptop,** Windows Home, a second person signed in, a real screen with a person at it.
- **An ordinary account at a desk.** Hosted programs run as administrator. The job `windows-ordinary-account` makes an account without these rights on the throw-away machine and starts the attacks as that one, but by a second sign-in, not from a desktop.
- Fedora, and Ubuntu 24.04 with a rule that lets Bubblewrap work.
- The way to the internet. A run has no network; what a caller does with a request is outside these tests.
- Faults of the kernel, and published exploits.

## In Windows Sandbox

For a build of Windows that GitHub does not host. The sandbox uses the Windows of the computer that opens it, and is
deleted when it closes. `sandbox/open.ps1` copies the suite, the helper and Python into one folder, writes the settings
(no network, clipboard, graphics, microphone, camera or printer; that folder to read, one for the results to write) and opens
it. `sandbox/inside.ps1` does one step and closes it: `harmless` first, then `administrator`, then `ordinary`.

The catch measures six facts there, and all must hold: the firmware is that of a virtual machine, the sandbox's own
account has its folder, there is no way to another machine, the shared programs cannot be changed, the folder for
results is there, and the computer's name is not that of the one that opened it. The programs inside the place see too
little for that, so they get a ticket from the catch that ends after two minutes. On GitHub it is the same, and there too the machine
must be a virtual one: the variables alone open nothing.

There is no network, so an administrator gives the loopback device the address `10.77.0.1`, and the attack on the
"own address" goes there. Files in the results folder were written beside attacks: read them as text, start none.
