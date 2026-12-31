# What the program is built with

No source file of another project lies in this repository. The rules for macOS (`src/system/macos.sb`) and the way to use them were written by us after reading those of [openai/codex](https://github.com/openai/codex) (Apache-2.0), which name [Chromium](https://chromium.googlesource.com/chromium/src/) (BSD-3-Clause) as their own model. Cargo fetches these packages, at the versions and checksums of `Cargo.lock`:

| Package | Licence | In the program or for building and tests |
|---|---|---|
| `serde`, `serde_core`, `serde_json`, `itoa` | MIT or Apache-2.0 | in it |
| `memchr` | Unlicense or MIT | in it |
| `zmij` | MIT | in it |
| `winapi-util` | Unlicense or MIT | in it, Windows |
| `windows-sys`, `windows-link` | MIT or Apache-2.0 | in it, Windows |
| `rustix` | Apache-2.0 with LLVM exception, or Apache-2.0, or MIT | in it, Linux and macOS |
| `linux-raw-sys` | the same | in it, Linux |
| `bitflags` | MIT or Apache-2.0 | in it, Linux and macOS |
| `errno`, `libc` | MIT or Apache-2.0 | in it, macOS |
| Rust's standard library | MIT or Apache-2.0 | in it |
| `serde_derive`, `proc-macro2`, `quote`, `syn` | MIT or Apache-2.0 | building |
| `unicode-ident` | (MIT or Apache-2.0) and Unicode-3.0 | building |
| `tempfile`, `fastrand`, `getrandom`, `cfg-if`, `once_cell` | MIT or Apache-2.0 | tests |
| `r-efi` | MIT, Apache-2.0 or LGPL-2.1-or-later; we take MIT | tests, never compiled here |

Whoever hands on a built program must hand on the notices of the packages in it.

Used and not contained: [Bubblewrap](https://github.com/containers/bubblewrap) (LGPL-2.0-or-later), systemd, Python and the parts of Windows, each as the system brings it. The workflow uses `actions/checkout` (MIT), fixed by its hash.
