//! Gives the program a number of its own code. `proven.json` names it, so a green run of the attack tests counts for
//! the code that was tried and for no other. It finds a change that nobody thought of; it is no signature.

use std::path::{Path, PathBuf};
use std::{env, fs, io};

fn main() -> io::Result<()> {
    let root = PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").unwrap_or_default());
    let mut files = vec!["Cargo.lock".into(), "Cargo.toml".into(), "build.rs".into()];
    below(&root, "src", &mut files)?;
    files.sort();
    let mut sum = Sum(0xcbf2_9ce4_8422_2325);
    for file in &files {
        println!("cargo::rerun-if-changed={file}");
        let text = fs::read(root.join(file))?;
        // Git may give another end of line on Windows.
        let text: Vec<u8> = text.into_iter().filter(|b| *b != b'\r').collect();
        sum.part(file.as_bytes());
        sum.part(&text);
    }
    println!("cargo::rerun-if-changed=src");
    // Another Bubblewrap than that of the system is another place.
    println!("cargo::rerun-if-env-changed=QL_PLACE_BWRAP");
    if let Ok(path) = env::var("QL_PLACE_BWRAP") {
        sum.part(path.as_bytes());
    }
    println!("cargo::rustc-env=QL_PLACE_CODE={:016x}", sum.0);
    Ok(())
}

/// All files below a folder, as names from the root with `/`.
fn below(root: &Path, folder: &str, files: &mut Vec<String>) -> io::Result<()> {
    for entry in fs::read_dir(root.join(folder))? {
        let entry = entry?;
        let name = format!("{folder}/{}", entry.file_name().to_string_lossy());
        if entry.file_type()?.is_dir() {
            below(root, &name, files)?;
        } else {
            files.push(name);
        }
    }
    Ok(())
}

/// FNV-1a over parts, each with its length before it.
struct Sum(u64);

impl Sum {
    fn part(&mut self, bytes: &[u8]) {
        for byte in (bytes.len() as u64).to_le_bytes().iter().chain(bytes) {
            self.0 = (self.0 ^ u64::from(*byte)).wrapping_mul(0x0100_0000_01b3);
        }
    }
}
