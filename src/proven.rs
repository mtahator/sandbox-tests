//! On which systems the attack tests have passed. The list is part of the program: nobody can switch it on
//! from outside, and a new version starts with what its own tests have shown.

use serde::Deserialize;

/// One green run of the attack suite.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Passed {
    /// System, as [`crate::system::name`] gives it.
    system: String,
    /// Version of this program.
    program: String,
    /// Where the result can be read.
    #[allow(dead_code, reason = "for people; it must be there")]
    result: String,
}

/// Whether the tests have passed for this system and this very version. A broken list proves nothing.
#[must_use]
pub fn proven(system: &str) -> bool {
    within(
        include_str!("../proven.json"),
        system,
        env!("CARGO_PKG_VERSION"),
    )
}

fn within(list: &str, system: &str, program: &str) -> bool {
    serde_json::from_str::<Vec<Passed>>(list).is_ok_and(|all| {
        all.iter()
            .any(|p| p.system == system && p.program == program && !p.result.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::within;

    const LIST: &str =
        r#"[{"system":"ubuntu-22.04-x86_64","program":"0.1.0","result":"https://example.org/1"}]"#;

    #[test]
    fn only_the_tried_system_and_version_count() {
        assert!(within(LIST, "ubuntu-22.04-x86_64", "0.1.0"));
        assert!(!within(LIST, "ubuntu-24.04-x86_64", "0.1.0"));
        assert!(!within(LIST, "ubuntu-22.04-x86_64", "0.1.1"));
    }

    #[test]
    fn a_broken_or_empty_list_proves_nothing() {
        assert!(!within("[]", "ubuntu-22.04-x86_64", "0.1.0"));
        assert!(!within("{", "ubuntu-22.04-x86_64", "0.1.0"));
        assert!(!within(
            &LIST.replace("https://example.org/1", ""),
            "ubuntu-22.04-x86_64",
            "0.1.0"
        ));
    }
}
