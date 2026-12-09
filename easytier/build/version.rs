//! The `--version` fallback for a source tree without `.git`.
//!
//! A git build prints `<CARGO_PKG_VERSION>-<git describe>-<commit date>`: the `git_version!`
//! call in `src/common/constants.rs` runs `git describe --abbrev=8 --always --dirty=~`, and
//! `build/main.rs` sets the `-YYYYMMDD` suffix (the commit's UTC date). For example
//! `2.7.1-09f5a9c8-20261209`, or `2.7.1-09f5a9c8~-20261209` for a dirty tree.
//!
//! A source copy without `.git` (a remote release build) cannot ask git, so the build gets
//! the commit in `GIGA_SOURCE_COMMIT` and its date in `GIGA_SOURCE_COMMIT_DATE`, and
//! `fallback_version` rebuilds the same string from them.
//!
//! This file is the build script's `mod version` and, under `cfg(test)`, a module of the
//! library, so `cargo test` runs its tests. It uses only `std`.

/// The version `git_version!` falls back to when `git describe` fails.
///
/// `commit` must be 8 lowercase hex digits, optionally followed by `~` (a dirty tree), and
/// `date` 8 digits (`YYYYMMDD`); then the result is `<pkg>-<commit>-<date>`, the git build's
/// format. If either is missing or invalid, the result is the bare `pkg`, as before.
pub fn fallback_version(pkg: &str, commit: Option<&str>, date: Option<&str>) -> String {
    match (commit, date) {
        (Some(commit), Some(date)) if is_commit(commit) && is_date(date) => {
            format!("{pkg}-{commit}-{date}")
        }
        _ => pkg.to_string(),
    }
}

/// `^[0-9a-f]{8}~?$`
fn is_commit(commit: &str) -> bool {
    let hex = commit.strip_suffix('~').unwrap_or(commit);
    hex.len() == 8 && hex.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `^[0-9]{8}$`
fn is_date(date: &str) -> bool {
    date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::fallback_version;

    const PKG: &str = "2.7.1";
    const COMMIT: &str = "09f5a9c8";
    const DATE: &str = "20261209";

    fn fallback(commit: Option<&str>, date: Option<&str>) -> String {
        fallback_version(PKG, commit, date)
    }

    fn assert_commit_refused(commit: &str) {
        assert_eq!(fallback(Some(commit), Some(DATE)), PKG, "commit {commit:?}");
    }

    fn assert_date_refused(date: &str) {
        assert_eq!(fallback(Some(COMMIT), Some(date)), PKG, "date {date:?}");
    }

    #[test]
    fn a_valid_commit_and_date_give_the_git_build_format() {
        assert_eq!(
            fallback(Some(COMMIT), Some(DATE)),
            "2.7.1-09f5a9c8-20261209"
        );
        assert_eq!(
            fallback_version("2.6.3", Some("1fd1befc"), Some("20260101")),
            "2.6.3-1fd1befc-20260101"
        );
    }

    #[test]
    fn a_dirty_commit_keeps_its_tilde_before_the_date() {
        assert_eq!(
            fallback(Some("09f5a9c8~"), Some(DATE)),
            "2.7.1-09f5a9c8~-20261209"
        );
    }

    #[test]
    fn a_missing_value_gives_the_bare_package_version() {
        assert_eq!(fallback(None, None), PKG);
        assert_eq!(fallback(Some(COMMIT), None), PKG);
        assert_eq!(fallback(None, Some(DATE)), PKG);
        assert_eq!(fallback(Some(""), Some("")), PKG);
        assert_commit_refused("");
        assert_date_refused("");
    }

    #[test]
    fn a_commit_that_is_not_hex_is_refused() {
        for commit in ["09f5a9cg", "zzzzzzzz", "0x5a9c8f", "09f5a9c_", "09f5a9c."] {
            assert_commit_refused(commit);
        }
    }

    #[test]
    fn an_uppercase_commit_is_refused() {
        for commit in ["09F5A9C8", "09f5a9cA", "09F5A9C8~"] {
            assert_commit_refused(commit);
        }
    }

    #[test]
    fn a_commit_of_7_or_9_hex_digits_is_refused() {
        for commit in [
            "09f5a9c",
            "09f5a9c~",
            "09f5a9c80",
            "09f5a9c80~",
            "09f5a9c8~~",
            "~09f5a9c8",
            "09f5a9c8f4c3d2b1a0e9f8d7c6b5a49382716051",
        ] {
            assert_commit_refused(commit);
        }
    }

    #[test]
    fn a_bad_date_is_refused() {
        for date in [
            "2026120",
            "202612090",
            "2026-12-09",
            "2026120a",
            "-2026120",
            // Non-ASCII digits: fullwidth and Arabic-Indic.
            "\u{ff12}\u{ff10}\u{ff12}\u{ff16}\u{ff11}\u{ff12}\u{ff10}\u{ff19}",
            "\u{662}\u{660}\u{662}\u{666}\u{661}\u{662}\u{660}\u{669}",
        ] {
            assert_date_refused(date);
        }
    }

    #[test]
    fn injection_attempts_are_refused() {
        // The result becomes a `cargo:rustc-env=` line, so it must never carry a line break.
        for commit in [
            "09f5a9c8\n",
            "\n09f5a9c8",
            "09f5\na9c",
            "09f5a9c8\r",
            "09f5a9c8\ncargo:rustc-env=X=1",
            "09f5a9c8 ",
            " 09f5a9c8",
            "09f5 9c8",
            "09f5a9c8\t",
            "09f5a9c8-",
            "09f5-9c8",
            "09f5a9c8-20261209",
            "09f5a9c8~-x",
            "09f5a9c8\"",
            "09f5a9c8\0",
        ] {
            assert_commit_refused(commit);
        }
        for date in [
            "20261209\n",
            "\n20261209",
            "2026\n1209",
            "20261209\r\n",
            "2026 1209",
            " 20261209",
            "20261209 ",
            "2026-1209",
            "20261209-",
            "20261209-dirty",
            "20261209\0",
        ] {
            assert_date_refused(date);
        }
    }
}
