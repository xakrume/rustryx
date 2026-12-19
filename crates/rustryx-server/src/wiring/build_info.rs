//! The build facts `GET /api/v1/system/info` and the About page show.
//!
//! The image build passes the commit and its commit time as `RUSTRYX_BUILD_COMMIT` and
//! `RUSTRYX_BUILD_TIME` (the same values as the `revision` and `created` image labels).
//! Both come from the commit, not from the clock, so two builds of one commit stay
//! identical. A build without them (a local `cargo build`) reports `null`, not a guess.

use serde_json::{Value, json};

/// The `build` object of the system info document.
pub(super) fn build() -> Value {
    describe(
        option_env!("RUSTRYX_BUILD_COMMIT"),
        option_env!("RUSTRYX_BUILD_TIME"),
        cfg!(debug_assertions),
    )
}

fn describe(commit: Option<&str>, built_at: Option<&str>, debug: bool) -> Value {
    json!({
        "commit": known(commit),
        "built_at": known(built_at),
        "profile": if debug { "debug" } else { "release" }
    })
}

/// An empty value is a build argument that was declared and not given.
fn known(value: Option<&str>) -> Option<&str> {
    value.map(str::trim).filter(|text| !text.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_commit_and_time_of_the_image_build_are_reported() {
        let info = describe(
            Some("465e92018af31c1f45945c9c2c58b5536882a13a"),
            Some("2026-12-18T19:30:00+00:00"),
            false,
        );
        assert_eq!(info["commit"], "465e92018af31c1f45945c9c2c58b5536882a13a");
        assert_eq!(info["built_at"], "2026-12-18T19:30:00+00:00");
        assert_eq!(info["profile"], "release");
    }

    #[test]
    fn a_build_without_arguments_reports_null_not_an_empty_string() {
        for given in [None, Some(""), Some("  ")] {
            let info = describe(given, given, true);
            assert!(info["commit"].is_null(), "{given:?}");
            assert!(info["built_at"].is_null(), "{given:?}");
        }
        assert_eq!(describe(None, None, true)["profile"], "debug");
    }
}
