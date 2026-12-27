//! `SelectorEngine::may_match`: whether a selector can match anything in a repository, asked
//! with the format and the repository name and without a path. A wrong "no" would hide a
//! repository from a caller who holds a part of it, so "no" must hold for every path.

// Tests may unwrap and expect: a panic is the failure signal there.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use rustryx_core::model::RepoFormat;
use rustryx_core::ports::auth::Coordinate;
use rustryx_rbac::{
    RestrictedEngine, SelectorEngine, SelectorEvalError, SelectorInput, SelectorLimits,
    SelectorScope,
};

fn may_match(
    expression: &str,
    format: RepoFormat,
    repository: &str,
) -> Result<bool, SelectorEvalError> {
    let engine = RestrictedEngine::default();
    let program = engine.compile(expression).unwrap();
    engine.may_match(&program, &SelectorScope { format, repository })
}

const EXPRESSIONS: [&str; 18] = [
    r#"!(path.startsWith("/secret/"))"#,
    r#"path =~ "/docs/.*""#,
    r#"path in ["/x", "/docs/a"]"#,
    r#"!(format == "maven2")"#,
    r#"format == "maven2" || path.startsWith("/x")"#,
    r#"format == "maven2" && path.startsWith("/x")"#,
    r#"path.startsWith("/x") && format == "maven2""#,
    r#"!(format == "maven2" && path.startsWith("/x"))"#,
    r#"!(format == "maven2" || path.startsWith("/x"))"#,
    r#"repository == "other""#,
    r#"repository in ["a", "b"]"#,
    "path.contains(repository)",
    r#"format != "raw" && path =~ ".*""#,
    r#"coordinate.group == "com.acme""#,
    r#"!(coordinate.group == "com.acme")"#,
    r#"format == "maven2" && coordinate.group == "com.acme""#,
    "true",
    "false",
];

/// The property the authorizer relies on, over every combination of the lists.
#[test]
fn must_not_rule_out_a_repository_in_which_the_selector_matches_a_path() {
    let engine = RestrictedEngine::default();
    let acme = Coordinate::new(Some("com.acme".into()), Some("lib".into()), None);
    let evil = Coordinate::new(Some("evil".into()), None, None);
    let mut matches = 0;
    for expression in EXPRESSIONS {
        let program = engine.compile(expression).unwrap();
        for format in [RepoFormat::Raw, RepoFormat::Maven2, RepoFormat::Npm] {
            for repository in ["a", "other", "docs"] {
                let possible = engine.may_match(&program, &SelectorScope { format, repository });
                for path in ["/", "/x", "/x/y", "/docs/a", "/secret/key"] {
                    for coordinate in [None, Some(&acme), Some(&evil)] {
                        let input = SelectorInput {
                            format,
                            path,
                            repository,
                            coordinate,
                        };
                        if engine.evaluate(&program, &input) == Ok(true) {
                            matches += 1;
                            assert_eq!(possible, Ok(true), "{expression} on {input:?}");
                        }
                    }
                }
            }
        }
    }
    assert!(matches > 0, "the lists hold inputs that match");
}

#[test]
fn a_term_on_the_format_or_the_name_rules_a_repository_out() {
    for expression in [
        r#"format == "maven2""#,
        r#"format == "maven2" && path.startsWith("/x")"#,
        // The order of the terms does not matter.
        r#"path.startsWith("/x") && format == "maven2""#,
        r#"format == "maven2" && coordinate.group == "com.acme""#,
        r#"!(format == "raw")"#,
        r#"!(format == "raw" || path.startsWith("/x"))"#,
        r#"repository == "other""#,
        r#"repository in ["a", "b"]"#,
        "false",
    ] {
        assert_eq!(
            may_match(expression, RepoFormat::Raw, "r"),
            Ok(false),
            "{expression}"
        );
    }
}

#[test]
fn the_same_terms_keep_the_repository_they_name() {
    for expression in [
        r#"format == "maven2""#,
        r#"format == "maven2" && path.startsWith("/x")"#,
        r#"!(format == "raw")"#,
        r#"repository == "other""#,
        r#"repository in ["a", "other"]"#,
    ] {
        assert_eq!(
            may_match(expression, RepoFormat::Maven2, "other"),
            Ok(true),
            "{expression}"
        );
    }
}

#[test]
fn what_depends_on_the_path_or_the_coordinate_may_match() {
    for expression in [
        r#"path.startsWith("/x")"#,
        r#"!(path.startsWith("/secret/"))"#,
        r#"format == "maven2" || path.startsWith("/x")"#,
        r#"format == "raw" && path =~ "/docs/.*""#,
        r#"coordinate.group == "com.acme""#,
        r#"!(coordinate.group == "com.acme")"#,
        "true",
    ] {
        assert_eq!(
            may_match(expression, RepoFormat::Raw, "r"),
            Ok(true),
            "{expression}"
        );
    }
}

#[test]
fn an_oversized_repository_name_is_an_error() {
    let long = "r".repeat(SelectorLimits::default().max_input_bytes + 1);
    assert!(matches!(
        may_match("true", RepoFormat::Raw, &long),
        Err(SelectorEvalError::InputTooLarge {
            field: "repository",
            ..
        })
    ));
}

/// A term the path decides at once has to be passed by here, so this question can visit more
/// nodes than one evaluation. With the default budget no expression comes near the limit.
#[test]
fn the_step_budget_applies_without_a_path_too() {
    let engine = RestrictedEngine::new(SelectorLimits {
        max_eval_steps: 4,
        ..SelectorLimits::default()
    });
    let program = engine
        .compile(r#"path == "/x" || format == "raw""#)
        .unwrap();
    let input = SelectorInput {
        format: RepoFormat::Raw,
        path: "/x",
        repository: "r",
        coordinate: None,
    };
    assert_eq!(engine.evaluate(&program, &input), Ok(true));
    let scope = SelectorScope {
        format: RepoFormat::Raw,
        repository: "r",
    };
    assert_eq!(
        engine.may_match(&program, &scope),
        Err(SelectorEvalError::StepBudgetExceeded { max: 4 })
    );
}
