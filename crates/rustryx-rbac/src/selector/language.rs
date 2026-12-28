//! What the selector language offers, for the help of an editor.
//!
//! It stands next to the parser, and the tests below compile every entry, so an entry the
//! engine would refuse cannot be documented.

/// A variable of the language. Every variable is a string.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectorVariable {
    /// The name as written in an expression.
    pub name: &'static str,
    /// What it holds.
    pub description: &'static str,
}

/// An operator or a method of the language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectorOperator {
    /// How it is written, with `a` and `b` for the operands.
    pub syntax: &'static str,
    /// What it means.
    pub description: &'static str,
    /// An expression that uses it.
    pub example: &'static str,
}

/// The variables, without the aliases `coordinate.groupId` and `coordinate.artifactId`.
pub const SELECTOR_VARIABLES: &[SelectorVariable] = &[
    SelectorVariable {
        name: "format",
        description: "Repository format, for example maven2 or npm",
    },
    SelectorVariable {
        name: "path",
        description: "Normalized path with a leading slash",
    },
    SelectorVariable {
        name: "repository",
        description: "Name of the repository",
    },
    SelectorVariable {
        name: "coordinate.group",
        description: "Namespace of the component (Maven groupId, npm scope), if known",
    },
    SelectorVariable {
        name: "coordinate.name",
        description: "Name of the component (Maven artifactId), if known",
    },
    SelectorVariable {
        name: "coordinate.version",
        description: "Version of the component, if known",
    },
    SelectorVariable {
        name: "coordinate.extension",
        description: "File extension (Maven: jar, pom, war), if known",
    },
    SelectorVariable {
        name: "coordinate.classifier",
        description: "Classifier (Maven: sources, javadoc), empty when the file has none, if known",
    },
];

/// The operators and methods.
pub const SELECTOR_OPERATORS: &[SelectorOperator] = &[
    SelectorOperator {
        syntax: r#"a == "x""#,
        description: "Equal, exact and case sensitive",
        example: r#"format == "npm""#,
    },
    SelectorOperator {
        syntax: r#"a != "x""#,
        description: "Not equal",
        example: r#"format != "npm""#,
    },
    SelectorOperator {
        syntax: r#"a =~ "re""#,
        description: "Regex must match the whole string",
        example: r#"path =~ "/com/.*""#,
    },
    SelectorOperator {
        syntax: r#"a.matches("re")"#,
        description: "Regex may match any part of the string",
        example: r#"path.matches("-SNAPSHOT")"#,
    },
    SelectorOperator {
        syntax: r#"a in ["x", "y"]"#,
        description: "Equal to one of the listed strings",
        example: r#"format in ["docker", "oci"]"#,
    },
    SelectorOperator {
        syntax: r#"a.startsWith("x")"#,
        description: "Begins with the string",
        example: r#"path.startsWith("/com/example/")"#,
    },
    SelectorOperator {
        syntax: r#"a.endsWith("x")"#,
        description: "Ends with the string",
        example: r#"path.endsWith(".jar")"#,
    },
    SelectorOperator {
        syntax: r#"a.contains("x")"#,
        description: "Contains the string",
        example: r#"path.contains("/internal/")"#,
    },
    SelectorOperator {
        syntax: "!a",
        description: "Not",
        example: r#"!(format == "npm")"#,
    },
    SelectorOperator {
        syntax: "a && b",
        description: "And, binds tighter than or",
        example: r#"format == "npm" && path.startsWith("/@example/")"#,
    },
    SelectorOperator {
        syntax: "a || b",
        description: "Or",
        example: r#"format == "docker" || format == "oci""#,
    },
];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::selector::{RestrictedEngine, SelectorEngine};

    #[test]
    fn the_engine_knows_every_documented_variable() {
        let engine = RestrictedEngine::default();
        for variable in SELECTOR_VARIABLES {
            let expression = format!("{} == \"x\"", variable.name);
            assert!(engine.compile(&expression).is_ok(), "{expression}");
        }
    }

    #[test]
    fn the_engine_compiles_the_example_of_every_operator() {
        let engine = RestrictedEngine::default();
        for operator in SELECTOR_OPERATORS {
            assert!(
                engine.compile(operator.example).is_ok(),
                "{}",
                operator.example
            );
        }
    }
}
