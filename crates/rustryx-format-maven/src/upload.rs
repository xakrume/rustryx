//! The browser upload form of a Maven repository, and the path it names.
//!
//! The form takes the coordinates of one file: `group_id`, `artifact_id` and `version` of the
//! component, and the `classifier` and `extension` of the file. The file name is never taken
//! from the browser: it is `artifactId-version[-classifier].extension`, as the layout says, and
//! the name the browser gave the file is used only to read the extension when the field is
//! empty. The path is parsed back with [`MavenPath::parse`] and must come out as the same plain
//! file, so no field can address `maven-metadata.xml`, a checksum file or another directory.

use rustryx_format_core::{
    FieldKind, FieldScope, FormatError, UploadField, UploadForm, UploadInput,
};

use crate::layout::{ArtifactPath, MavenPath};

/// Extensions a browser may upload, with the dot. Checksum files and signatures are not among
/// them: the checksums of a file are derived, and a signature travels with a client upload.
const EXTENSIONS: [&str; 7] = [".jar", ".pom", ".war", ".ear", ".zip", ".aar", ".module"];

const COORDINATE: &str = r"^[A-Za-z0-9_.-]+$";

fn field(name: &'static str, label: &'static str, scope: FieldScope) -> UploadField {
    UploadField {
        name,
        label,
        kind: FieldKind::String,
        required: false,
        scope,
        description: None,
        pattern: None,
        enum_values: None,
        derive_from: None,
    }
}

/// The form of a Maven repository.
pub(crate) fn form() -> UploadForm {
    UploadForm {
        accepted_extensions: EXTENSIONS.to_vec(),
        fields: vec![
            UploadField {
                required: true,
                pattern: Some(COORDINATE),
                ..field("group_id", "Group ID", FieldScope::Component)
            },
            UploadField {
                required: true,
                pattern: Some(COORDINATE),
                ..field("artifact_id", "Artifact ID", FieldScope::Component)
            },
            UploadField {
                required: true,
                pattern: Some(r"^[A-Za-z0-9_.+-]+$"),
                ..field("version", "Version", FieldScope::Component)
            },
            UploadField {
                required: true,
                description: Some("Empty reads the extension of the file name."),
                derive_from: Some("filename"),
                ..field("extension", "Extension", FieldScope::Asset)
            },
            UploadField {
                description: Some("For example sources or javadoc. Empty for the main file."),
                ..field("classifier", "Classifier", FieldScope::Asset)
            },
        ],
    }
}

fn required<'a>(input: &UploadInput<'a>, name: &str, label: &str) -> Result<&'a str, FormatError> {
    input
        .text(name)
        .ok_or_else(|| FormatError::bad_request(format!("{label} ({name}) is required")))
}

/// The extension, from the field or, when it is empty, from the end of the file name.
fn extension(input: &UploadInput<'_>) -> Result<String, FormatError> {
    let named = input
        .text("extension")
        .map(|text| text.trim_start_matches('.'))
        .or_else(|| {
            input
                .file_name
                .rsplit_once('.')
                .map(|(_, extension)| extension)
        })
        .filter(|text| !text.is_empty())
        .ok_or_else(|| {
            FormatError::bad_request("the extension (extension) is empty and the file has none")
        })?
        .to_ascii_lowercase();
    if EXTENSIONS.contains(&format!(".{named}").as_str()) {
        Ok(named)
    } else {
        Err(FormatError::bad_request(format!(
            "the extension {named} is not one a Maven upload takes ({})",
            EXTENSIONS.join(", ")
        )))
    }
}

/// The path of the file the form names.
pub(crate) fn path(input: &UploadInput<'_>) -> Result<String, FormatError> {
    let named = ArtifactPath {
        group_id: required(input, "group_id", "Group ID")?.to_owned(),
        artifact_id: required(input, "artifact_id", "Artifact ID")?.to_owned(),
        version: required(input, "version", "Version")?.to_owned(),
        classifier: input.text("classifier").map(str::to_owned),
        extension: extension(input)?,
        stamp: None,
    };
    let text = named.to_path_string();
    match MavenPath::parse(&text) {
        Ok(MavenPath::Artifact {
            file,
            checksum: None,
        }) if file == named => Ok(text),
        _ => Err(FormatError::bad_request(
            "the group, artifact, version, classifier and extension do not name a file of the Maven layout",
        )),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Map, Value, json};

    use super::*;

    fn map(value: Value) -> Map<String, Value> {
        value.as_object().cloned().unwrap_or_default()
    }

    fn named(component: Value, asset: Value, file_name: &str) -> Result<String, FormatError> {
        let component = map(component);
        let asset = map(asset);
        path(&UploadInput {
            component: &component,
            asset: &asset,
            file_name,
        })
    }

    fn lib() -> Value {
        json!({"group_id": "com.example", "artifact_id": "lib", "version": "1.0"})
    }

    fn refused(result: Result<String, FormatError>, word: &str) {
        match result {
            Err(FormatError::BadRequest(message)) => {
                assert!(message.contains(word), "{message} should mention {word}");
            }
            other => panic!("expected a bad request about {word}, got {other:?}"),
        }
    }

    #[test]
    fn the_coordinates_make_the_layout_path() {
        assert_eq!(
            named(lib(), json!({}), "lib.jar").as_deref().ok(),
            Some("com/example/lib/1.0/lib-1.0.jar")
        );
    }

    #[test]
    fn a_classifier_and_a_snapshot_version_are_part_of_the_name() {
        let component = json!({
            "group_id": "com.example", "artifact_id": "lib", "version": "1.0-SNAPSHOT"
        });
        assert_eq!(
            named(component, json!({"classifier": "sources"}), "x.jar")
                .as_deref()
                .ok(),
            Some("com/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT-sources.jar")
        );
    }

    #[test]
    fn the_name_the_browser_gave_the_file_names_nothing_but_the_extension() {
        assert_eq!(
            named(lib(), json!({}), "../../evil/anything.POM")
                .as_deref()
                .ok(),
            Some("com/example/lib/1.0/lib-1.0.pom")
        );
        assert_eq!(
            named(lib(), json!({"extension": ".pom"}), "whatever.jar")
                .as_deref()
                .ok(),
            Some("com/example/lib/1.0/lib-1.0.pom")
        );
    }

    #[test]
    fn a_missing_coordinate_is_named() {
        refused(
            named(
                json!({"artifact_id": "lib", "version": "1.0"}),
                json!({}),
                "a.jar",
            ),
            "group_id",
        );
        refused(
            named(
                json!({"group_id": "g", "version": "1.0"}),
                json!({}),
                "a.jar",
            ),
            "artifact_id",
        );
        refused(
            named(
                json!({"group_id": "g", "artifact_id": "a"}),
                json!({}),
                "a.jar",
            ),
            "version",
        );
        refused(named(lib(), json!({}), "no-extension"), "extension");
    }

    #[test]
    fn an_extension_a_maven_upload_does_not_take_is_refused() {
        for extension in ["exe", "jar.sha1", "sha1", "xml", "asc", "tar.gz", ""] {
            let result = named(lib(), json!({"extension": extension}), "lib.exe");
            assert!(result.is_err(), "{extension:?} gave {result:?}");
        }
    }

    #[test]
    fn no_field_reaches_another_directory_or_document() {
        let attacks = [
            json!({"group_id": "../x", "artifact_id": "lib", "version": "1.0"}),
            json!({"group_id": "com/example", "artifact_id": "lib", "version": "1.0"}),
            json!({"group_id": "com.example", "artifact_id": "a/b", "version": "1.0"}),
            json!({"group_id": "com.example", "artifact_id": "lib", "version": "1/../2"}),
            json!({"group_id": "com.example", "artifact_id": "lib", "version": ".."}),
            json!({"group_id": "com.example", "artifact_id": "lib%2f", "version": "1.0"}),
            json!({"group_id": "com..example", "artifact_id": "lib", "version": "1.0"}),
        ];
        for component in attacks {
            let result = named(component.clone(), json!({}), "lib.jar");
            assert!(result.is_err(), "{component} gave {result:?}");
        }
        let classifier = named(lib(), json!({"classifier": "a/../b"}), "lib.jar");
        assert!(classifier.is_err(), "{classifier:?}");
    }

    #[test]
    fn the_form_asks_for_the_coordinates_and_derives_only_the_extension() {
        let form = form();
        let find = |name: &str| form.fields.iter().find(|field| field.name == name);
        for name in ["group_id", "artifact_id", "version"] {
            let field = find(name).expect(name);
            assert!(field.required, "{name}");
            assert_eq!(field.scope, FieldScope::Component);
            assert_eq!(field.derive_from, None, "{name} is never derived");
        }
        let extension = find("extension").expect("extension");
        assert_eq!(extension.scope, FieldScope::Asset);
        assert_eq!(extension.derive_from, Some("filename"));
        assert!(find("classifier").is_some_and(|field| !field.required));
        assert!(form.accepted_extensions.contains(&".jar"));
    }
}
