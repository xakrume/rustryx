//! Deleting a component together with the files its caller decided about.

use std::collections::HashSet;

use rustryx_core::ids::AssetId;
use rustryx_core::model::{Asset, Component};

use super::upload::{rejected, write_options};
use crate::context::FormatContext;
use crate::error::FormatError;
use crate::path::NormalizedPath;
use crate::policy::DeleteIntent;

/// The delete of a hosted component and of the cached copies of one: the policy hook for every
/// file, one checked transaction, one audit record. `false` when the component has a file that is
/// not in `files`, or is gone; then nothing was deleted.
///
/// No blob is announced: the port does not say which ones lost their last reference, and the
/// garbage collection finds them in the database.
pub(crate) async fn remove_component(
    cx: &FormatContext,
    component: &Component,
    files: &[Asset],
) -> Result<bool, FormatError> {
    let repository = cx.repository();
    if component.repository_id != repository.id {
        return Err(FormatError::NotFound);
    }
    for file in files {
        let path = NormalizedPath::from_segments(file.path.split('/'))
            .map_err(|error| FormatError::Internal(format!("a stored path: {error}")))?;
        let intent = DeleteIntent::new(repository, cx.principal(), &path, file);
        if let Err(error) = cx.ports().policy.check_delete(&intent).await {
            return Err(rejected(cx, target(cx, component), error).await);
        }
    }
    let known: Vec<AssetId> = files.iter().map(|file| file.id).collect();
    let options = write_options(cx, false);
    let components = &cx.ports().components;
    let deleted = match components
        .delete_if_only(component.id, &known, &options)
        .await
    {
        Ok(deleted) => deleted,
        Err(error) => return Err(rejected(cx, target(cx, component), error).await),
    };
    if deleted {
        let detail = serde_json::json!({
            "files": files.len(),
            "size_bytes": size_of(files),
        });
        cx.audit_content("component.delete", target(cx, component), "success", detail)
            .await;
    }
    Ok(deleted)
}

/// `<repository>:<group>/<name>@<version>`, without the parts the component does not have.
fn target(cx: &FormatContext, component: &Component) -> String {
    let group = component.group_id.as_deref();
    let group = group.map(|group| format!("{group}/")).unwrap_or_default();
    let version = component.version.as_deref();
    let version = version.map(|v| format!("@{v}")).unwrap_or_default();
    let (repository, name) = (&cx.repository().name, &component.name);
    format!("{repository}:{group}{name}{version}")
}

/// A blob that two files share is summed once, as in the counts of the component.
fn size_of(files: &[Asset]) -> u64 {
    let mut blobs = HashSet::new();
    files
        .iter()
        .filter(|file| blobs.insert(file.blob_id))
        .fold(0, |sum, file| sum.saturating_add(file.size_bytes))
}
