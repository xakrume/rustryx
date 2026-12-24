//! Blob store definitions.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::ids::BlobStoreId;
use crate::lifecycle::SoftQuota;
use crate::storage::BlobGroupConfig;

/// Kind of a blob store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum BlobStoreKind {
    /// Local filesystem directory.
    Local,
    /// S3-compatible object storage.
    S3,
    /// Azure Blob Storage. Created only after the `BlobGroupsAndAzure` gate opens.
    Azure,
    /// A group of member stores. Created only after the `BlobGroupsAndAzure` gate opens.
    Group,
}

/// A configured blob store.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[non_exhaustive]
pub struct BlobStoreDef {
    /// Identifier.
    pub id: BlobStoreId,
    /// Unique name.
    pub name: String,
    /// Local, S3, Azure or group.
    pub kind: BlobStoreKind,
    /// Kind specific settings (path, bucket, endpoint, ...). Secrets are not stored here, only
    /// references to them.
    pub config: serde_json::Value,
    /// Optional hard size limit in bytes.
    pub quota_bytes: Option<u64>,
    /// Alert only quota.
    #[serde(default)]
    pub soft_quota: Option<SoftQuota>,
    /// `Some` exactly for `kind = Group`; the members are rows of `blob_store_members`.
    #[serde(default)]
    pub group: Option<BlobGroupConfig>,
    /// Optimistic concurrency version. Every edit moves it, so it identifies one state of the
    /// definition.
    #[serde(default = "first_version")]
    pub version: i64,
    /// Creation time.
    #[serde(with = "crate::rfc3339")]
    pub created_at: OffsetDateTime,
}

/// The version of a new row, and of JSON written before the field existed.
fn first_version() -> i64 {
    1
}

impl BlobStoreDef {
    /// A store at version 1, without hard quota, soft quota or group configuration.
    #[must_use]
    pub fn new(
        id: BlobStoreId,
        name: impl Into<String>,
        kind: BlobStoreKind,
        config: serde_json::Value,
        now: OffsetDateTime,
    ) -> Self {
        Self {
            id,
            name: name.into(),
            kind,
            config,
            quota_bytes: None,
            soft_quota: None,
            group: None,
            version: first_version(),
            created_at: now,
        }
    }
}
