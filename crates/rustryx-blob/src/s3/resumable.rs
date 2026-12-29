//! Resumable uploads of the S3 store.
//!
//! Each chunk is a regular object, not a multipart part: S3 rejects parts under 5 MiB,
//! and a `PATCH` may be smaller than that. Layout under the store prefix:
//!
//! ```text
//! <prefix>_uploads/<handle>/key
//! <prefix>_uploads/<handle>/00000000
//! <prefix>_uploads/<handle>/claimed   taken by `finalize`, kept until the sweep
//! ```
//!
//! `finalize` streams the objects in order through the normal writer. Incomplete
//! multipart uploads of monolithic writes stay the job of the bucket lifecycle rule;
//! abandoned resumable sessions are listed by `list_stale_staging` and deleted by key.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use futures::{StreamExt, TryStreamExt};
use object_store::path::Path as ObjectPath;
use object_store::{ObjectStore, ObjectStoreExt, PutMode, PutOptions, PutPayload};
use rustryx_core::BlobError;
use rustryx_core::ports::{
    BlobCommit, BlobKey, BlobStore, BlobWriter, ResumableBlobStore, UploadHandle,
};
use time::OffsetDateTime;
use uuid::Uuid;

use super::{S3BlobStore, store_error};
use crate::error::{backend, invalid_key, with_deadline};
use crate::key::{STAGING_DIR, validate_key};
use crate::read::{READ_CHUNK_BYTES, cap_chunks};

const UPLOADS_PREFIX: &str = "_uploads/";
const UPLOADS_DIR: &str = "uploads";
const KEY_OBJECT: &str = "key";
const CLAIM_OBJECT: &str = "claimed";
const SEQ_DIGITS: usize = 8;

pub(super) fn session_key(handle: &str) -> BlobKey {
    BlobKey::new(format!("{STAGING_DIR}/{UPLOADS_DIR}/{handle}"))
}

pub(super) fn handle_of_session_key(key: &BlobKey) -> Option<&str> {
    let rest = key
        .as_str()
        .strip_prefix(STAGING_DIR)?
        .strip_prefix('/')?
        .strip_prefix(UPLOADS_DIR)?
        .strip_prefix('/')?;
    is_handle(rest).then_some(rest)
}

fn is_handle(name: &str) -> bool {
    name.len() == 32 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl S3BlobStore {
    fn upload_object(&self, handle: &str, name: &str) -> Result<ObjectPath, BlobError> {
        ObjectPath::parse(format!(
            "{}{UPLOADS_PREFIX}{handle}/{name}",
            self.backend.prefix
        ))
        .map_err(|e| backend("upload object path", e))
    }

    fn uploads_root(&self) -> Result<ObjectPath, BlobError> {
        ObjectPath::parse(format!("{}{UPLOADS_PREFIX}", self.backend.prefix))
            .map_err(|e| backend("uploads prefix", e))
    }

    async fn load_session(
        &self,
        handle: &UploadHandle,
    ) -> Result<(BlobKey, Vec<(u64, ObjectPath)>, u64), BlobError> {
        if !is_handle(handle.as_str()) {
            return Err(BlobError::NotFound);
        }
        if self.session_claimed(handle.as_str()).await? {
            return Err(BlobError::NotFound);
        }
        self.read_session(handle).await
    }

    async fn read_session(
        &self,
        handle: &UploadHandle,
    ) -> Result<(BlobKey, Vec<(u64, ObjectPath)>, u64), BlobError> {
        let key_path = self.upload_object(handle.as_str(), KEY_OBJECT)?;
        let key = self.read_key_object(&key_path).await?;
        let parts = self.list_parts(handle.as_str()).await?;
        let length = parts.iter().map(|(size, _)| *size).sum();
        Ok((key, parts, length))
    }

    async fn session_claimed(&self, handle: &str) -> Result<bool, BlobError> {
        let path = self.upload_object(handle, CLAIM_OBJECT)?;
        let backend_handle = std::sync::Arc::clone(&self.backend);
        match with_deadline("s3 head upload claim", self.deadline(), async {
            backend_handle
                .store
                .head(&path)
                .await
                .map(|_| ())
                .map_err(|e| store_error("head upload claim", e))
        })
        .await
        {
            Ok(()) => Ok(true),
            Err(BlobError::NotFound) => Ok(false),
            Err(err) => Err(err),
        }
    }

    /// Takes the session for one `finalize`. The loser of two concurrent calls sees
    /// `NotFound`, so it cannot publish the same key and then delete the winner's blob.
    async fn claim_session(&self, handle: &UploadHandle) -> Result<(), BlobError> {
        if !is_handle(handle.as_str()) {
            return Err(BlobError::NotFound);
        }
        let key_path = self.upload_object(handle.as_str(), KEY_OBJECT)?;
        self.read_key_object(&key_path).await?;
        let path = self.upload_object(handle.as_str(), CLAIM_OBJECT)?;
        let backend_handle = std::sync::Arc::clone(&self.backend);
        let options = PutOptions {
            mode: PutMode::Create,
            ..PutOptions::default()
        };
        match with_deadline("s3 claim upload session", self.deadline(), async {
            backend_handle
                .store
                .put_opts(&path, PutPayload::from_static(b""), options)
                .await
                .map(|_| ())
                .map_err(|e| match e {
                    object_store::Error::AlreadyExists { .. } => BlobError::NotFound,
                    other => store_error("claim upload session", other),
                })
        })
        .await
        {
            Ok(()) => Ok(()),
            Err(err) => Err(err),
        }
    }

    async fn read_key_object(&self, path: &ObjectPath) -> Result<BlobKey, BlobError> {
        let backend_handle = std::sync::Arc::clone(&self.backend);
        let path = path.clone();
        let bytes = with_deadline("s3 get upload key", self.deadline(), async {
            let result = backend_handle
                .store
                .get(&path)
                .await
                .map_err(|e| store_error("get upload key", e))?;
            result
                .bytes()
                .await
                .map_err(|e| store_error("read upload key", e))
        })
        .await?;
        let text = std::str::from_utf8(&bytes).map_err(|_| BlobError::NotFound)?;
        let key = BlobKey::new(text);
        validate_key(&key).map_err(|_| BlobError::NotFound)?;
        Ok(key)
    }

    async fn list_parts(&self, handle: &str) -> Result<Vec<(u64, ObjectPath)>, BlobError> {
        let prefix = ObjectPath::parse(format!("{}{UPLOADS_PREFIX}{handle}/", self.backend.prefix))
            .map_err(|e| backend("upload session prefix", e))?;
        let backend_handle = std::sync::Arc::clone(&self.backend);
        let listed = with_deadline("s3 list upload chunks", self.deadline(), async {
            let mut stream = backend_handle.store.list(Some(&prefix));
            let mut found = Vec::new();
            while let Some(item) = stream.next().await {
                let meta = item.map_err(|e| store_error("list upload chunks", e))?;
                let name = meta
                    .location
                    .as_ref()
                    .rsplit('/')
                    .next()
                    .unwrap_or(meta.location.as_ref());
                if name == KEY_OBJECT {
                    continue;
                }
                let Some(seq) = parse_seq(name) else {
                    continue;
                };
                found.push((seq, meta.size, meta.location));
            }
            Ok(found)
        })
        .await?;
        let mut listed = listed;
        listed.sort_unstable_by_key(|(seq, _, _)| *seq);
        for (index, (seq, _, _)) in listed.iter().enumerate() {
            let Ok(expected) = u32::try_from(index) else {
                return Err(backend(
                    "list upload chunks",
                    "upload has more chunks than the store can name",
                ));
            };
            if *seq != expected {
                return Err(backend(
                    "list upload chunks",
                    "upload chunks are not a contiguous sequence",
                ));
            }
        }
        Ok(listed
            .into_iter()
            .map(|(_, size, path)| (size, path))
            .collect())
    }

    async fn put_create(&self, path: &ObjectPath, payload: PutPayload) -> Result<(), BlobError> {
        let backend_handle = std::sync::Arc::clone(&self.backend);
        let path = path.clone();
        let options = PutOptions {
            mode: PutMode::Create,
            ..PutOptions::default()
        };
        with_deadline("s3 put upload object", self.deadline(), async {
            backend_handle
                .store
                .put_opts(&path, payload, options)
                .await
                .map(|_| ())
                .map_err(|e| match e {
                    object_store::Error::AlreadyExists { .. } => BlobError::RangeNotSatisfiable,
                    other => store_error("put upload object", other),
                })
        })
        .await
    }

    pub(super) async fn remove_session_objects(&self, handle: &str) -> Result<(), BlobError> {
        self.remove_session_objects_except(handle, false).await
    }

    /// After a successful `finalize` the claim stays, so a leftover `key` cannot look like
    /// an empty session and publish over the blob. The sweep deletes the claim with the rest.
    async fn retire_session(&self, handle: &str) -> Result<(), BlobError> {
        self.remove_session_objects_except(handle, true).await
    }

    async fn remove_session_objects_except(
        &self,
        handle: &str,
        keep_claim: bool,
    ) -> Result<(), BlobError> {
        if !is_handle(handle) {
            return Ok(());
        }
        let prefix = ObjectPath::parse(format!("{}{UPLOADS_PREFIX}{handle}/", self.backend.prefix))
            .map_err(|e| backend("upload session prefix", e))?;
        let backend_handle = std::sync::Arc::clone(&self.backend);
        let locations = with_deadline("s3 list upload session", self.deadline(), async {
            let mut stream = backend_handle.store.list(Some(&prefix));
            let mut locations = Vec::new();
            while let Some(item) = stream.next().await {
                let meta = item.map_err(|e| store_error("list upload session", e))?;
                locations.push(meta.location);
            }
            Ok(locations)
        })
        .await?;
        // `key` first, the claim last: a removal that stops early must not look like an
        // empty session that `finalize` could publish over the blob.
        let mut locations = locations;
        locations.sort_by_key(
            |path| match path.as_ref().rsplit('/').next().unwrap_or("") {
                KEY_OBJECT => 0,
                CLAIM_OBJECT => 2,
                _ => 1,
            },
        );
        for path in locations {
            if keep_claim && path.as_ref().rsplit('/').next() == Some(CLAIM_OBJECT) {
                continue;
            }
            let backend_handle = std::sync::Arc::clone(&self.backend);
            let outcome = with_deadline("s3 delete upload object", self.deadline(), async {
                backend_handle
                    .store
                    .delete(&path)
                    .await
                    .map_err(|e| store_error("delete upload object", e))
            })
            .await;
            match outcome {
                Ok(()) | Err(BlobError::NotFound) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    pub(super) async fn stale_uploads(&self, min_age: Duration) -> Result<Vec<BlobKey>, BlobError> {
        let root = self.uploads_root()?;
        let backend_handle = std::sync::Arc::clone(&self.backend);
        let prefix = self.backend.prefix.clone();
        let sessions = with_deadline("s3 list upload sessions", self.deadline(), async {
            let mut stream = backend_handle.store.list(Some(&root));
            let mut newest: BTreeMap<String, OffsetDateTime> = BTreeMap::new();
            while let Some(item) = stream.next().await {
                let meta = item.map_err(|e| store_error("list upload sessions", e))?;
                let name = meta.location.as_ref();
                let rest = name
                    .strip_prefix(prefix.as_str())
                    .unwrap_or(name)
                    .strip_prefix(UPLOADS_PREFIX)
                    .unwrap_or("");
                let Some(handle) = rest.split('/').next().filter(|h| is_handle(h)) else {
                    continue;
                };
                let modified = object_time(&meta);
                newest
                    .entry(handle.to_owned())
                    .and_modify(|current| {
                        if modified > *current {
                            *current = modified;
                        }
                    })
                    .or_insert(modified);
            }
            Ok(newest)
        })
        .await?;
        let now = OffsetDateTime::now_utc();
        let min_age = time::Duration::try_from(min_age).unwrap_or(time::Duration::MAX);
        Ok(sessions
            .into_iter()
            .filter(|(_, modified)| now - *modified >= min_age)
            .map(|(handle, _)| session_key(&handle))
            .collect())
    }

    async fn stream_object(
        &self,
        writer: &mut dyn BlobWriter,
        path: &ObjectPath,
    ) -> Result<(), BlobError> {
        let backend_handle = std::sync::Arc::clone(&self.backend);
        let path = path.clone();
        let result = with_deadline("s3 get upload chunk", self.deadline(), async {
            backend_handle
                .store
                .get(&path)
                .await
                .map_err(|e| store_error("get upload chunk", e))
        })
        .await?;
        let stream = result
            .into_stream()
            .map_err(|e| store_error("read upload chunk", e))
            .boxed();
        let mut stream = cap_chunks(stream, READ_CHUNK_BYTES);
        while let Some(item) = stream.next().await {
            writer.write(item?).await?;
        }
        Ok(())
    }
}

#[async_trait]
impl ResumableBlobStore for S3BlobStore {
    async fn begin_resumable(&self, key: &BlobKey) -> Result<UploadHandle, BlobError> {
        validate_key(key).map_err(invalid_key)?;
        for _ in 0..8 {
            let handle = UploadHandle::new(Uuid::now_v7().simple().to_string())?;
            let path = self.upload_object(handle.as_str(), KEY_OBJECT)?;
            let payload = PutPayload::from(Bytes::copy_from_slice(key.as_str().as_bytes()));
            match self.put_create(&path, payload).await {
                Ok(()) => return Ok(handle),
                Err(BlobError::RangeNotSatisfiable) => {}
                Err(err) => return Err(err),
            }
        }
        Err(backend(
            "create upload session",
            "could not allocate a unique upload handle",
        ))
    }

    async fn append(
        &self,
        handle: &UploadHandle,
        offset: u64,
        chunk: Bytes,
    ) -> Result<(), BlobError> {
        let (_, parts, length) = self.load_session(handle).await?;
        if offset != length {
            return Err(BlobError::RangeNotSatisfiable);
        }
        if chunk.is_empty() {
            return Ok(());
        }
        let seq = u32::try_from(parts.len()).map_err(|_| {
            backend(
                "stage upload chunk",
                "upload has more chunks than the store can name",
            )
        })?;
        let path = self.upload_object(handle.as_str(), &format!("{seq:0SEQ_DIGITS$}"))?;
        self.put_create(&path, PutPayload::from(chunk)).await
    }

    async fn length(&self, handle: &UploadHandle) -> Result<u64, BlobError> {
        let (_, _, length) = self.load_session(handle).await?;
        Ok(length)
    }

    async fn finalize(&self, handle: UploadHandle) -> Result<BlobCommit, BlobError> {
        self.claim_session(&handle).await?;
        let (key, parts, length) = self.read_session(&handle).await?;
        let mut writer = self.begin(&key, Some(length)).await?;
        for (_, path) in &parts {
            if let Err(err) = self.stream_object(writer.as_mut(), path).await {
                let _ = writer.abort().await;
                return Err(err);
            }
        }
        let commit = writer.commit().await?;
        if let Err(err) = self.retire_session(handle.as_str()).await {
            tracing::warn!(error = %err, "upload session remained after finalize");
        }
        Ok(commit)
    }

    async fn abort(&self, handle: UploadHandle) -> Result<(), BlobError> {
        self.remove_session_objects(handle.as_str()).await
    }
}

fn parse_seq(name: &str) -> Option<u32> {
    if name.len() != SEQ_DIGITS || !name.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    name.parse().ok()
}

fn object_time(meta: &object_store::ObjectMeta) -> OffsetDateTime {
    let nanos = i128::from(meta.last_modified.timestamp()) * 1_000_000_000
        + i128::from(meta.last_modified.timestamp_subsec_nanos());
    OffsetDateTime::from_unix_timestamp_nanos(nanos).unwrap_or(OffsetDateTime::UNIX_EPOCH)
}
