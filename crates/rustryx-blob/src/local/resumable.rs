//! Resumable uploads of the local store.
//!
//! Each session is a directory under `_staging/uploads/<handle>/`:
//!
//! ```text
//! key                 target blob key, written once at begin
//! claimed             present once `finalize` has taken the session
//! 00000000.part       first staged chunk
//! 00000001.part       second staged chunk
//! ```
//!
//! A chunk is its own file, so a `PATCH` of any size is one write and the node never
//! holds the layer. `finalize` streams the parts in order through the normal writer,
//! which hashes and commits. The session survives a process restart because the
//! directory is the session. A wrong offset stages nothing.

use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use bytes::Bytes;
use futures::StreamExt;
use rustryx_core::BlobError;
use rustryx_core::ports::{
    BlobCommit, BlobKey, BlobStore, BlobWriter, ResumableBlobStore, UploadHandle,
};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::io::ReaderStream;
use uuid::Uuid;

use super::LocalBlobStore;
use crate::error::{backend, invalid_key, io_read, io_write, is_absent};
use crate::key::{STAGING_DIR, validate_key};
use crate::read::READ_CHUNK_BYTES;

/// Directory of resumable sessions inside `_staging`.
pub(super) const UPLOADS_DIR: &str = "uploads";
const KEY_FILE: &str = "key";
const CLAIM_FILE: &str = "claimed";
const PART_SUFFIX: &str = ".part";
const TMP_SUFFIX: &str = ".tmp";
/// Sequence numbers are eight decimal digits: enough for a layer cut into 1 MiB
/// segments up to tens of gigabytes, and short enough for a file name.
const SEQ_DIGITS: usize = 8;

/// Staging key of a session, accepted by `delete` and returned by the sweep.
pub(super) fn session_key(handle: &str) -> BlobKey {
    BlobKey::new(format!("{STAGING_DIR}/{UPLOADS_DIR}/{handle}"))
}

/// Handle of a session key `_staging/uploads/<handle>`, if the key has that shape.
pub(super) fn handle_of_session_key(key: &BlobKey) -> Option<&str> {
    let rest = key
        .as_str()
        .strip_prefix(STAGING_DIR)?
        .strip_prefix('/')?
        .strip_prefix(UPLOADS_DIR)?
        .strip_prefix('/')?;
    is_handle(rest).then_some(rest)
}

pub(super) fn is_handle(name: &str) -> bool {
    name.len() == 32 && name.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl LocalBlobStore {
    pub(super) fn uploads_dir(&self) -> std::path::PathBuf {
        self.inner.staging.join(UPLOADS_DIR)
    }

    fn session_dir(&self, handle: &UploadHandle) -> Result<std::path::PathBuf, BlobError> {
        if !is_handle(handle.as_str()) {
            return Err(BlobError::NotFound);
        }
        Ok(self.uploads_dir().join(handle.as_str()))
    }

    /// Sessions whose newest file is older than `min_age`.
    pub(super) async fn stale_uploads(&self, min_age: Duration) -> Result<Vec<BlobKey>, BlobError> {
        let dir = self.uploads_dir();
        let mut entries = match fs::read_dir(&dir).await {
            Ok(entries) => entries,
            Err(err) if is_absent(err.kind()) => return Ok(Vec::new()),
            Err(err) => return Err(backend("list upload sessions", err)),
        };
        let now = SystemTime::now();
        let mut names = Vec::new();
        while let Some(entry) = entries
            .next_entry()
            .await
            .map_err(|e| backend("list upload sessions", e))?
        {
            let file_name = entry.file_name();
            let Some(name) = file_name.to_str().filter(|n| is_handle(n)) else {
                continue;
            };
            let meta = match fs::symlink_metadata(entry.path()).await {
                Ok(meta) => meta,
                Err(err) if is_absent(err.kind()) => continue,
                Err(err) => return Err(backend("stat upload session", err)),
            };
            if !meta.is_dir() {
                continue;
            }
            let modified = newest_mtime(&entry.path(), meta.modified().ok()).await?;
            if now.duration_since(modified).is_ok_and(|age| age >= min_age) {
                names.push(name.to_owned());
            }
        }
        names.sort_unstable();
        Ok(names.into_iter().map(|n| session_key(&n)).collect())
    }

    async fn load_session(
        &self,
        handle: &UploadHandle,
    ) -> Result<(BlobKey, Vec<(u64, std::path::PathBuf)>, u64), BlobError> {
        let dir = self.session_dir(handle)?;
        let meta = match fs::symlink_metadata(&dir).await {
            Ok(meta) => meta,
            Err(err) if is_absent(err.kind()) => return Err(BlobError::NotFound),
            Err(err) => return Err(backend("stat upload session", err)),
        };
        if !meta.is_dir() {
            return Err(BlobError::NotFound);
        }
        if claimed(&dir).await? {
            return Err(BlobError::NotFound);
        }
        self.read_session(&dir).await
    }

    async fn read_session(
        &self,
        dir: &std::path::Path,
    ) -> Result<(BlobKey, Vec<(u64, std::path::PathBuf)>, u64), BlobError> {
        let key = read_key_file(&dir.join(KEY_FILE)).await?;
        let parts = list_parts(dir).await?;
        let length = parts.iter().map(|(size, _)| *size).sum();
        Ok((key, parts, length))
    }

    /// Takes the session for one `finalize`. The loser of two concurrent calls sees
    /// `NotFound`, so it cannot publish the same key and then delete the winner's blob.
    async fn claim_session(&self, handle: &UploadHandle) -> Result<std::path::PathBuf, BlobError> {
        let dir = self.session_dir(handle)?;
        let meta = match fs::symlink_metadata(&dir).await {
            Ok(meta) => meta,
            Err(err) if is_absent(err.kind()) => return Err(BlobError::NotFound),
            Err(err) => return Err(backend("stat upload session", err)),
        };
        if !meta.is_dir() {
            return Err(BlobError::NotFound);
        }
        let path = dir.join(CLAIM_FILE);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await
        {
            Ok(file) => {
                file.sync_all()
                    .await
                    .map_err(|e| io_write("fsync upload claim", e))?;
                sync_dir(&dir).await;
                Ok(dir)
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => Err(BlobError::NotFound),
            Err(err) if is_absent(err.kind()) => Err(BlobError::NotFound),
            Err(err) => Err(io_write("claim upload session", err)),
        }
    }

    /// After a successful `finalize` the claim stays, so a leftover `key` cannot look
    /// like an empty session and publish over the blob. The sweep deletes the claim
    /// with the rest.
    pub(super) async fn retire_session(&self, handle: &UploadHandle) -> Result<(), BlobError> {
        self.remove_session_files(handle, true).await
    }

    pub(super) async fn remove_session(&self, handle: &UploadHandle) -> Result<(), BlobError> {
        self.remove_session_files(handle, false).await
    }

    async fn remove_session_files(
        &self,
        handle: &UploadHandle,
        keep_claim: bool,
    ) -> Result<(), BlobError> {
        let dir = self.session_dir(handle)?;
        // `key` first: without it no second `finalize` can publish what is left.
        match fs::remove_file(dir.join(KEY_FILE)).await {
            Ok(()) => {}
            Err(err) if is_absent(err.kind()) => {}
            Err(err) => return Err(backend("remove upload session", err)),
        }
        if keep_claim {
            return remove_except_claim(&dir).await;
        }
        match fs::remove_dir_all(&dir).await {
            Ok(()) => Ok(()),
            Err(err) if is_absent(err.kind()) => Ok(()),
            Err(err) => Err(backend("remove upload session", err)),
        }
    }
}

#[async_trait]
impl ResumableBlobStore for LocalBlobStore {
    async fn begin_resumable(&self, key: &BlobKey) -> Result<UploadHandle, BlobError> {
        validate_key(key).map_err(invalid_key)?;
        fs::create_dir_all(self.uploads_dir())
            .await
            .map_err(|e| io_write("create uploads directory", e))?;
        for _ in 0..8 {
            let handle = UploadHandle::new(Uuid::now_v7().simple().to_string())?;
            let dir = self.uploads_dir().join(handle.as_str());
            match fs::create_dir(&dir).await {
                Ok(()) => {
                    write_key_file(&dir.join(KEY_FILE), key.as_str()).await?;
                    return Ok(handle);
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(io_write("create upload session", err)),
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
        self.inner.guard.check(chunk.len() as u64)?;
        if chunk.is_empty() {
            return Ok(());
        }
        let dir = self.session_dir(handle)?;
        let seq = u32::try_from(parts.len()).map_err(|_| {
            backend(
                "stage upload chunk",
                "upload has more chunks than the store can name",
            )
        })?;
        let part_name = format!("{seq:0SEQ_DIGITS$}{PART_SUFFIX}");
        // A unique name: a cancelled write leaves a file the next append does not reopen.
        let tmp_name = format!(
            ".{seq:0SEQ_DIGITS$}.{}{TMP_SUFFIX}",
            Uuid::now_v7().simple()
        );
        let tmp_path = dir.join(&tmp_name);
        let part_path = dir.join(&part_name);
        write_chunk_file(&tmp_path, &chunk).await?;
        match fs::hard_link(&tmp_path, &part_path).await {
            Ok(()) => {
                let _ = fs::remove_file(&tmp_path).await;
                sync_dir(&dir).await;
                Ok(())
            }
            Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                let _ = fs::remove_file(&tmp_path).await;
                Err(BlobError::RangeNotSatisfiable)
            }
            Err(err) => {
                let _ = fs::remove_file(&tmp_path).await;
                Err(io_write("publish upload chunk", err))
            }
        }
    }

    async fn length(&self, handle: &UploadHandle) -> Result<u64, BlobError> {
        let (_, _, length) = self.load_session(handle).await?;
        Ok(length)
    }

    async fn finalize(&self, handle: UploadHandle) -> Result<BlobCommit, BlobError> {
        let dir = self.claim_session(&handle).await?;
        let (key, parts, length) = self.read_session(&dir).await?;
        let mut writer = self.begin(&key, Some(length)).await?;
        for (_, path) in &parts {
            if let Err(err) = stream_file(writer.as_mut(), path).await {
                let _ = writer.abort().await;
                return Err(err);
            }
        }
        let commit = writer.commit().await?;
        if let Err(err) = self.retire_session(&handle).await {
            tracing::warn!(error = %err, "upload session remained after finalize");
        }
        Ok(commit)
    }

    async fn abort(&self, handle: UploadHandle) -> Result<(), BlobError> {
        if !is_handle(handle.as_str()) {
            return Ok(());
        }
        self.remove_session(&handle).await
    }
}

async fn remove_except_claim(dir: &std::path::Path) -> Result<(), BlobError> {
    let mut entries = match fs::read_dir(dir).await {
        Ok(entries) => entries,
        Err(err) if is_absent(err.kind()) => return Ok(()),
        Err(err) => return Err(backend("list upload session", err)),
    };
    while let Some(entry) = entries
        .next_entry()
        .await
        .map_err(|e| backend("list upload session", e))?
    {
        if entry.file_name() == CLAIM_FILE {
            continue;
        }
        let path = entry.path();
        let meta = match fs::symlink_metadata(&path).await {
            Ok(meta) => meta,
            Err(err) if is_absent(err.kind()) => continue,
            Err(err) => return Err(backend("stat upload session file", err)),
        };
        let outcome = if meta.is_dir() {
            fs::remove_dir_all(&path).await
        } else {
            fs::remove_file(&path).await
        };
        match outcome {
            Ok(()) => {}
            Err(err) if is_absent(err.kind()) => {}
            Err(err) => return Err(backend("remove upload session", err)),
        }
    }
    Ok(())
}

async fn claimed(dir: &std::path::Path) -> Result<bool, BlobError> {
    match fs::symlink_metadata(dir.join(CLAIM_FILE)).await {
        Ok(_) => Ok(true),
        Err(err) if is_absent(err.kind()) => Ok(false),
        Err(err) => Err(backend("stat upload claim", err)),
    }
}

async fn write_key_file(path: &std::path::Path, key: &str) -> Result<(), BlobError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await
        .map_err(|e| io_write("create upload key file", e))?;
    file.write_all(key.as_bytes())
        .await
        .map_err(|e| io_write("write upload key file", e))?;
    file.sync_all()
        .await
        .map_err(|e| io_write("fsync upload key file", e))?;
    Ok(())
}

async fn read_key_file(path: &std::path::Path) -> Result<BlobKey, BlobError> {
    let meta = fs::symlink_metadata(path)
        .await
        .map_err(|e| io_read("stat upload key file", e))?;
    if !meta.is_file() {
        return Err(BlobError::NotFound);
    }
    let mut file = File::open(path)
        .await
        .map_err(|e| io_read("open upload key file", e))?;
    let mut text = String::new();
    file.read_to_string(&mut text)
        .await
        .map_err(|e| io_read("read upload key file", e))?;
    let key = BlobKey::new(text);
    validate_key(&key).map_err(|_| BlobError::NotFound)?;
    Ok(key)
}

async fn write_chunk_file(path: &std::path::Path, chunk: &Bytes) -> Result<(), BlobError> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .await
        .map_err(|e| io_write("create upload chunk", e))?;
    file.write_all(chunk)
        .await
        .map_err(|e| io_write("write upload chunk", e))?;
    file.sync_all()
        .await
        .map_err(|e| io_write("fsync upload chunk", e))?;
    Ok(())
}

async fn list_parts(dir: &std::path::Path) -> Result<Vec<(u64, std::path::PathBuf)>, BlobError> {
    let mut entries = fs::read_dir(dir)
        .await
        .map_err(|e| backend("list upload chunks", e))?;
    let mut found = Vec::new();
    while let Some(entry) = entries
        .next_entry()
        .await
        .map_err(|e| backend("list upload chunks", e))?
    {
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        let Some(seq) = parse_part_name(name) else {
            continue;
        };
        let meta = fs::symlink_metadata(entry.path())
            .await
            .map_err(|e| backend("stat upload chunk", e))?;
        if !meta.is_file() {
            continue;
        }
        found.push((seq, meta.len(), entry.path()));
    }
    found.sort_unstable_by_key(|(seq, _, _)| *seq);
    for (index, (seq, _, _)) in found.iter().enumerate() {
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
    Ok(found
        .into_iter()
        .map(|(_, size, path)| (size, path))
        .collect())
}

fn parse_part_name(name: &str) -> Option<u32> {
    let stem = name.strip_suffix(PART_SUFFIX)?;
    if stem.len() != SEQ_DIGITS || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    stem.parse().ok()
}

async fn stream_file(writer: &mut dyn BlobWriter, path: &std::path::Path) -> Result<(), BlobError> {
    let file = File::open(path)
        .await
        .map_err(|e| io_read("open upload chunk", e))?;
    let mut stream = ReaderStream::with_capacity(file, READ_CHUNK_BYTES);
    while let Some(item) = stream.next().await {
        let chunk = item.map_err(|e| backend("read upload chunk", e))?;
        writer.write(chunk).await?;
    }
    Ok(())
}

async fn newest_mtime(
    dir: &std::path::Path,
    dir_mtime: Option<SystemTime>,
) -> Result<SystemTime, BlobError> {
    let mut newest = dir_mtime.unwrap_or(SystemTime::UNIX_EPOCH);
    let mut entries = fs::read_dir(dir)
        .await
        .map_err(|e| backend("list upload session", e))?;
    while let Some(entry) = entries
        .next_entry()
        .await
        .map_err(|e| backend("list upload session", e))?
    {
        let meta = match fs::symlink_metadata(entry.path()).await {
            Ok(meta) => meta,
            Err(err) if is_absent(err.kind()) => continue,
            Err(err) => return Err(backend("stat upload session file", err)),
        };
        if let Ok(modified) = meta.modified()
            && modified > newest
        {
            newest = modified;
        }
    }
    Ok(newest)
}

async fn sync_dir(path: &std::path::Path) {
    let synced = match File::open(path).await {
        Ok(dir) => dir.sync_all().await,
        Err(err) => Err(err),
    };
    if let Err(err) = synced {
        tracing::warn!(error = %err, "upload session directory fsync failed");
    }
}
