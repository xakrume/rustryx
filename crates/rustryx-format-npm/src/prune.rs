//! Taking versions out of a package document, and the document away with the last of them.
//!
//! The content of a version always goes first, because that is where a refusal is decided. What
//! follows here can meet other requests on the same package, and one rule settles all of them: a
//! version leaves the document only when its tarball is not there, looked up **after** the
//! document was read. A version published in the meantime, also the same one again, has its
//! tarball before it is listed, so it is never taken out; and an entry that was read before its
//! tarball was found missing describes content that is gone.
//!
//! What can still go wrong needs a request that stands still between reading a document and
//! writing the next one, while others remove the whole package **and** publish it anew: the
//! numbers of the generations start again, so the late write can end up above the new document
//! and hide it. The numbers would have to outlive the package to close that.

use rustryx_format_core::FormatError;
use semver::Version;

use crate::blocking::Blocking;
use crate::docstore::{Attempt, DocStore, MAX_ATTEMPTS, Reason, too_many_writers};
use crate::packument::Packument;

impl DocStore<'_> {
    /// Takes versions whose content is gone out of the document: those of `candidates`, or all
    /// there are with `None`. When no version is left the document goes. No document, or nothing
    /// to take out, is a success.
    ///
    /// `preferred_latest` is what `latest` points to when it has to move and the version is still
    /// there; otherwise it falls back to a remaining version.
    ///
    /// # Errors
    /// Store errors, a refusal to write or delete a document (a full quota, an immutability
    /// rule), and `Unavailable` when every round was lost to other writers. Whatever the error,
    /// a later call finishes the work.
    pub(crate) async fn drop_versions(
        &self,
        blocking: &Blocking,
        max_bytes: u64,
        candidates: Option<&[Version]>,
        preferred_latest: Option<&Version>,
    ) -> Result<(), FormatError> {
        let mut candidates = candidates;
        for _ in 0..MAX_ATTEMPTS {
            let read = self.generations().await?;
            let Some(current) = read.last() else {
                return Ok(());
            };
            let document = self.parse(current, blocking, max_bytes).await?;
            let gone = self.without_content(&document, candidates).await?;
            if gone.len() == document.versions().len() {
                // Look again: a publish may have stored the next generation meanwhile, and that
                // one still lists what went.
                self.remove(&read).await?;
                continue;
            }
            if gone.is_empty() {
                return Ok(());
            }
            let bytes = self
                .without(document, gone, preferred_latest, blocking)
                .await?;
            if bytes.len() as u64 > max_bytes {
                return Err(FormatError::PayloadTooLarge { limit: max_bytes });
            }
            match self.store_after(&read, bytes, Reason::Removal).await? {
                // Whoever removed the document removed versions this write brought back, and
                // which ones is not known here.
                Attempt::Stored {
                    base_removed: true, ..
                } => candidates = None,
                Attempt::Stored { current: true, .. } => return Ok(()),
                Attempt::Stored { .. } | Attempt::Lost => {}
            }
        }
        Err(too_many_writers())
    }

    /// The versions of `document` among `candidates` whose tarball does not exist.
    async fn without_content(
        &self,
        document: &Packument,
        candidates: Option<&[Version]>,
    ) -> Result<Vec<Version>, FormatError> {
        let repository = self.cx.repository().id;
        let assets = &self.cx.ports().assets;
        let mut gone = Vec::new();
        for version in document.versions().keys() {
            if candidates.is_some_and(|candidates| !candidates.contains(version)) {
                continue;
            }
            let path = self.package.tarball_path(version);
            if assets.get_by_path(repository, &path).await?.is_none() {
                gone.push(version.clone());
            }
        }
        Ok(gone)
    }

    /// The stored form of `document` without the versions `gone`.
    async fn without(
        &self,
        mut document: Packument,
        gone: Vec<Version>,
        preferred_latest: Option<&Version>,
        blocking: &Blocking,
    ) -> Result<Vec<u8>, FormatError> {
        let (preferred, now) = (preferred_latest.cloned(), self.cx.now());
        let wait = self.cx.limits().blocking_permit_wait;
        blocking
            .run(wait, move || {
                for version in &gone {
                    document.remove_version(version, preferred.as_ref());
                }
                document.touch(now);
                document.to_stored_vec()
            })
            .await
    }
}
