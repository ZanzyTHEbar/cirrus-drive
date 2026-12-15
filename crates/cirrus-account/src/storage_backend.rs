//! Authenticated remote storage operations shared by the account workflows.
//!
//! OpenCloud is wired at session composition, not selected at runtime. OIDC and
//! Graph Space discovery remain outside the port and still assume OpenCloud.
//! Other adapters would need to supply stable remote IDs and validators that
//! fit the retained strong ETag format. The account engine, not the backend,
//! owns request admission, readback, journaling and uncertain-outcome recovery.

use std::io::{self, Read};
use std::ops::RangeInclusive;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};

use crate::{AccountError, DirectorySnapshot, FileVersion, account_storage::StorageRoot};

// Bound complete decoded metadata for snapshot and handle consumers.
// FUSE also has an independent 16,384-live-inode mount limit.
pub(crate) const MAX_ENTRIES: usize = 16_383;
pub(crate) const MAX_METADATA: usize = 2 * 1024 * 1024;
pub(crate) const MAX_PATH_DEPTH: usize = 128;

pub(crate) fn valid_path_segment(segment: &str) -> bool {
    !segment.is_empty()
        && !matches!(segment, "." | "..")
        && !segment.contains('/')
        && !segment.chars().any(char::is_control)
}

/// Validates a logical path, allowing the empty path for the root.
pub(crate) fn valid_logical_path(path: &[String]) -> bool {
    path.len() <= MAX_PATH_DEPTH && path.iter().all(|part| valid_path_segment(part))
}

/// Reads at most one byte beyond the caller's bounded expected length.
/// `None` means the input length did not match or the probe limit overflowed.
pub(crate) fn read_exact_body(reader: impl Read, expected: u64) -> io::Result<Option<Vec<u8>>> {
    let Some(limit) = expected.checked_add(1) else {
        return Ok(None);
    };
    let mut body = Vec::new();
    reader.take(limit).read_to_end(&mut body)?;
    Ok((body.len() as u64 == expected).then_some(body))
}

pub(crate) enum MetadataMode {
    /// Permit the adapter's bounded transient-metadata retry policy.
    Retry,
    /// At most one observation with the adapter's default timeout.
    Once,
    /// At most one observation with the specified request timeout.
    Timed(Duration),
}

pub(crate) struct WriteBody {
    pub(crate) reader: Box<dyn Read + Send>,
    pub(crate) length: u64,
}

impl WriteBody {
    pub(crate) fn new(reader: impl Read + Send + 'static, length: u64) -> Self {
        Self {
            reader: Box::new(reader),
            length,
        }
    }
}

pub(crate) enum WriteCondition<'a> {
    Create,
    Replace(&'a str),
}

pub(crate) enum NamespaceChange<'a> {
    CreateDirectory,
    Delete(&'a str),
}

pub(crate) enum MutationOutcome {
    /// The server acknowledged the request; this is not proof of commit.
    /// The value is the original HTTP response status (200, 201, or 204 for
    /// OpenCloud), preserved as `http_status` in existing namespace receipts.
    /// Callers must still verify the result and retain uncertain-outcome recovery.
    Acknowledged(u16),
    PreconditionRejected,
    Rejected,
    /// No reliable acknowledgement or definite rejection. Do not retry the mutation.
    Unconfirmed,
}

impl MutationOutcome {
    pub(crate) fn definitely_rejected(&self) -> bool {
        matches!(self, Self::PreconditionRejected | Self::Rejected)
    }
}

pub(crate) trait StorageBackend: Send + Sync {
    /// Returns only a bounded, complete listing with the directory's own ID and validator.
    fn directory_snapshot(
        &self,
        storage: &StorageRoot,
        space: &str,
        path: &[String],
        mode: MetadataMode,
    ) -> Result<DirectorySnapshot, AccountError>;

    /// Validates that the response matches the requested bounded inclusive range and version.
    ///
    /// OpenCloud checks the response range, body length, and ETag, but does not
    /// guarantee that the server atomically binds the returned bytes to that
    /// representation. Callers must retain before-and-after version checks.
    fn read_range(
        &self,
        version: &FileVersion,
        range: RangeInclusive<u64>,
    ) -> Result<Vec<u8>, AccountError>;

    /// Streams an exact-length body and requests create-only or matching-version behavior.
    ///
    /// OpenCloud does not guarantee atomic enforcement; concurrent PUTs can
    /// race even with `If-None-Match: *`. An acknowledgement does not prove a
    /// commit. Callers must retain readback verification and uncertain-outcome recovery.
    fn put_file(
        &self,
        space: &str,
        path: &[String],
        body: WriteBody,
        condition: WriteCondition<'_>,
    ) -> Result<MutationOutcome, AccountError>;

    fn change_namespace(
        &self,
        space: &str,
        path: &[String],
        change: NamespaceChange<'_>,
    ) -> Result<MutationOutcome, AccountError>;

    /// Requests a move conditioned on the source validator and replacement policy.
    ///
    /// OpenCloud MOVE can race even when replacement is disallowed. Callers
    /// must retain readback verification and uncertain-outcome recovery.
    fn move_directory(
        &self,
        space: &str,
        paths: (&[String], &[String]),
        validator: &str,
        replace: bool,
    ) -> Result<MutationOutcome, AccountError>;
}

/// Validators still use the strong ETag form in cache keys and retained state.
pub(crate) fn strong_etag(value: &str) -> bool {
    let bytes = value.as_bytes();
    (2..=1024).contains(&bytes.len())
        && bytes[0] == b'"'
        && bytes[bytes.len() - 1] == b'"'
        && bytes[1..bytes.len() - 1]
            .iter()
            .all(|byte| *byte == 0x21 || (0x23..=0x7e).contains(byte))
}

pub(crate) fn valid_remote_id(id: &str) -> bool {
    !id.is_empty()
        && !id.chars().any(char::is_control)
        && !id.starts_with("cirrus-staged:")
        && !id.starts_with("cirrus-dir:")
}

/// One immediate child in an authenticated Space directory.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Entry {
    pub(super) name: String,
    pub(super) directory: bool,
    pub(super) size: Option<u64>,
    pub(super) modified: SystemTime,
    pub(super) id: String,
    pub(super) etag: Option<String>,
    pub(super) checksums: Vec<String>,
}

impl Entry {
    pub(crate) fn with_name(&self, name: String) -> Self {
        let mut entry = self.clone();
        entry.name = name;
        entry
    }
    pub(crate) fn staged_directory(name: String, id: i64) -> Self {
        Self {
            name,
            directory: true,
            size: None,
            modified: std::time::UNIX_EPOCH,
            id: format!("cirrus-dir:{id}"),
            etag: None,
            checksums: Vec::new(),
        }
    }
    pub(crate) fn staged(name: String, id: i64, size: u64, staged: &str) -> Self {
        Self {
            name,
            directory: false,
            size: Some(size),
            modified: std::time::UNIX_EPOCH,
            id: format!("cirrus-staged:{id}"),
            etag: Some(format!("\"cirrus-staged-{staged}\"")),
            checksums: Vec::new(),
        }
    }
    /// Original UTF-8 name of the child.
    pub fn name(&self) -> &str {
        &self.name
    }
    /// Whether the child is a directory.
    pub fn is_directory(&self) -> bool {
        self.directory
    }
    /// Size of a regular file, if supplied by the server.
    pub fn size(&self) -> Option<u64> {
        self.size
    }
    /// Last modification time supplied by the server.
    pub fn modified(&self) -> SystemTime {
        self.modified
    }
    /// Stable server resource identifier.
    pub fn id(&self) -> &str {
        &self.id
    }
    /// Strong representation validator, when available.
    pub fn etag(&self) -> Option<&str> {
        self.etag.as_deref()
    }
    /// Server-provided checksums, not yet independently verified.
    pub fn checksums(&self) -> &[String] {
        &self.checksums
    }
}
