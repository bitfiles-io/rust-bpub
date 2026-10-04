//! Multipart files: a file too large for one reveal transaction is split
//! across several *part* inscriptions, tied together by a *manifest*
//! inscription whose txid is the file's link. Both are ordinary v5
//! inscriptions, so decoding either is unchanged; this module reads the
//! manifest and puts the parts back together.
//!
//! The manifest (mime [`MULTIPART_MANIFEST_MIME`]) is JSON:
//!
//! ```text
//! {
//!   "bpub_manifest": 1,
//!   "mime": "video/mp4",
//!   "filename": "clip.mp4",
//!   "size": 1048576,
//!   "sha256": "<sha256 of the reassembled, uncompressed file>",
//!   "compression": "deflate-raw",
//!   "parts": ["<txid>", "<txid>"]
//! }
//! ```
//!
//! Parts (mime [`MULTIPART_PART_MIME`]) hold consecutive slices of the file,
//! raw-DEFLATE compressed as a whole first when `compression` is
//! `"deflate-raw"`. Each part's own stream header already commits to its
//! SHA-256, so the manifest lists only txids. The file's v5 bpub id is derived
//! from `sha256` and `size`, so a multipart file has the same id it would have
//! had as a single inscription.

use std::io::Read;
use std::str::FromStr;

use bitcoin::Txid;
use hashes::sha256;
use thiserror::Error;

use crate::stream::{bpub_v5_id_from_hash, Bpub5Meta};

/// Mime of a manifest inscription.
pub const MULTIPART_MANIFEST_MIME: &str = "application/vnd.bpub.manifest+json";

/// Mime of a part inscription.
pub const MULTIPART_PART_MIME: &str = "application/vnd.bpub.part";

/// The only manifest version this crate reads.
pub const MULTIPART_MANIFEST_VERSION: u64 = 1;

/// How the parts' joined contents encode the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultipartCompression {
    None,
    DeflateRaw,
}

/// A parsed multipart manifest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BpubManifest {
    pub mime: Option<String>,
    pub filename: Option<String>,
    /// Size of the reassembled, uncompressed file.
    pub size: u64,
    /// SHA-256 of the reassembled, uncompressed file.
    pub sha256: [u8; 32],
    pub compression: MultipartCompression,
    /// The part inscriptions' txids, in order.
    pub parts: Vec<Txid>,
}

impl BpubManifest {
    /// Metadata for the reassembled file, shaped like a single inscription's,
    /// with the bpub id derived from `sha256` and `size`.
    pub fn file_meta(&self) -> Bpub5Meta {
        Bpub5Meta {
            size: self.size,
            sha256: self.sha256,
            mime: self.mime.clone(),
            filename: self.filename.clone(),
            bpub_id: bpub_v5_id_from_hash(&self.sha256, self.size),
        }
    }
}

/// Errors produced while reading a manifest or reassembling its parts.
#[derive(Debug, Error)]
pub enum ManifestError {
    #[error("manifest is not valid JSON: {0}")]
    Json(serde_json::Error),

    #[error("manifest is not a JSON object")]
    NotAnObject,

    #[error("unsupported manifest version: {0}")]
    UnsupportedVersion(String),

    #[error("unsupported manifest compression: {0}")]
    UnsupportedCompression(String),

    #[error("manifest has no parts")]
    NoParts,

    #[error("manifest field `{0}` is missing or invalid")]
    InvalidField(&'static str),

    #[error("manifest part {0} is not a txid")]
    InvalidPartTxid(usize),

    #[error("expected {expected} parts, got {actual}")]
    PartCount { expected: usize, actual: usize },

    #[error("failed to inflate the reassembled file: {0}")]
    Inflate(std::io::Error),

    #[error("reassembled file size mismatch: manifest says {expected}, got {actual}")]
    SizeMismatch { expected: u64, actual: u64 },

    #[error("reassembled file SHA-256 mismatch")]
    ShaMismatch,
}

/// True when decoded metadata marks the inscription as a multipart manifest.
pub fn is_manifest_meta(meta: &Bpub5Meta) -> bool {
    meta.mime.as_deref() == Some(MULTIPART_MANIFEST_MIME)
}

/// True when decoded metadata marks the inscription as one part of a multipart file.
pub fn is_part_meta(meta: &Bpub5Meta) -> bool {
    meta.mime.as_deref() == Some(MULTIPART_PART_MIME)
}

/// Parse and validate a manifest inscription's content.
pub fn parse_manifest(content: &[u8]) -> Result<BpubManifest, ManifestError> {
    let json: serde_json::Value = serde_json::from_slice(content).map_err(ManifestError::Json)?;
    let object = json.as_object().ok_or(ManifestError::NotAnObject)?;

    let version = object.get("bpub_manifest");
    if version.and_then(serde_json::Value::as_u64) != Some(MULTIPART_MANIFEST_VERSION) {
        return Err(ManifestError::UnsupportedVersion(display(version)));
    }
    let compression = match object.get("compression").and_then(serde_json::Value::as_str) {
        Some("none") => MultipartCompression::None,
        Some("deflate-raw") => MultipartCompression::DeflateRaw,
        _ => return Err(ManifestError::UnsupportedCompression(display(object.get("compression")))),
    };
    let raw_parts = match object.get("parts").and_then(serde_json::Value::as_array) {
        Some(parts) if !parts.is_empty() => parts,
        _ => return Err(ManifestError::NoParts),
    };
    let parts = raw_parts
        .iter()
        .enumerate()
        .map(|(index, part)| {
            part.as_str()
                .filter(|txid| is_hex(txid, 64))
                .and_then(|txid| Txid::from_str(txid).ok())
                .ok_or(ManifestError::InvalidPartTxid(index))
        })
        .collect::<Result<Vec<_>, _>>()?;

    let size = object
        .get("size")
        .and_then(serde_json::Value::as_u64)
        .filter(|&size| size > 0)
        .ok_or(ManifestError::InvalidField("size"))?;
    let sha256 = object
        .get("sha256")
        .and_then(serde_json::Value::as_str)
        .filter(|sha| is_hex(sha, 64))
        .and_then(|sha| hex::decode(sha).ok())
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .ok_or(ManifestError::InvalidField("sha256"))?;

    Ok(BpubManifest {
        mime: optional_string(object.get("mime")),
        filename: optional_string(object.get("filename")),
        size,
        sha256,
        compression,
        parts,
    })
}

/// Reassemble a multipart file from its parts' contents, in manifest order,
/// checking the result against the manifest's size and SHA-256.
///
/// Inflating stops just past the size the manifest declares, so a manifest
/// can't make this produce more than `size + 1` bytes before failing.
pub fn assemble_multipart<P: AsRef<[u8]>>(
    manifest: &BpubManifest,
    parts: &[P],
) -> Result<Vec<u8>, ManifestError> {
    if parts.len() != manifest.parts.len() {
        return Err(ManifestError::PartCount { expected: manifest.parts.len(), actual: parts.len() });
    }
    let joined: Vec<u8> = parts.iter().flat_map(|part| part.as_ref().iter().copied()).collect();
    let content = match manifest.compression {
        MultipartCompression::None => joined,
        MultipartCompression::DeflateRaw => {
            let mut out = Vec::new();
            flate2::read::DeflateDecoder::new(joined.as_slice())
                .take(manifest.size.saturating_add(1))
                .read_to_end(&mut out)
                .map_err(ManifestError::Inflate)?;
            out
        }
    };
    if content.len() as u64 != manifest.size {
        return Err(ManifestError::SizeMismatch { expected: manifest.size, actual: content.len() as u64 });
    }
    if *sha256::Hash::hash(&content).as_byte_array() != manifest.sha256 {
        return Err(ManifestError::ShaMismatch);
    }
    Ok(content)
}

fn optional_string(value: Option<&serde_json::Value>) -> Option<String> {
    value.and_then(serde_json::Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned)
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| b.is_ascii_hexdigit())
}

fn display(value: Option<&serde_json::Value>) -> String {
    value.map_or_else(|| "(missing)".to_owned(), ToString::to_string)
}
