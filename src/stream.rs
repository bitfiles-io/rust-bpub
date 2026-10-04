//! BPUB v5 stream format: the byte layout carried inside the fake pubkeys,
//! independent of how those pubkeys were embedded on-chain.
//!
//! ```text
//! [0:4]   stream_len (uint32, BE) -- length of everything from offset 4 onward
//! [4]     version = 5
//! [5]     flags
//! [6:14]  size_uncompressed (uint64, BE)
//! [14:46] sha256(uncompressed) (32 bytes)
//! [46:48] meta_len (uint16, BE)
//! [48:??] meta_blob_enc (XOR(raw_deflate(JSON)), optional)
//! [..]    content_enc (XOR(deflated data) or XOR(raw data))
//! ```

use std::io::Read;

use hashes::sha256;
use serde::Deserialize;

use crate::error::Bpub5Error;

/// Fixed, public XOR salt used to de-obfuscate the v4/v5 stream body.
/// Not a secret -- it only exists to avoid producing recognizable
/// plaintext/zlib signatures inside the fake pubkeys.
const XOR_SALT: &[u8; 4] = b"\x53\x6a\x19\xa1";

const FLAG_CONTENT_DEFLATED: u8 = 0x01;
const FLAG_METADATA_PRESENT: u8 = 0x02;

const HEADER_LEN: usize = 1 + 1 + 8 + 32 + 2; // version, flags, size, sha256, meta_len

/// Decoded metadata carried alongside a BPUB v5 payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bpub5Meta {
    pub size: u64,
    pub sha256: [u8; 32],
    pub mime: Option<String>,
    pub filename: Option<String>,
    /// `sha256("BPUB5" || sha256(content) || size_be_8)`, either read from the
    /// embedded metadata or (if absent) recomputed from the content.
    pub bpub_id: [u8; 32],
}

#[derive(Debug, Deserialize)]
struct MetaJson {
    mime: Option<String>,
    filename: Option<String>,
    bpub_id: Option<String>,
}

fn xor_obfuscate(data: &[u8]) -> Vec<u8> {
    data.iter()
        .enumerate()
        .map(|(i, b)| b ^ XOR_SALT[i % XOR_SALT.len()])
        .collect()
}

fn raw_inflate(data: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut decoder = flate2::read::DeflateDecoder::new(data);
    let mut out = Vec::new();
    decoder.read_to_end(&mut out)?;
    Ok(out)
}

/// `bpub_id = sha256("BPUB5" || sha256(data) || size_be_8)`
pub fn compute_bpub_v5_id(data: &[u8]) -> [u8; 32] {
    bpub_v5_id_from_hash(sha256::Hash::hash(data).as_byte_array(), data.len() as u64)
}

/// [`compute_bpub_v5_id`] from the content's SHA-256 and size, for when the
/// content itself isn't at hand (e.g. a multipart manifest).
pub(crate) fn bpub_v5_id_from_hash(sha256: &[u8; 32], size: u64) -> [u8; 32] {
    let mut preimage = Vec::with_capacity(5 + 32 + 8);
    preimage.extend_from_slice(b"BPUB5");
    preimage.extend_from_slice(sha256);
    preimage.extend_from_slice(&size.to_be_bytes());
    *sha256::Hash::hash(&preimage).as_byte_array()
}

/// Decode a BPUB v5 stream (as reassembled from data pubkeys) into its
/// metadata and original content.
///
/// Only version 5 is accepted; legacy v3.5 (`BPUB` magic) and v4 (no
/// mandatory ownership) streams are rejected.
pub fn decode_bpub5_stream(payload: &[u8]) -> Result<(Bpub5Meta, Vec<u8>), Bpub5Error> {
    if payload.starts_with(b"BPUB") {
        return Err(Bpub5Error::LegacyMagicPresent);
    }
    if payload.is_empty() {
        return Err(Bpub5Error::EmptyPayload);
    }
    if payload.len() < 4 {
        return Err(Bpub5Error::TruncatedLengthPrefix);
    }

    let body_len = u32::from_be_bytes(payload[0..4].try_into().unwrap()) as usize;
    if body_len == 0 {
        return Err(Bpub5Error::InvalidBodyLength);
    }
    if 4 + body_len > payload.len() {
        return Err(Bpub5Error::TruncatedStream);
    }

    let body = &payload[4..4 + body_len];
    if body.len() < HEADER_LEN {
        return Err(Bpub5Error::TruncatedHeader);
    }

    let version = body[0];
    if version != 5 {
        return Err(Bpub5Error::UnsupportedVersion(version));
    }

    let flags = body[1];
    let size_uncompressed = u64::from_be_bytes(body[2..10].try_into().unwrap());
    let sha_uncompressed: [u8; 32] = body[10..42].try_into().unwrap();
    let meta_len = u16::from_be_bytes(body[42..44].try_into().unwrap()) as usize;

    if body.len() < 44 + meta_len {
        return Err(Bpub5Error::TruncatedMeta);
    }

    let meta_blob_enc = &body[44..44 + meta_len];
    let content_enc = &body[44 + meta_len..];

    let mut mime = None;
    let mut filename = None;
    let mut bpub_id_from_meta = None;

    if meta_len > 0 {
        let meta_deflated = xor_obfuscate(meta_blob_enc);
        let meta_bytes = raw_inflate(&meta_deflated).map_err(Bpub5Error::MetaInflate)?;
        let meta_json: MetaJson =
            serde_json::from_slice(&meta_bytes).map_err(Bpub5Error::MetaJson)?;
        mime = meta_json.mime;
        filename = meta_json.filename;
        if let Some(hex_id) = meta_json.bpub_id {
            if let Ok(bytes) = hex_to_bytes(&hex_id) {
                if bytes.len() == 32 {
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&bytes);
                    bpub_id_from_meta = Some(arr);
                }
            }
        }
    }

    let content_plain = xor_obfuscate(content_enc);
    let content = if flags & FLAG_CONTENT_DEFLATED != 0 {
        raw_inflate(&content_plain).map_err(Bpub5Error::ContentInflate)?
    } else {
        content_plain
    };
    let _ = FLAG_METADATA_PRESENT; // documented but not required for decoding

    if content.len() as u64 != size_uncompressed {
        return Err(Bpub5Error::SizeMismatch {
            expected: size_uncompressed,
            actual: content.len() as u64,
        });
    }
    if *sha256::Hash::hash(&content).as_byte_array() != sha_uncompressed {
        return Err(Bpub5Error::ShaMismatch);
    }

    let bpub_id = bpub_id_from_meta.unwrap_or_else(|| compute_bpub_v5_id(&content));

    Ok((
        Bpub5Meta {
            size: size_uncompressed,
            sha256: sha_uncompressed,
            mime,
            filename,
            bpub_id,
        },
        content,
    ))
}

fn hex_to_bytes(s: &str) -> Result<Vec<u8>, ()> {
    if s.len() % 2 != 0 {
        return Err(());
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| ()))
        .collect()
}
