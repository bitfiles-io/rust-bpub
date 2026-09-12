use thiserror::Error;

/// Errors produced while detecting or decoding a BPUB v5 payload.
#[derive(Debug, Error)]
pub enum Bpub5Error {
    #[error("transaction has no witness data")]
    NoWitnessData,

    #[error("no BPUB v5 multisig scripts found in this transaction")]
    NoBpubScripts,

    #[error("auto-detect found multiple distinct control pubkeys")]
    AmbiguousControlPubkey,

    #[error("empty BPUB payload")]
    EmptyPayload,

    #[error("truncated BPUB v5 length prefix")]
    TruncatedLengthPrefix,

    #[error("invalid BPUB v5 body length")]
    InvalidBodyLength,

    #[error("truncated BPUB v5 stream (missing bytes)")]
    TruncatedStream,

    #[error("truncated BPUB v5 header")]
    TruncatedHeader,

    #[error("unrecognized BPUB stream (legacy v3.5 'BPUB' magic present)")]
    LegacyMagicPresent,

    #[error("unsupported BPUB version: {0} (only version 5 is supported)")]
    UnsupportedVersion(u8),

    #[error("truncated BPUB v5 meta section")]
    TruncatedMeta,

    #[error("failed to inflate metadata: {0}")]
    MetaInflate(std::io::Error),

    #[error("failed to parse metadata JSON: {0}")]
    MetaJson(serde_json::Error),

    #[error("failed to inflate content: {0}")]
    ContentInflate(std::io::Error),

    #[error("content size mismatch: header claims {expected}, got {actual}")]
    SizeMismatch { expected: u64, actual: u64 },

    #[error("content SHA-256 mismatch")]
    ShaMismatch,
}
