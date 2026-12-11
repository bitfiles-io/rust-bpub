//! Detection and decoding of BPUB v5 transactions.
//!
//! BPUB embeds arbitrary data into Bitcoin by grinding fake-but-valid
//! compressed secp256k1 pubkeys into a 1-of-N P2WSH multisig redeemScript.
//! A reveal transaction spends those multisig outputs, exposing the
//! redeemScripts (and thus the embedded data) in its witness stack.
//!
//! This crate only handles **BPUB v5**: it will reject legacy v3.5 (`BPUB`
//! magic) and v4 (no mandatory ownership) streams.
//!
//! Transactions are represented with [`bitcoin::Transaction`] so values can
//! be passed directly to/from a `bitcoin`-based node client such as
//! [kyoto](https://github.com/2140-dev/kyoto).
//!
//! ```no_run
//! use bitcoin::consensus::deserialize;
//! use bpub::{decode_bpub5_transaction_auto, Bpub5Error};
//!
//! # fn example(rawtx: &[u8]) -> Result<(), Bpub5Error> {
//! let tx: bitcoin::Transaction = deserialize(rawtx).unwrap();
//! let file = decode_bpub5_transaction_auto(&tx)?;
//! println!("recovered {} bytes, mime={:?}", file.content.len(), file.meta.mime);
//! # Ok(())
//! # }
//! ```

mod error;
mod manifest;
mod script;
mod stream;
mod tx;

pub use error::Bpub5Error;
pub use manifest::{
    assemble_multipart, is_manifest_meta, is_part_meta, parse_manifest, BpubManifest, ManifestError,
    MultipartCompression, MULTIPART_MANIFEST_MIME, MULTIPART_MANIFEST_VERSION, MULTIPART_PART_MIME,
};
pub use script::{
    parse_bpub_multisig, parse_owner_script, BpubMultisig, BpubOwnerScript, ScriptSuffix,
    PADV3_SUFFIX,
};
pub use stream::{compute_bpub_v5_id, decode_bpub5_stream, Bpub5Meta};
pub use tx::{find_bpub5_data_pubkeys, pubkeys_to_stream, ControlPubkey};

/// A fully decoded BPUB v5 file recovered from a reveal transaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bpub5File {
    pub meta: Bpub5Meta,
    pub content: Vec<u8>,
}

/// Detect and decode a BPUB v5 payload from a reveal transaction, requiring
/// every matching data-anchor script to share the same `control_pubkey`.
pub fn decode_bpub5_transaction(
    tx: &bitcoin::Transaction,
    control: ControlPubkey,
) -> Result<Bpub5File, Bpub5Error> {
    let data_pubkeys = find_bpub5_data_pubkeys(tx, control)?;
    let stream = pubkeys_to_stream(&data_pubkeys);
    let (meta, content) = decode_bpub5_stream(&stream)?;
    Ok(Bpub5File { meta, content })
}

/// Convenience wrapper around [`decode_bpub5_transaction`] that auto-detects
/// the control pubkey (erroring if the transaction's matching scripts don't
/// agree on a single one).
pub fn decode_bpub5_transaction_auto(
    tx: &bitcoin::Transaction,
) -> Result<Bpub5File, Bpub5Error> {
    decode_bpub5_transaction(tx, ControlPubkey::Auto)
}

/// Quick, cheap check for whether a transaction is worth attempting to
/// decode as BPUB v5, without doing the (slightly more expensive) stream
/// decode. Useful as a filter step, e.g. after matching a BIP158 filter,
/// before calling [`decode_bpub5_transaction_auto`].
pub fn looks_like_bpub5(tx: &bitcoin::Transaction) -> bool {
    find_bpub5_data_pubkeys(tx, ControlPubkey::Auto).is_ok()
}
