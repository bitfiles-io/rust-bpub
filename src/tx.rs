//! Scanning a `bitcoin::Transaction`'s input witnesses for BPUB v5 data
//! anchors, mirroring the reference implementation's `txrecover` command.

use std::collections::HashSet;

use bitcoin::blockdata::script::Script;
use bitcoin::Transaction;

use crate::error::Bpub5Error;
use crate::script::parse_bpub_multisig;

/// How to identify the "control" (real, spendable) pubkey among the
/// candidate BPUB multisig scripts found in a transaction's witnesses.
#[derive(Debug, Clone, Copy)]
pub enum ControlPubkey {
    /// Accept whichever control pubkey is used, as long as every matching
    /// script in the transaction agrees on the same one.
    Auto,
    /// Only accept scripts whose control pubkey matches exactly.
    Explicit([u8; 33]),
}

/// Reassemble the original BPUB stream bytes from an ordered list of data
/// pubkeys: each pubkey is `[prefix][31-byte chunk][1-byte nonce]`, and only
/// the 31-byte chunk is kept.
pub fn pubkeys_to_stream(pubkeys: &[[u8; 33]]) -> Vec<u8> {
    pubkeys.iter().flat_map(|pk| pk[1..32].iter().copied()).collect()
}

/// Scan every input witness of `tx` for BPUB data-anchor multisig scripts,
/// returning the concatenated data pubkeys in input order.
///
/// This does not decode the resulting stream -- see [`crate::decode_bpub5_transaction`]
/// for the full pipeline.
pub fn find_bpub5_data_pubkeys(
    tx: &Transaction,
    control: ControlPubkey,
) -> Result<Vec<[u8; 33]>, Bpub5Error> {
    if tx.input.iter().all(|txin| txin.witness.is_empty()) {
        return Err(Bpub5Error::NoWitnessData);
    }

    let expected_control = match control {
        ControlPubkey::Explicit(pk) => Some(pk),
        ControlPubkey::Auto => None,
    };

    let mut all_data_pubkeys = Vec::new();
    let mut detected_controls: HashSet<[u8; 33]> = HashSet::new();

    for txin in &tx.input {
        let witness = &txin.witness;
        if witness.len() < 2 {
            continue;
        }
        let Some(redeem_script_bytes) = witness.last() else {
            continue;
        };
        let redeem_script = Script::from_bytes(redeem_script_bytes);

        let Some(multisig) = parse_bpub_multisig(redeem_script) else {
            continue;
        };

        match expected_control {
            Some(expected) if multisig.control_pubkey != expected => continue,
            Some(_) => {}
            None => {
                detected_controls.insert(multisig.control_pubkey);
            }
        }

        all_data_pubkeys.extend(multisig.data_pubkeys);
    }

    if expected_control.is_none() && detected_controls.len() > 1 {
        return Err(Bpub5Error::AmbiguousControlPubkey);
    }

    if all_data_pubkeys.is_empty() {
        return Err(Bpub5Error::NoBpubScripts);
    }

    Ok(all_data_pubkeys)
}
