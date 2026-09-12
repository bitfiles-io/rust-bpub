use std::fs;

use bpub::{decode_bpub5_transaction_auto, ControlPubkey};

fn sample_tx() -> bitcoin::Transaction {
    let raw = fs::read_to_string("data/transaction.txt").expect("read sample transaction");
    let hex_str = raw
        .split("Hex:")
        .nth(1)
        .expect("Hex: section")
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())
        .expect("hex line");
    let rawtx = hex::decode(hex_str).expect("valid hex");
    bitcoin::consensus::deserialize(&rawtx).expect("valid transaction")
}

#[test]
fn recovers_luke_jpg_from_sample_transaction() {
    let tx = sample_tx();
    let expected = fs::read("data/luke.jpg").expect("read expected image");

    let file = decode_bpub5_transaction_auto(&tx).expect("decode BPUB v5 transaction");

    assert_eq!(file.content, expected);
    assert_eq!(file.meta.size, expected.len() as u64);
    assert_eq!(file.meta.mime.as_deref(), Some("image/jpeg"));
    assert_eq!(file.meta.filename.as_deref(), Some("luke.jpg"));
    assert_eq!(
        hex::encode(file.meta.bpub_id),
        "6f0d177f3af04ba8c36c9373e034c8bcfa5816dc85d09d5b2e6d0b34a28927ef"
    );
}

#[test]
fn explicit_control_pubkey_matches_auto_detected() {
    let tx = sample_tx();
    let auto = decode_bpub5_transaction_auto(&tx).unwrap();

    // Control pubkey auto-detected by the Python reference implementation
    // for this sample transaction.
    let control =
        hex::decode("0388a5c118e856a90cf025cef167c00c224e96e2184229e450b6f59cd60dc2dda9")
            .unwrap();
    let control: [u8; 33] = control.try_into().unwrap();

    let explicit =
        bpub::decode_bpub5_transaction(&tx, ControlPubkey::Explicit(control)).unwrap();

    assert_eq!(auto, explicit);
}
