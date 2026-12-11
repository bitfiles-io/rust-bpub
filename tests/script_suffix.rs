//! Data-anchor scripts with something after `OP_CHECKMULTISIG`: the `padv1`/`padv2`/`padv3`
//! suffixes the reference implementation (github.com/djkazic/bpub) has built since 2026-11-13,
//! and unknown future ones.

use std::fs;

use bitcoin::ScriptBuf;
use bpub::{decode_bpub5_transaction_auto, parse_bpub_multisig, ScriptSuffix};
use hashes::sha256;

/// Input 0's redeemScript from btcb2 reveal
/// 92134fa037838f10f6de77dd3ca4d7d4f4b4a239654949d7d2613ca28f8e19bb (height 983412), built by
/// the reference implementation's default `padv3` layout: 1-of-11, then `OP_1 OP_EQUAL`.
const REAL_PADV3_SCRIPT: &str = "51210200009d3405030000000000009ce92548d58aa2b66f368371ac3b91f8ff4b2a0221035bcc82c9c45ce8db319054968ed15d00754ea658af914a09e182d1a99709a0012102997598f278c7137030b2f81b781de8aec46e089696e8a920ce6bb5084b6563002103493df9c14600a57ffb7ab599ee18536f6f8369e12d6d9f11e415dfc2593f9a002102616cf26d92dec3c5cf00da83f43fbcad989f37baad97c49a80c7b36bd091cf0121023ed991475b22bf7b1f6cc7d17cf54eabcb8fef1b12608e4ba19a571d6ec6b0012103841dd65a84f74fbd843de12363a3d0246717baa852fe1cbc9dfe5fe957726c002103a78043fcae9ef348f9cd63cb6dfc261752c2ab3361f819a95b6a1943a068650021020d52ae199103bac971035a86964b7201f9eb45e9d1cc6f1ca85a8b12bb595000210223bb597003a7654b17a775540fbb4944008f6d7b08a85a631fafaa5d6b433c022103fc1df6339d33d2a3a98248302a9de71eec9eb4ceee9f9b37f16fd2a1f59493785bae5187";

fn script(hex_str: &str) -> ScriptBuf {
    ScriptBuf::from_bytes(hex::decode(hex_str).unwrap())
}

/// `OP_1 <keys...> OP_N OP_CHECKMULTISIG <suffix>`, with `keys` 33-byte pushes.
fn multisig(keys: &[[u8; 33]], suffix: &[u8]) -> ScriptBuf {
    let mut s = vec![0x51];
    for k in keys {
        s.push(33);
        s.extend_from_slice(k);
    }
    s.push(0x50 + keys.len() as u8);
    s.push(0xae);
    s.extend_from_slice(suffix);
    ScriptBuf::from_bytes(s)
}

fn keys(n: usize) -> Vec<[u8; 33]> {
    (0..n)
        .map(|i| {
            let mut k = [i as u8; 33];
            k[0] = 0x02 + (i as u8 & 1);
            k
        })
        .collect()
}

fn padv1() -> Vec<u8> {
    let mut s = vec![0x6b];
    s.extend([0x6d; 6]);
    s.extend([0x75, 0x6c, 0x51, 0x64]);
    s.extend([0xac; 13]);
    s.push(0x68);
    s
}

fn padv2() -> Vec<u8> {
    let mut s = vec![0x6b, 0x82, 0x01, 0x40, 0x87, 0x64];
    s.extend([0xac; 13]);
    s.push(0x68);
    s.extend([0x6d; 6]);
    s.extend([0x75, 0x6c]);
    s
}

#[test]
fn parses_a_real_padv3_script() {
    let parsed = parse_bpub_multisig(&script(REAL_PADV3_SCRIPT)).expect("padv3 script parses");
    assert_eq!(parsed.suffix, ScriptSuffix::PadV3);
    assert_eq!(parsed.data_pubkeys.len(), 10);
    assert_eq!(
        hex::encode(parsed.control_pubkey),
        "03fc1df6339d33d2a3a98248302a9de71eec9eb4ceee9f9b37f16fd2a1f5949378"
    );
}

#[test]
fn decodes_a_real_padv2_reveal() {
    // btcb2 reveal 90228a986c1f473f03072bfd44e8380fd3736b7af668dcf0a26bfc1f3e0e682a (height
    // 982940): five padv2 inputs, each spent with 13 padding items ahead of the usual
    // [dummy, signature, redeemScript].
    let raw = hex::decode(fs::read_to_string("data/padv2_reveal.hex").unwrap().trim()).unwrap();
    let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&raw).unwrap();
    assert_eq!(
        tx.compute_txid().to_string(),
        "90228a986c1f473f03072bfd44e8380fd3736b7af668dcf0a26bfc1f3e0e682a"
    );
    for txin in &tx.input {
        assert_eq!(txin.witness.len(), 16);
        let redeem = bitcoin::Script::from_bytes(txin.witness.last().unwrap());
        assert_eq!(parse_bpub_multisig(redeem).unwrap().suffix, ScriptSuffix::PadV2);
    }

    let file = decode_bpub5_transaction_auto(&tx).expect("decode padv2 reveal");
    assert_eq!(file.meta.filename.as_deref(), Some("link.jpg"));
    assert_eq!(file.meta.mime.as_deref(), Some("image/jpeg"));
    assert_eq!(file.content.len(), 2199);
    assert_eq!(
        hex::encode(sha256::Hash::hash(&file.content).as_byte_array()),
        "8badb1f510f4c281c1bae875d7caa8f74e53a00de1d476e3d0076bcd1b9caf5f"
    );
    assert_eq!(
        hex::encode(file.meta.bpub_id),
        "45b142ac120a98e1a6064d57954146c84803f8cc9641bc3fcc03d7c7a16e1833"
    );
}

#[test]
fn classifies_every_known_suffix() {
    let k = keys(11);
    for (suffix, expected) in [
        (vec![], ScriptSuffix::None),
        (padv1(), ScriptSuffix::PadV1),
        (padv2(), ScriptSuffix::PadV2),
        (vec![0x51, 0x87], ScriptSuffix::PadV3),
    ] {
        let parsed = parse_bpub_multisig(&multisig(&k, &suffix)).expect("parses");
        assert_eq!(parsed.suffix, expected);
        assert_eq!(parsed.data_pubkeys, k[..10]);
        assert_eq!(parsed.control_pubkey, k[10]);
    }
}

#[test]
fn reads_data_keys_behind_an_unknown_suffix() {
    let k = keys(4);
    // A plausible future variant, and an almost-padv3 one.
    for suffix in [vec![0x52, 0x87], vec![0x51, 0x87, 0x75], vec![0x75]] {
        let parsed = parse_bpub_multisig(&multisig(&k, &suffix)).expect("still parses");
        assert_eq!(parsed.suffix, ScriptSuffix::Unknown);
        assert_eq!(parsed.data_pubkeys, k[..3]);
    }
}

#[test]
fn still_rejects_scripts_that_are_not_bpub_multisigs() {
    let k = keys(3);
    let ok = multisig(&k, &[0x51, 0x87]).into_bytes();
    assert!(parse_bpub_multisig(&ScriptBuf::from_bytes(ok.clone())).is_some());

    // OP_N disagreeing with the number of keys.
    let mut wrong_n = ok.clone();
    wrong_n[1 + 3 * 34] = 0x54;
    assert!(parse_bpub_multisig(&ScriptBuf::from_bytes(wrong_n)).is_none());

    // Not starting with OP_1 (a 2-of-N).
    let mut two_of_n = ok.clone();
    two_of_n[0] = 0x52;
    assert!(parse_bpub_multisig(&ScriptBuf::from_bytes(two_of_n)).is_none());

    // OP_CHECKMULTISIGVERIFY instead of OP_CHECKMULTISIG.
    let mut verify = ok.clone();
    verify[2 + 3 * 34] = 0xaf;
    assert!(parse_bpub_multisig(&ScriptBuf::from_bytes(verify)).is_none());

    // A key that isn't 33 bytes.
    let mut short_key = vec![0x51, 32];
    short_key.extend([7u8; 32]);
    short_key.extend([0x51, 0xae]);
    assert!(parse_bpub_multisig(&ScriptBuf::from_bytes(short_key)).is_none());

    // A suffix that doesn't parse as script (a push running past the end).
    let mut truncated = multisig(&k, &[]).into_bytes();
    truncated.extend([0x4c, 0x10, 0x00]);
    assert!(parse_bpub_multisig(&ScriptBuf::from_bytes(truncated)).is_none());

    // No keys at all.
    assert!(parse_bpub_multisig(&ScriptBuf::from_bytes(vec![0x51, 0x50, 0xae])).is_none());
}

#[test]
fn decodes_a_padv3_reveal_made_by_the_typescript_implementation() {
    // data/padv3.json: a funding + reveal pair built by @bitfiles/bpub with its default padv3
    // layout, from fixed test keys and a fake funding UTXO.
    let fixture: serde_json::Value =
        serde_json::from_str(&fs::read_to_string("data/padv3.json").unwrap()).unwrap();
    let tx = |field: &str| -> bitcoin::Transaction {
        bitcoin::consensus::deserialize(&hex::decode(fixture[field].as_str().unwrap()).unwrap()).unwrap()
    };
    let funding = tx("funding_hex");
    let reveal = tx("reveal_hex");
    assert_eq!(funding.compute_txid().to_string(), fixture["funding_txid"].as_str().unwrap());
    assert_eq!(reveal.compute_txid().to_string(), fixture["reveal_txid"].as_str().unwrap());

    for (vout, txin) in reveal.input.iter().enumerate() {
        assert_eq!(txin.previous_output.txid, funding.compute_txid());
        assert_eq!(txin.previous_output.vout as usize, vout);
        assert_eq!(txin.witness.len(), 3);
        let redeem = bitcoin::Script::from_bytes(txin.witness.last().unwrap());
        assert_eq!(funding.output[vout].script_pubkey, redeem.to_p2wsh());
        let parsed = parse_bpub_multisig(redeem).unwrap();
        assert_eq!(parsed.suffix, ScriptSuffix::PadV3);
        assert!(parsed.data_pubkeys.len() <= 10);
    }

    let file = decode_bpub5_transaction_auto(&reveal).expect("decode padv3 reveal");
    assert_eq!(file.content, hex::decode(fixture["file_hex"].as_str().unwrap()).unwrap());
    assert_eq!(file.meta.filename.as_deref(), fixture["filename"].as_str());
    assert_eq!(file.meta.mime.as_deref(), fixture["mime"].as_str());
    assert_eq!(hex::encode(file.meta.bpub_id), fixture["bpub_id"].as_str().unwrap());
}
