//! Multipart files, against fixtures made by the TypeScript implementation
//! (`@bitfiles/bpub` 0.3.0): real part and manifest reveal transactions.

use std::fs;
use std::str::FromStr;

use bitcoin::Txid;
use bpub::{
    assemble_multipart, compute_bpub_v5_id, decode_bpub5_transaction_auto, is_manifest_meta, is_part_meta,
    parse_manifest, BpubManifest, ManifestError, MultipartCompression,
};

struct Case {
    file: Vec<u8>,
    bpub_id: String,
    compression: MultipartCompression,
    part_reveals: Vec<bitcoin::Transaction>,
    part_txids: Vec<String>,
    manifest_reveal: bitcoin::Transaction,
    manifest_txid: String,
}

fn case(name: &str) -> Case {
    let all: serde_json::Value =
        serde_json::from_str(&fs::read_to_string("data/multipart.json").expect("read fixture")).unwrap();
    let c = &all[name];
    let tx = |hex_str: &serde_json::Value| -> bitcoin::Transaction {
        bitcoin::consensus::deserialize(&hex::decode(hex_str.as_str().unwrap()).unwrap()).unwrap()
    };
    let strings = |value: &serde_json::Value| -> Vec<String> {
        value.as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_owned()).collect()
    };
    Case {
        file: hex::decode(c["file_hex"].as_str().unwrap()).unwrap(),
        bpub_id: c["bpub_id"].as_str().unwrap().to_owned(),
        compression: match c["compression"].as_str().unwrap() {
            "none" => MultipartCompression::None,
            _ => MultipartCompression::DeflateRaw,
        },
        part_reveals: c["part_reveals"].as_array().unwrap().iter().map(tx).collect(),
        part_txids: strings(&c["part_txids"]),
        manifest_reveal: tx(&c["manifest_reveal"]),
        manifest_txid: c["manifest_txid"].as_str().unwrap().to_owned(),
    }
}

/// Decode a case's reveals, returning its manifest and its parts' contents in order.
fn decode(case: &Case) -> (BpubManifest, Vec<Vec<u8>>) {
    let manifest_file = decode_bpub5_transaction_auto(&case.manifest_reveal).expect("decode manifest reveal");
    assert!(is_manifest_meta(&manifest_file.meta));
    assert_eq!(case.manifest_reveal.compute_txid().to_string(), case.manifest_txid);

    let mut parts = Vec::new();
    for (reveal, txid) in case.part_reveals.iter().zip(&case.part_txids) {
        assert_eq!(&reveal.compute_txid().to_string(), txid);
        let part = decode_bpub5_transaction_auto(reveal).expect("decode part reveal");
        assert!(is_part_meta(&part.meta));
        assert!(!is_manifest_meta(&part.meta));
        parts.push(part.content);
    }
    (parse_manifest(&manifest_file.content).expect("parse manifest"), parts)
}

#[test]
fn reassembles_files_made_by_the_typescript_implementation() {
    for (name, mime, filename) in [("deflate", "text/plain", "notes.txt"), ("none", "application/octet-stream", "noise.bin")] {
        let case = case(name);
        let (manifest, parts) = decode(&case);
        assert!(parts.len() > 1, "{name}: expected several parts");
        assert_eq!(manifest.compression, case.compression);
        assert_eq!(manifest.mime.as_deref(), Some(mime));
        assert_eq!(manifest.filename.as_deref(), Some(filename));
        let expected_txids: Vec<Txid> = case.part_txids.iter().map(|t| Txid::from_str(t).unwrap()).collect();
        assert_eq!(manifest.parts, expected_txids);

        let content = assemble_multipart(&manifest, &parts).expect("assemble");
        assert_eq!(content, case.file, "{name}");

        let meta = manifest.file_meta();
        assert_eq!(meta.size, case.file.len() as u64);
        assert_eq!(hex::encode(meta.bpub_id), case.bpub_id);
        assert_eq!(meta.bpub_id, compute_bpub_v5_id(&case.file));
    }
}

#[test]
fn rejects_missing_or_reordered_parts() {
    for name in ["deflate", "none"] {
        let case = case(name);
        let (manifest, mut parts) = decode(&case);
        assert!(matches!(
            assemble_multipart(&manifest, &parts[1..]),
            Err(ManifestError::PartCount { .. })
        ));
        parts.swap(0, 1);
        assert!(assemble_multipart(&manifest, &parts).is_err(), "{name}: reordered parts accepted");
    }
}

#[test]
fn inflating_stops_just_past_the_declared_size() {
    let case = case("deflate");
    let (mut manifest, parts) = decode(&case);
    manifest.size = 10;
    match assemble_multipart(&manifest, &parts) {
        Err(ManifestError::SizeMismatch { expected: 10, actual: 11 }) => {}
        other => panic!("expected a capped size mismatch, got {other:?}"),
    }
}

#[test]
fn rejects_malformed_manifests() {
    let valid = serde_json::json!({
        "bpub_manifest": 1,
        "size": 3,
        "sha256": "00".repeat(32),
        "compression": "none",
        "parts": ["11".repeat(32)],
    });
    let with = |key: &str, value: serde_json::Value| {
        let mut manifest = valid.clone();
        manifest[key] = value;
        parse_manifest(manifest.to_string().as_bytes())
    };

    assert!(parse_manifest(valid.to_string().as_bytes()).is_ok());
    assert!(matches!(parse_manifest(b"{"), Err(ManifestError::Json(_))));
    assert!(matches!(parse_manifest(b"[]"), Err(ManifestError::NotAnObject)));
    assert!(matches!(with("bpub_manifest", 2.into()), Err(ManifestError::UnsupportedVersion(_))));
    assert!(matches!(with("compression", "zstd".into()), Err(ManifestError::UnsupportedCompression(_))));
    assert!(matches!(with("parts", serde_json::json!([])), Err(ManifestError::NoParts)));
    assert!(matches!(with("parts", serde_json::json!(["nope"])), Err(ManifestError::InvalidPartTxid(0))));
    assert!(matches!(with("size", 0.into()), Err(ManifestError::InvalidField("size"))));
    assert!(matches!(with("sha256", "zz".into()), Err(ManifestError::InvalidField("sha256"))));
}
