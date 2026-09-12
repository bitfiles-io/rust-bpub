//! Minimal CLI mirroring `bpub.py txrecover`: given a raw reveal transaction
//! (hex string, or a path to a file containing one / a "Hex:" block from the
//! sample data files), recover and print the embedded BPUB v5 file to stdout.

use std::io::Write;
use std::{env, fs, process};

use bpub::{decode_bpub5_transaction, ControlPubkey};

fn extract_hex(raw: &str) -> String {
    // Support both a bare hex string and the "Hex:\n<hex>" block used in
    // data/transaction.txt.
    if let Some(idx) = raw.find("Hex:") {
        raw[idx + 4..]
            .lines()
            .map(str::trim)
            .find(|l| !l.is_empty())
            .unwrap_or("")
            .to_string()
    } else {
        raw.trim().to_string()
    }
}

fn main() {
    let mut args = env::args().skip(1);
    let arg = match args.next() {
        Some(a) => a,
        None => {
            eprintln!("usage: bpub-txrecover <rawtx-hex-or-file> [control-pubkey-hex]");
            process::exit(2);
        }
    };
    let control_arg = args.next();

    let raw = if let Ok(contents) = fs::read_to_string(&arg) {
        contents
    } else {
        arg
    };
    let hex_str = extract_hex(&raw);

    let rawtx = hex::decode(hex_str.trim()).unwrap_or_else(|e| {
        eprintln!("ERROR: invalid hex: {e}");
        process::exit(1);
    });

    let tx: bitcoin::Transaction = bitcoin::consensus::deserialize(&rawtx).unwrap_or_else(|e| {
        eprintln!("ERROR: failed to parse transaction: {e}");
        process::exit(1);
    });
    eprintln!(
        "# Loaded TX with {} inputs and {} outputs",
        tx.input.len(),
        tx.output.len()
    );

    let control = match control_arg.as_deref() {
        None | Some("auto") => ControlPubkey::Auto,
        Some(hex_pk) => {
            let bytes = hex::decode(hex_pk).unwrap_or_else(|e| {
                eprintln!("ERROR: control-pubkey must be hex, or 'auto': {e}");
                process::exit(1);
            });
            let arr: [u8; 33] = bytes.try_into().unwrap_or_else(|_| {
                eprintln!("ERROR: control-pubkey must be 33-byte compressed pubkey hex");
                process::exit(1);
            });
            ControlPubkey::Explicit(arr)
        }
    };

    let file = decode_bpub5_transaction(&tx, control).unwrap_or_else(|e| {
        eprintln!("ERROR: {e}");
        process::exit(1);
    });

    eprintln!(
        "# Recovered BPUB v5 file: {} ({} bytes, mime={}, bpub_id={})",
        file.meta.filename.as_deref().unwrap_or("<unknown>"),
        file.meta.size,
        file.meta.mime.as_deref().unwrap_or("<unknown>"),
        hex::encode(file.meta.bpub_id),
    );

    std::io::stdout().write_all(&file.content).unwrap();
}
