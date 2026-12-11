# bpub

A Rust crate to detect and decode **BPUB v5** transactions: a scheme for
embedding arbitrary data in Bitcoin by grinding fake-but-valid compressed
secp256k1 pubkeys into a 1-of-N P2WSH multisig `redeemScript`. A reveal
transaction spends those multisig outputs, exposing the redeemScripts (and
thus the embedded data) in its witness stack.

This crate is a Rust port of the reference `python-bpub` implementation, and
only handles **BPUB v5** — it rejects legacy v3.5 (`BPUB` magic) and v4 (no
mandatory ownership) streams.

Transactions are represented with [`bitcoin::Transaction`](https://docs.rs/bitcoin)
so values can be passed directly to/from a `bitcoin`-based node client such as
[kyoto](https://github.com/2140-dev/kyoto).

## Usage

```rust
use bitcoin::consensus::deserialize;
use bpub::{decode_bpub5_transaction_auto, Bpub5Error};

fn example(rawtx: &[u8]) -> Result<(), Bpub5Error> {
    let tx: bitcoin::Transaction = deserialize(rawtx).unwrap();
    let file = decode_bpub5_transaction_auto(&tx)?;
    println!("recovered {} bytes, mime={:?}", file.content.len(), file.meta.mime);
    Ok(())
}
```

If you already know the transaction's control pubkey (or want to require
that every matching data-anchor script agree on one explicitly), use
[`decode_bpub5_transaction`] with `ControlPubkey::Explicit(pubkey)` instead of
`ControlPubkey::Auto`.

To cheaply check whether a transaction is worth decoding (e.g. after
matching a BIP158 filter), use [`looks_like_bpub5`] as a filter step before
calling [`decode_bpub5_transaction_auto`].

### Multipart files

A file too large for one reveal transaction is split across several *part*
inscriptions, tied together by a *manifest* inscription whose txid is the
file's link (the format is specified in the
[TypeScript library's README](https://github.com/bitfiles-io/bpub#multipart-files)).
Both decode like any other inscription; [`parse_manifest`] and
[`assemble_multipart`] put the file back together:

```rust
use bpub::{assemble_multipart, decode_bpub5_transaction_auto, is_manifest_meta, parse_manifest};

/// `fetch` looks a transaction up by txid, e.g. from an explorer or your own node.
fn recover(
    manifest_tx: &bitcoin::Transaction,
    fetch: impl Fn(&bitcoin::Txid) -> bitcoin::Transaction,
) -> Result<Option<Vec<u8>>, Box<dyn std::error::Error>> {
    let file = decode_bpub5_transaction_auto(manifest_tx)?;
    if !is_manifest_meta(&file.meta) {
        return Ok(None);
    }
    let manifest = parse_manifest(&file.content)?;
    let parts = manifest
        .parts
        .iter()
        .map(|txid| decode_bpub5_transaction_auto(&fetch(txid)).map(|part| part.content))
        .collect::<Result<Vec<_>, _>>()?;
    // manifest.file_meta() has the whole file's mime, filename, size, sha256 and bpub_id.
    Ok(Some(assemble_multipart(&manifest, &parts)?))
}
```

Parts are marked with [`is_part_meta`], so an indexer can tell them apart
from standalone files without first finding their manifest.

### CLI

The crate ships a small CLI, `bpub-txrecover`, mirroring `bpub.py txrecover`:

```sh
cargo run --bin bpub-txrecover -- <rawtx-hex-or-file> [control-pubkey-hex]
```

It accepts either a bare hex string, a path to a file containing one, or a
file with a `Hex:` block (as used by `data/transaction.txt`). Recovered file
bytes are written to stdout; metadata is logged to stderr. For example:

```sh
cargo run --bin bpub-txrecover -- data/transaction.txt > /tmp/recovered.jpg
```

## How it works

- **`script`** — parses a `redeemScript` as a BPUB 1-of-N multisig
  ([`parse_bpub_multisig`]) or as an owner script ([`parse_owner_script`]).
  Whatever follows `OP_CHECKMULTISIG` is reported as a [`ScriptSuffix`] rather
  than rejected: `None` (the original 1-of-15 layout), the legacy padded
  `PadV1`/`PadV2` (1-of-15, spent with 13 padding witness items), `PadV3`
  (1-of-11 + `OP_1 OP_EQUAL`, the reference implementation's default since
  2026-11, which Bitcoin Knots v29.5.1+ relays), or `Unknown`. The suffix
  carries no data, so all of them decode the same way; before this, the parser
  required `OP_CHECKMULTISIG` to be the last opcode and silently skipped every
  padded reveal.
- **`tx`** — scans a transaction's witness stacks for BPUB data-anchor
  scripts sharing a common control pubkey ([`find_bpub5_data_pubkeys`]) and
  reassembles the embedded fake pubkeys into a raw byte stream
  ([`pubkeys_to_stream`]).
- **`stream`** — decodes the BPUB v5 stream format itself: a length-prefixed,
  XOR-obfuscated, optionally deflated body carrying a header (version,
  flags, size, SHA-256), optional JSON metadata (mime type, filename,
  `bpub_id`), and the file content ([`decode_bpub5_stream`]).

- **`manifest`** — reads multipart manifests ([`parse_manifest`]) and
  reassembles their parts ([`assemble_multipart`]), checking the result
  against the manifest's size and SHA-256.

See the module-level docs in `src/stream.rs` for the exact byte layout.

## Testing

```sh
cargo test
```

`tests/decode_sample.rs` recovers `data/luke.jpg` from the sample reveal
transaction in `data/transaction.txt`, both via auto-detected and explicit
control pubkeys.

## License

Licensed under either of [MIT](https://opensource.org/licenses/MIT) or
[Apache-2.0](https://www.apache.org/licenses/LICENSE-2.0), at your option.
