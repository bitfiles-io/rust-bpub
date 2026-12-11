//! Parsing of the on-chain script structures BPUB v5 uses:
//!
//! - The 1-of-N data-anchor multisig redeemScript, optionally followed by a
//!   suffix (see [`ScriptSuffix`]):
//!   `OP_1 <data_pk_0> ... <data_pk_M> <control_pubkey> OP_(M+1) OP_CHECKMULTISIG [suffix]`
//! - The mandatory v5 ownership redeemScript:
//!   `<bpub_id> OP_DROP OP_DUP OP_HASH160 <owner_h160> OP_EQUALVERIFY OP_CHECKSIG`

use bitcoin::blockdata::opcodes::all as opcodes;
use bitcoin::blockdata::script::{Instruction, Script};

/// What follows `OP_CHECKMULTISIG` in a BPUB data-anchor script.
///
/// The suffix never carries data: the stream lives entirely in the data pubkeys, so every
/// variant decodes the same way. It only changes how the output is spent (and so whether
/// the reveal relays under Bitcoin Knots' mempool policy).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScriptSuffix {
    /// Nothing after `OP_CHECKMULTISIG`. The original layout, 1-of-15.
    None,
    /// `OP_TOALTSTACK OP_2DROP*6 OP_DROP OP_FROMALTSTACK OP_1 OP_NOTIF OP_CHECKSIG*13 OP_ENDIF`,
    /// spent with 13 padding witness items. Legacy, 1-of-15.
    PadV1,
    /// `OP_TOALTSTACK OP_SIZE <64> OP_EQUAL OP_NOTIF OP_CHECKSIG*13 OP_ENDIF OP_2DROP*6 OP_DROP
    /// OP_FROMALTSTACK`, spent with 13 padding witness items. Legacy, 1-of-15.
    PadV2,
    /// `OP_1 OP_EQUAL`, spent with the standard 1-of-N witness. The current default, 1-of-11.
    PadV3,
    /// Something else. The data pubkeys are still read: a future suffix must not make
    /// indexers silently skip transactions, as `PadV1`..`PadV3` once did.
    Unknown,
}

impl ScriptSuffix {
    /// The name the reference implementation uses (`none`, `padv1`, ..., `unknown`).
    pub fn as_str(self) -> &'static str {
        match self {
            ScriptSuffix::None => "none",
            ScriptSuffix::PadV1 => "padv1",
            ScriptSuffix::PadV2 => "padv2",
            ScriptSuffix::PadV3 => "padv3",
            ScriptSuffix::Unknown => "unknown",
        }
    }

    /// Classify the raw bytes following `OP_CHECKMULTISIG`.
    pub fn classify(suffix: &[u8]) -> ScriptSuffix {
        if suffix.is_empty() {
            ScriptSuffix::None
        } else if suffix == PADV3_SUFFIX {
            ScriptSuffix::PadV3
        } else if suffix == padv2_suffix().as_slice() {
            ScriptSuffix::PadV2
        } else if suffix == padv1_suffix().as_slice() {
            ScriptSuffix::PadV1
        } else {
            ScriptSuffix::Unknown
        }
    }
}

const OP_1: u8 = 0x51;
const OP_NOTIF: u8 = 0x64;
const OP_ENDIF: u8 = 0x68;
const OP_TOALTSTACK: u8 = 0x6b;
const OP_FROMALTSTACK: u8 = 0x6c;
const OP_2DROP: u8 = 0x6d;
const OP_DROP: u8 = 0x75;
const OP_SIZE: u8 = 0x82;
const OP_EQUAL: u8 = 0x87;
const OP_CHECKSIG: u8 = 0xac;

/// Padding opcodes / witness items in the legacy `padv1` and `padv2` suffixes.
const PAD_CHECKSIGS: usize = 13;
/// Size of each legacy padding witness item.
const PAD_ITEM_SIZE: u8 = 64;

/// The `padv3` suffix: `OP_1 OP_EQUAL`.
pub const PADV3_SUFFIX: [u8; 2] = [OP_1, OP_EQUAL];

fn padv2_suffix() -> Vec<u8> {
    let mut s = vec![OP_TOALTSTACK, OP_SIZE, 0x01, PAD_ITEM_SIZE, OP_EQUAL, OP_NOTIF];
    s.extend([OP_CHECKSIG; PAD_CHECKSIGS]);
    s.push(OP_ENDIF);
    s.extend([OP_2DROP; 6]);
    s.extend([OP_DROP, OP_FROMALTSTACK]);
    s
}

fn padv1_suffix() -> Vec<u8> {
    let mut s = vec![OP_TOALTSTACK];
    s.extend([OP_2DROP; 6]);
    s.extend([OP_DROP, OP_FROMALTSTACK, OP_1, OP_NOTIF]);
    s.extend([OP_CHECKSIG; PAD_CHECKSIGS]);
    s.push(OP_ENDIF);
    s
}

/// A parsed BPUB data-anchor multisig script.
pub struct BpubMultisig {
    /// Fake pubkeys carrying BPUB stream data, in script order.
    pub data_pubkeys: Vec<[u8; 33]>,
    /// The real (spendable) pubkey, always the last key in the script.
    pub control_pubkey: [u8; 33],
    /// What follows `OP_CHECKMULTISIG`.
    pub suffix: ScriptSuffix,
}

/// Parse `redeem_script` as a BPUB 1-of-N multisig script, returning the data
/// pubkeys and control pubkey if it matches the expected structure.
///
/// This only checks *structure* (push sizes, opcode placement, and the `N`
/// count matching the number of pushed keys) -- it does not validate that
/// the pushed bytes are valid secp256k1 points, matching the reference
/// decoder's behavior. Like the reference decoder, it is lenient about what
/// follows `OP_CHECKMULTISIG`: anything there is reported in
/// [`BpubMultisig::suffix`] rather than rejected.
pub fn parse_bpub_multisig(redeem_script: &Script) -> Option<BpubMultisig> {
    let instructions: Vec<(usize, Instruction)> = redeem_script
        .instruction_indices()
        .collect::<Result<_, _>>()
        .ok()?;

    let mut it = instructions.iter().peekable();

    match it.next()? {
        (_, Instruction::Op(op)) if *op == opcodes::OP_PUSHNUM_1 => {}
        _ => return None,
    }

    let mut pubkeys: Vec<[u8; 33]> = Vec::new();
    while let Some((_, Instruction::PushBytes(bytes))) = it.peek() {
        let arr: [u8; 33] = bytes.as_bytes().try_into().ok()?;
        pubkeys.push(arr);
        it.next();
    }
    if pubkeys.is_empty() {
        return None;
    }

    match it.next()? {
        (_, Instruction::Op(op)) if opcode_to_smallint(*op) == Some(pubkeys.len() as u8) => {}
        _ => return None,
    }

    let suffix_start = match it.next()? {
        (idx, Instruction::Op(op)) if *op == opcodes::OP_CHECKMULTISIG => idx + 1,
        _ => return None,
    };
    let suffix = ScriptSuffix::classify(&redeem_script.as_bytes()[suffix_start..]);

    let control_pubkey = *pubkeys.last().unwrap();
    let data_pubkeys = pubkeys[..pubkeys.len() - 1].to_vec();

    Some(BpubMultisig {
        data_pubkeys,
        control_pubkey,
        suffix,
    })
}

/// Map `OP_1`..`OP_16` (`OP_PUSHNUM_1`..`OP_PUSHNUM_16`) to their integer value.
fn opcode_to_smallint(op: bitcoin::blockdata::opcodes::Opcode) -> Option<u8> {
    let byte = op.to_u8();
    if (0x51..=0x60).contains(&byte) {
        Some(byte - 0x50)
    } else {
        None
    }
}

/// A parsed BPUB v5 ownership redeemScript.
pub struct BpubOwnerScript {
    pub bpub_id: [u8; 32],
    pub owner_h160: [u8; 20],
}

/// Parse a v5 ownership redeemScript:
/// `<bpub_id> OP_DROP OP_DUP OP_HASH160 <owner_h160> OP_EQUALVERIFY OP_CHECKSIG`
pub fn parse_owner_script(redeem_script: &Script) -> Option<BpubOwnerScript> {
    let instructions: Vec<Instruction> = redeem_script.instructions().collect::<Result<_, _>>().ok()?;
    if instructions.len() != 7 {
        return None;
    }

    let bpub_id = match &instructions[0] {
        Instruction::PushBytes(bytes) if bytes.len() == 32 => {
            let mut arr = [0u8; 32];
            arr.copy_from_slice(bytes.as_bytes());
            arr
        }
        _ => return None,
    };

    let expect_op = |ins: &Instruction, op: bitcoin::blockdata::opcodes::Opcode| {
        matches!(ins, Instruction::Op(o) if *o == op)
    };
    if !expect_op(&instructions[1], opcodes::OP_DROP) {
        return None;
    }
    if !expect_op(&instructions[2], opcodes::OP_DUP) {
        return None;
    }
    if !expect_op(&instructions[3], opcodes::OP_HASH160) {
        return None;
    }
    let owner_h160 = match &instructions[4] {
        Instruction::PushBytes(bytes) if bytes.len() == 20 => {
            let mut arr = [0u8; 20];
            arr.copy_from_slice(bytes.as_bytes());
            arr
        }
        _ => return None,
    };
    if !expect_op(&instructions[5], opcodes::OP_EQUALVERIFY) {
        return None;
    }
    if !expect_op(&instructions[6], opcodes::OP_CHECKSIG) {
        return None;
    }

    Some(BpubOwnerScript {
        bpub_id,
        owner_h160,
    })
}
