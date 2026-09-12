//! Parsing of the on-chain script structures BPUB v5 uses:
//!
//! - The 1-of-N data-anchor multisig redeemScript:
//!   `OP_1 <data_pk_0> ... <data_pk_M> <control_pubkey> OP_(M+1) OP_CHECKMULTISIG`
//! - The mandatory v5 ownership redeemScript:
//!   `<bpub_id> OP_DROP OP_DUP OP_HASH160 <owner_h160> OP_EQUALVERIFY OP_CHECKSIG`

use bitcoin::blockdata::opcodes::all as opcodes;
use bitcoin::blockdata::script::{Instruction, Script};

/// A parsed BPUB data-anchor multisig script.
pub struct BpubMultisig {
    /// Fake pubkeys carrying BPUB stream data, in script order.
    pub data_pubkeys: Vec<[u8; 33]>,
    /// The real (spendable) pubkey, always the last key in the script.
    pub control_pubkey: [u8; 33],
}

/// Parse `redeem_script` as a BPUB 1-of-N multisig script, returning the data
/// pubkeys and control pubkey if it matches the expected structure.
///
/// This only checks *structure* (push sizes, opcode placement, and the `N`
/// count matching the number of pushed keys) -- it does not validate that
/// the pushed bytes are valid secp256k1 points, matching the reference
/// decoder's behavior.
pub fn parse_bpub_multisig(redeem_script: &Script) -> Option<BpubMultisig> {
    let instructions: Vec<Instruction> = redeem_script.instructions().collect::<Result<_, _>>().ok()?;
    if instructions.len() < 4 {
        return None;
    }

    let is_op_1 = matches!(
        instructions.first()?,
        Instruction::Op(op) if *op == opcodes::OP_PUSHNUM_1
    );
    if !is_op_1 {
        return None;
    }

    let is_checkmultisig = matches!(
        instructions.last()?,
        Instruction::Op(op) if *op == opcodes::OP_CHECKMULTISIG
    );
    if !is_checkmultisig {
        return None;
    }

    let middle = &instructions[1..instructions.len() - 2];
    let mut pubkeys = Vec::with_capacity(middle.len());
    for ins in middle {
        match ins {
            Instruction::PushBytes(bytes) if bytes.len() == 33 => {
                let mut arr = [0u8; 33];
                arr.copy_from_slice(bytes.as_bytes());
                pubkeys.push(arr);
            }
            _ => return None,
        }
    }
    if pubkeys.is_empty() {
        return None;
    }

    let op_n = &instructions[instructions.len() - 2];
    let total_keys = pubkeys.len() as u8;
    let op_n_matches = match op_n {
        Instruction::Op(op) => opcode_to_smallint(*op) == Some(total_keys),
        _ => false,
    };
    if !op_n_matches {
        return None;
    }

    let control_pubkey = *pubkeys.last().unwrap();
    let data_pubkeys = pubkeys[..pubkeys.len() - 1].to_vec();

    Some(BpubMultisig {
        data_pubkeys,
        control_pubkey,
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
