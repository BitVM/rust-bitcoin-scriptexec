//! Error ordering follows Bitcoin Core 49faec4f87f5cd19c88db01a82e5c68b087c8227:
//! src/script/interpreter.cpp, EvalChecksigTapscript and CheckSchnorrSignature.
use bitcoin::{
    absolute,
    hashes::Hash,
    opcodes::all::*,
    secp256k1::{Keypair, Message, Secp256k1, SecretKey},
    sighash::{Prevouts, SighashCache, TapSighashType},
    taproot::{LeafVersion, TaprootBuilder},
    transaction, Amount, OutPoint, ScriptBuf, Sequence, TapLeafHash, Transaction, TxIn, TxOut,
    Txid, Witness,
};
use bitcoin_scriptexec::{Exec, ExecCtx, ExecError, ExecutionResult, Options, TxTemplate};

fn context(script: &ScriptBuf) -> TxTemplate {
    let secp = Secp256k1::new();
    let key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[1; 32]).unwrap());
    let info = TaprootBuilder::new()
        .add_leaf(0, script.clone())
        .unwrap()
        .finalize(&secp, key.x_only_public_key().0)
        .unwrap();
    TxTemplate {
        tx: Transaction {
            version: transaction::Version::TWO,
            lock_time: absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([2; 32]),
                    vout: 0,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(9_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51]),
            }],
        },
        prevouts: vec![TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::new_p2tr_tweaked(info.output_key()),
        }],
        input_idx: 0,
        taproot_annex_scriptleaf: Some((
            TapLeafHash::from_script(script, LeafVersion::TapScript),
            None,
        )),
    }
}

fn missing_single_output_context(script: &ScriptBuf) -> TxTemplate {
    let mut ctx = context(script);
    let mut second_input = ctx.tx.input[0].clone();
    second_input.previous_output.vout = 1;
    ctx.tx.input.push(second_input);
    ctx.prevouts.push(ctx.prevouts[0].clone());
    ctx.input_idx = 1;
    ctx
}

fn run(raw: Vec<u8>, witness: Vec<Vec<u8>>) -> ExecutionResult {
    let script = ScriptBuf::from_bytes(raw);
    let ctx = context(&script);
    run_with_context(script, witness, ctx)
}

fn run_with_context(script: ScriptBuf, witness: Vec<Vec<u8>>, ctx: TxTemplate) -> ExecutionResult {
    let mut exec = Exec::new(ExecCtx::Tapscript, Options::default(), ctx, script, witness).unwrap();
    while exec.exec_next().is_ok() {}
    exec.result().unwrap().clone()
}

fn arguments(op: u8, sig: Vec<u8>, key: Vec<u8>) -> Vec<Vec<u8>> {
    if op == OP_CHECKSIGADD.to_u8() {
        vec![sig, vec![7], key]
    } else {
        vec![sig, key]
    }
}

#[test]
fn invalid_xonly_keys_return_schnorr_error_for_each_signature_opcode() {
    for op in [OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD] {
        for mut sig in [vec![0; 64], vec![0; 65]] {
            if sig.len() == 65 {
                sig[64] = 1;
            }
            let result = run(vec![op.to_u8()], arguments(op.to_u8(), sig, vec![0xff; 32]));
            assert_eq!(result.error, Some(ExecError::SchnorrSig));
            assert_eq!(result.opcode, Some(op));
            assert!(!result.success);
        }
    }
}

#[test]
fn signature_size_and_hashtype_errors_precede_invalid_xonly_key() {
    for len in [1, 63, 66] {
        assert_eq!(
            run(vec![0xac], vec![vec![0; len], vec![0xff; 32]]).error,
            Some(ExecError::SchnorrSigSize)
        );
    }
    for hashtype in [0, 4, 0x80, 0xff] {
        let mut sig = vec![0; 65];
        sig[64] = hashtype;
        assert_eq!(
            run(vec![0xac], vec![sig, vec![0xff; 32]]).error,
            Some(ExecError::SchnorrSigHashtype)
        );
    }
}

#[test]
fn missing_sighash_single_output_precedes_xonly_key_validation() {
    let secp = Secp256k1::new();
    let valid_key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[3; 32]).unwrap())
        .x_only_public_key()
        .0
        .serialize()
        .to_vec();

    for op in [OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_CHECKSIGADD] {
        for hashtype in [
            TapSighashType::Single as u8,
            TapSighashType::SinglePlusAnyoneCanPay as u8,
        ] {
            let mut sig = vec![0; 65];
            sig[64] = hashtype;
            for key in [valid_key.clone(), vec![0xff; 32]] {
                let script = ScriptBuf::from_bytes(vec![op.to_u8()]);
                let ctx = missing_single_output_context(&script);
                let result = run_with_context(script, arguments(op.to_u8(), sig.clone(), key), ctx);
                assert_eq!(result.error, Some(ExecError::SchnorrSigHashtype));
                assert_eq!(result.opcode, Some(op));
                assert!(!result.success);
            }
        }
    }
}

#[test]
#[should_panic(expected = "invalid transaction context for taproot signature hash")]
fn malformed_prevouts_remain_a_context_error() {
    let script = ScriptBuf::from_bytes(vec![OP_CHECKSIG.to_u8()]);
    let mut ctx = context(&script);
    ctx.prevouts.clear();
    run_with_context(script, vec![vec![0; 64], vec![0xff; 32]], ctx);
}

#[test]
fn empty_signature_does_not_parse_invalid_xonly_key() {
    // CHECKSIG NOT succeeds, CHECKSIGVERIFY fails, and CHECKSIGADD leaves 7.
    assert!(run(vec![0xac, 0x91], vec![vec![], vec![0xff; 32]]).success);
    assert_eq!(
        run(vec![0xad, 0x51], vec![vec![], vec![0xff; 32]]).error,
        Some(ExecError::CheckSigVerify)
    );
    assert!(
        run(
            vec![0xba, 0x57, 0x9c],
            vec![vec![], vec![7], vec![0xff; 32]]
        )
        .success
    );
}

#[test]
fn valid_schnorr_signature_still_succeeds() {
    let secp = Secp256k1::new();
    let key = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[3; 32]).unwrap());
    let script = ScriptBuf::from_bytes(vec![0xac]);
    let ctx = context(&script);
    let hash = SighashCache::new(&ctx.tx)
        .taproot_signature_hash(
            0,
            &Prevouts::All(&ctx.prevouts),
            None,
            Some((ctx.taproot_annex_scriptleaf.unwrap().0, u32::MAX)),
            TapSighashType::Default,
        )
        .unwrap();
    let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(hash.to_byte_array()), &key);
    assert!(
        run(
            vec![0xac],
            vec![
                sig.as_ref().to_vec(),
                key.x_only_public_key().0.serialize().to_vec()
            ]
        )
        .success
    );
}

#[test]
fn executed_multisig_opcodes_return_tapscript_error_before_stack_access() {
    for op in [OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY] {
        for witness in [vec![], vec![vec![], vec![], vec![]]] {
            let result = run(vec![op.to_u8()], witness);
            assert_eq!(result.error, Some(ExecError::TapscriptCheckMultiSig));
            assert_eq!(result.opcode, Some(op));
            assert!(!result.success);
        }
    }
}

#[test]
fn multisig_opcodes_in_unexecuted_branches_are_ignored() {
    for op in [OP_CHECKMULTISIG, OP_CHECKMULTISIGVERIFY] {
        assert!(run(vec![0x00, 0x63, op.to_u8(), 0x68, 0x51], vec![]).success);
        assert!(run(vec![0x51, 0x63, 0x51, 0x67, op.to_u8(), 0x68], vec![]).success);
    }
}
