use elements::address::AddressParams;
use elements::confidential::{Asset, AssetBlindingFactor, Nonce, Value, ValueBlindingFactor};
use elements::encode::{deserialize, serialize, Decodable};
use elements::hashes::Hash;
use elements::pset::PartiallySignedTransaction;
use elements::schnorr::{TapTweak, XOnlyPublicKey};
use elements::secp256k1_zkp::PublicKey;
use elements::sighash::{Prevouts, SchnorrSighashType, SighashCache};
use elements::{
    Address, AssetId, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn,
    TxInWitness, TxOut, TxOutSecrets, TxOutWitness, Txid,
};
use rustler::{Atom, Binary, Encoder, Env, NewBinary, Term};

rustler::atoms! {
    liquid_mainnet,
    liquid_testnet,
    elements_regtest,
}
use secp256k1_zkp::rand::rngs::OsRng;
use secp256k1_zkp::Secp256k1;
use std::collections::HashMap;

/// Compute the BIP-341 Liquid Taproot key-path signature hash for
/// the input at `input_index` of `tx`. Returns a 32-byte binary
/// on success.
///
/// Arguments:
/// - `tx_bin`: serialised Liquid transaction bytes
/// - `input_index`: 0-based index of the input being signed
/// - `prevouts_bin`: list of serialised `TxOut` bytes, one per input in `tx`
/// - `sighash_type_byte`: BIP-341 sighash type (0 = DEFAULT, 1 = ALL, ...)
/// - `genesis_hash_bin`: 32-byte Liquid network genesis block hash in
///   consensus (internal) byte order — the byte-reversal of the
///   conventional display hex.
///
/// This wraps `elements::sighash::SighashCache::taproot_key_spend_signature_hash`
/// — the canonical Liquid CT sighash implementation used by every
/// serious consensus consumer. Do not roll your own; the six
/// Elements-specific fields (genesis hash, outpoint flags, asset
/// amounts, issuances, issuance rangeproofs, output witnesses) are
/// easy to get wrong and impossible to observe are wrong until a
/// signed transaction is rejected by elementsd.
#[rustler::nif]
fn do_taproot_key_spend_sighash<'a>(
    env: Env<'a>,
    tx_bin: Binary,
    input_index: u32,
    prevouts_bin: Vec<Binary>,
    sighash_type_byte: u8,
    genesis_hash_bin: Binary,
) -> Term<'a> {
    let tx: Transaction = match deserialize(tx_bin.as_slice()) {
        Ok(tx) => tx,
        Err(_) => return error_atom(env, "invalid_tx"),
    };

    let prevouts: Vec<TxOut> = match parse_prevouts(&prevouts_bin) {
        Ok(v) => v,
        Err(_) => return error_atom(env, "invalid_prevouts"),
    };

    let sighash_type = match sighash_type_from_byte(sighash_type_byte) {
        Some(t) => t,
        None => return error_atom(env, "invalid_sighash_type"),
    };

    let genesis_hash = match block_hash_from_slice(genesis_hash_bin.as_slice()) {
        Some(h) => h,
        None => return error_atom(env, "invalid_genesis_hash"),
    };

    let mut cache = SighashCache::new(&tx);

    let sighash = match cache.taproot_key_spend_signature_hash(
        input_index as usize,
        &Prevouts::All(&prevouts),
        sighash_type,
        genesis_hash,
    ) {
        Ok(h) => h,
        Err(_) => return error_atom(env, "sighash_failed"),
    };

    let bytes = sighash.to_byte_array();
    let mut out = NewBinary::new(env, 32);
    out.as_mut_slice().copy_from_slice(&bytes);

    ok_binary(env, out)
}

fn parse_prevouts(bins: &[Binary]) -> Result<Vec<TxOut>, ()> {
    bins.iter()
        .map(|b| {
            let mut slice = b.as_slice();
            TxOut::consensus_decode(&mut slice).map_err(|_| ())
        })
        .collect()
}

fn sighash_type_from_byte(b: u8) -> Option<SchnorrSighashType> {
    match b {
        0x00 => Some(SchnorrSighashType::Default),
        0x01 => Some(SchnorrSighashType::All),
        0x02 => Some(SchnorrSighashType::None),
        0x03 => Some(SchnorrSighashType::Single),
        0x81 => Some(SchnorrSighashType::AllPlusAnyoneCanPay),
        0x82 => Some(SchnorrSighashType::NonePlusAnyoneCanPay),
        0x83 => Some(SchnorrSighashType::SinglePlusAnyoneCanPay),
        _ => None,
    }
}

fn block_hash_from_slice(bytes: &[u8]) -> Option<BlockHash> {
    if bytes.len() != 32 {
        return None;
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(bytes);
    Some(BlockHash::from_byte_array(arr))
}

fn ok_binary<'a>(env: Env<'a>, bin: NewBinary<'a>) -> Term<'a> {
    let ok = rustler::types::atom::ok().to_term(env);
    let value = Binary::from(bin).to_term(env);
    rustler::types::tuple::make_tuple(env, &[ok, value])
}

fn error_atom<'a>(env: Env<'a>, reason: &str) -> Term<'a> {
    let error = rustler::types::atom::error().to_term(env);
    let reason_atom = rustler::types::atom::Atom::from_str(env, reason)
        .expect("static reason atoms must be creatable")
        .to_term(env);
    rustler::types::tuple::make_tuple(env, &[error, reason_atom])
}

/// Extract the transaction + prevouts from a base64-encoded PSET
/// (elementsd PSBT flavour) and compute the BIP-341 Liquid Taproot
/// key-path sighash for every input.
///
/// Returns `{:ok, [sighash_per_input]}` — a list of 32-byte binaries,
/// one per input in the tx. Each input requires its own FROST
/// signing round; attach signatures via `PSBT_IN_TAP_KEY_SIG` in the
/// order returned.
///
/// Primary entry point for payout signing pipelines — takes a
/// blinded PSBT (post-`blindpsbt`) and returns everything the
/// signer needs to produce witness data.
#[rustler::nif]
fn do_psbt_sighashes<'a>(
    env: Env<'a>,
    psbt_b64: Binary,
    sighash_type_byte: u8,
    genesis_hash_bin: Binary,
) -> Term<'a> {
    let b64_str = match std::str::from_utf8(psbt_b64.as_slice()) {
        Ok(s) => s,
        Err(_) => return error_atom(env, "invalid_psbt_encoding"),
    };

    let bin =
        match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64_str.trim()) {
            Ok(b) => b,
            Err(_) => return error_atom(env, "invalid_psbt_base64"),
        };

    let pset: PartiallySignedTransaction = match deserialize(&bin) {
        Ok(p) => p,
        Err(_) => return error_atom(env, "invalid_psbt"),
    };

    let tx = match pset.extract_tx() {
        Ok(t) => t,
        Err(_) => return error_atom(env, "psbt_extract_failed"),
    };

    let inputs = pset.inputs();

    // Every input's witness_utxo must be present — that's what the
    // sighash algorithm reads for prevout data.
    let prevouts: Result<Vec<TxOut>, ()> = inputs
        .iter()
        .map(|inp| inp.witness_utxo.clone().ok_or(()))
        .collect();

    let prevouts = match prevouts {
        Ok(v) => v,
        Err(_) => return error_atom(env, "missing_witness_utxo"),
    };

    let sighash_type = match sighash_type_from_byte(sighash_type_byte) {
        Some(t) => t,
        None => return error_atom(env, "invalid_sighash_type"),
    };

    let genesis_hash = match block_hash_from_slice(genesis_hash_bin.as_slice()) {
        Some(h) => h,
        None => return error_atom(env, "invalid_genesis_hash"),
    };

    let mut cache = SighashCache::new(&tx);
    let mut sighash_terms: Vec<Term<'a>> = Vec::with_capacity(inputs.len());

    for idx in 0..inputs.len() {
        let sh = match cache.taproot_key_spend_signature_hash(
            idx,
            &Prevouts::All(&prevouts),
            sighash_type,
            genesis_hash,
        ) {
            Ok(h) => h,
            Err(_) => return error_atom(env, "sighash_failed"),
        };

        let bytes = sh.to_byte_array();
        let mut bin = NewBinary::new(env, 32);
        bin.as_mut_slice().copy_from_slice(&bytes);
        sighash_terms.push(Binary::from(bin).to_term(env));
    }

    ok_term(env, sighash_terms.encode(env))
}

/// Attach a 64-byte BIP-340 Schnorr signature as `PSBT_IN_TAP_KEY_SIG`
/// on the input at `input_index` of the base64-encoded PSET. Returns
/// the updated PSET as base64.
///
/// Uses `SchnorrSighashType::Default` — the 64-byte-signature form
/// that produces the smallest Taproot witness. Callers signing with
/// a non-default sighash type must pass a 65-byte signature (sig ||
/// hash_type_byte); the NIF forwards to `SchnorrSig::from_slice`
/// which handles both lengths.
#[rustler::nif]
fn do_attach_tap_key_sig<'a>(
    env: Env<'a>,
    psbt_b64: Binary,
    input_index: u32,
    signature: Binary,
) -> Term<'a> {
    let b64_str = match std::str::from_utf8(psbt_b64.as_slice()) {
        Ok(s) => s,
        Err(_) => return error_atom(env, "invalid_psbt_encoding"),
    };

    let bin =
        match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64_str.trim()) {
            Ok(b) => b,
            Err(_) => return error_atom(env, "invalid_psbt_base64"),
        };

    let mut pset: PartiallySignedTransaction = match deserialize(&bin) {
        Ok(p) => p,
        Err(_) => return error_atom(env, "invalid_psbt"),
    };

    let sig = match elements::schnorr::SchnorrSig::from_slice(signature.as_slice()) {
        Ok(s) => s,
        Err(_) => return error_atom(env, "invalid_signature"),
    };

    let inputs = pset.inputs_mut();
    let idx = input_index as usize;

    if idx >= inputs.len() {
        return error_atom(env, "input_index_out_of_range");
    }

    inputs[idx].tap_key_sig = Some(sig);

    let updated = serialize(&pset);
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &updated);

    let mut out = NewBinary::new(env, b64.len());
    out.as_mut_slice().copy_from_slice(b64.as_bytes());

    ok_term(env, Binary::from(out).to_term(env))
}

/// Test-only: constructs a minimal but valid Liquid PSET containing
/// one input spending a dummy Taproot prevout and one output. Returns
/// `{psbt_b64, genesis_bin}` as two binaries. Lets consumers seed
/// `Elements.Fake` (or similar stubs) with a real PSET their tests
/// can feed through the sighash + attach + finalise pipeline.
#[rustler::nif]
fn test_psbt_fixture<'a>(env: Env<'a>) -> Term<'a> {
    let (tx, prevout, genesis) = build_test_tx();

    let mut pset = PartiallySignedTransaction::from_tx(tx);

    // PSET_IN_WITNESS_UTXO is the only required field for the sighash
    // path to work — plug it in on the sole input.
    if let Some(input) = pset.inputs_mut().first_mut() {
        input.witness_utxo = Some(prevout);
    }

    let bytes = serialize(&pset);
    let b64 = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes);

    let mut b64_bin = NewBinary::new(env, b64.len());
    b64_bin.as_mut_slice().copy_from_slice(b64.as_bytes());

    let mut gen_bin = NewBinary::new(env, 32);
    gen_bin.as_mut_slice().copy_from_slice(&genesis);

    let tuple = rustler::types::tuple::make_tuple(
        env,
        &[
            Binary::from(b64_bin).to_term(env),
            Binary::from(gen_bin).to_term(env),
        ],
    );

    ok_term(env, tuple)
}

/// Test-only: constructs a minimal but valid Liquid Taproot key-path
/// spend and returns `{tx_bin, prevout_bin, genesis_bin}` as three
/// binaries. Lets the Elixir side exercise the sighash NIF with
/// canonical bytes it doesn't have to hand-serialise itself.
#[rustler::nif]
fn test_fixture<'a>(env: Env<'a>) -> Term<'a> {
    let (tx, prevout, genesis) = build_test_tx();

    let tx_bin = serialize(&tx);
    let prevout_bin = serialize(&prevout);

    let mut tx_out = NewBinary::new(env, tx_bin.len());
    tx_out.as_mut_slice().copy_from_slice(&tx_bin);
    let mut prev_out = NewBinary::new(env, prevout_bin.len());
    prev_out.as_mut_slice().copy_from_slice(&prevout_bin);
    let mut gen_out = NewBinary::new(env, 32);
    gen_out.as_mut_slice().copy_from_slice(&genesis);

    let tuple = rustler::types::tuple::make_tuple(
        env,
        &[
            Binary::from(tx_out).to_term(env),
            Binary::from(prev_out).to_term(env),
            Binary::from(gen_out).to_term(env),
        ],
    );

    ok_term(env, tuple)
}

fn ok_term<'a>(env: Env<'a>, value: Term<'a>) -> Term<'a> {
    let ok = rustler::types::atom::ok().to_term(env);
    rustler::types::tuple::make_tuple(env, &[ok, value])
}

// Builds the shared minimal tx + prevout used by both test_fixture
// and test_psbt_fixture. Deterministic so tests can assert stable
// output.
fn build_test_tx() -> (Transaction, TxOut, [u8; 32]) {
    // Deterministic 32-byte "prev-txid".
    let mut prev_txid_bytes = [0u8; 32];
    for (i, b) in prev_txid_bytes.iter_mut().enumerate() {
        *b = i as u8;
    }
    let prev_txid = Txid::from_byte_array(prev_txid_bytes);

    // Trivial P2TR-shaped scriptPubKey: OP_1 <32-byte x-only key>.
    let mut spk_bytes = vec![0x51, 0x20];
    spk_bytes.extend_from_slice(&[0x11u8; 32]);
    let script_pubkey = Script::from(spk_bytes);

    // Prevout: 100_000 sats of a dummy asset, explicit (unblinded).
    let asset = Asset::Explicit(AssetId::from_slice(&[0x22u8; 32]).expect("32 bytes"));
    let value = Value::Explicit(100_000);

    let prevout = TxOut {
        asset,
        value,
        nonce: Nonce::Null,
        script_pubkey: script_pubkey.clone(),
        witness: TxOutWitness::default(),
    };

    let output = TxOut {
        asset,
        value: Value::Explicit(99_000),
        nonce: Nonce::Null,
        script_pubkey: script_pubkey.clone(),
        witness: TxOutWitness::default(),
    };

    let input = TxIn {
        previous_output: OutPoint {
            txid: prev_txid,
            vout: 0,
        },
        is_pegin: false,
        script_sig: Script::new(),
        sequence: Sequence::MAX,
        asset_issuance: Default::default(),
        witness: TxInWitness::default(),
    };

    let tx = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: vec![input],
        output: vec![output],
    };

    (tx, prevout, [0x33u8; 32])
}

// --- PSET blinding (payout construction) ---

/// One input's blinding secrets — required for the crate's PSET
/// blinder to construct output range/surjection proofs against the
/// input's confidential value/asset commitments.
#[derive(rustler::NifMap)]
pub struct InputSecret {
    pub input_index: u32,
    pub value: u64,
    pub asset: Vec<u8>,
    pub value_bf: Vec<u8>,
    pub asset_bf: Vec<u8>,
}

/// One output's blinding factors — returned from `do_pset_blind`
/// for each output the caller flagged with `save_output_indices`.
/// Persist under `{final_txid, output_index}` so the next payout
/// that spends this output can re-inject as an `InputSecret`.
#[derive(rustler::NifMap)]
pub struct OutputFactor {
    pub output_index: u32,
    pub value: u64,
    pub asset: Vec<u8>,
    pub value_bf: Vec<u8>,
    pub asset_bf: Vec<u8>,
}

/// Blind every output marked for blinding in the PSET. Splits into
/// two phases so the caller can recover factors for a chosen subset
/// of outputs (typically: the change output going back to custody):
///
/// - Phase 1: for each `save_output_indices` entry, temporarily
///   isolate that output as the only blindable one and call
///   `blind_non_last` — returns the single output's `(abf, vbf)`.
/// - Phase 2: mark the remaining blindable outputs and call
///   `blind_last`, which balances the accumulated scalars from
///   phase 1 so the resulting PSET verifies without a subsequent
///   blinder.
///
/// Returns `{:ok, {blinded_psbt_b64, [OutputFactor]}}`. The factors
/// list is in the same order as `save_output_indices`.
///
/// `input_secrets` must cover every input the PSET is spending —
/// blinding math sums input value/asset blinding factors to balance
/// against the outputs. A confidential input without secrets = we
/// can't blind (we don't know what factors we're balancing against).
#[rustler::nif]
fn do_pset_blind<'a>(
    env: Env<'a>,
    psbt_b64: Binary,
    input_secrets: Vec<InputSecret>,
    save_output_indices: Vec<u32>,
) -> Term<'a> {
    let b64_str = match std::str::from_utf8(psbt_b64.as_slice()) {
        Ok(s) => s,
        Err(_) => return error_atom(env, "invalid_psbt_encoding"),
    };

    let bin =
        match base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64_str.trim()) {
            Ok(b) => b,
            Err(_) => return error_atom(env, "invalid_psbt_base64"),
        };

    let mut pset: PartiallySignedTransaction = match deserialize(&bin) {
        Ok(p) => p,
        Err(_) => return error_atom(env, "invalid_psbt"),
    };

    // Build the input secrets map for the crate's blinder.
    let mut inp_txout_sec: HashMap<usize, TxOutSecrets> = HashMap::new();
    for is in &input_secrets {
        let asset_id = match AssetId::from_slice(&is.asset) {
            Ok(a) => a,
            Err(_) => return error_atom(env, "invalid_input_asset"),
        };
        let value_bf = match ValueBlindingFactor::from_slice(&is.value_bf) {
            Ok(v) => v,
            Err(_) => return error_atom(env, "invalid_input_value_bf"),
        };
        let asset_bf = match AssetBlindingFactor::from_slice(&is.asset_bf) {
            Ok(a) => a,
            Err(_) => return error_atom(env, "invalid_input_asset_bf"),
        };
        inp_txout_sec.insert(
            is.input_index as usize,
            TxOutSecrets {
                asset: asset_id,
                asset_bf,
                value: is.value,
                value_bf,
            },
        );
    }

    // Snapshot the current blinder_index for every blindable output so
    // we can toggle marks across phases and restore at the end.
    let all_blindable: Vec<usize> = pset
        .outputs()
        .iter()
        .enumerate()
        .filter(|(_, o)| o.is_marked_for_blinding())
        .map(|(i, _)| i)
        .collect();

    let originals: Vec<(usize, Option<u32>)> = all_blindable
        .iter()
        .map(|&i| (i, pset.outputs()[i].blinder_index))
        .collect();

    let save_set: Vec<usize> = save_output_indices.iter().map(|&x| x as usize).collect();
    let last_set: Vec<usize> = all_blindable
        .iter()
        .filter(|i| !save_set.contains(i))
        .cloned()
        .collect();

    let secp = Secp256k1::new();
    let mut rng = OsRng;

    let mut output_factors: Vec<OutputFactor> = Vec::with_capacity(save_set.len());

    // Phase 1: blind each save-output alone so we get its factors.
    for &save_idx in &save_set {
        // Verify the index is actually a marked-for-blinding output.
        if !all_blindable.contains(&save_idx) {
            return error_atom(env, "save_index_not_blindable");
        }

        for (i, orig) in &originals {
            pset.outputs_mut()[*i].blinder_index = if *i == save_idx { *orig } else { None };
        }

        let factors = match pset.blind_non_last(&mut rng, &secp, &inp_txout_sec) {
            Ok(f) => f,
            Err(_) => return error_atom(env, "blind_non_last_failed"),
        };

        if factors.len() != 1 {
            return error_atom(env, "unexpected_factor_count");
        }

        let (abf, vbf) = factors.into_iter().next().unwrap();
        let out = &pset.outputs()[save_idx];

        let value = match out.amount {
            Some(v) => v,
            None => return error_atom(env, "missing_output_amount"),
        };

        let asset = match out.asset {
            Some(a) => a.into_inner().to_byte_array().to_vec(),
            None => return error_atom(env, "missing_output_asset"),
        };

        output_factors.push(OutputFactor {
            output_index: save_idx as u32,
            value,
            asset,
            value_bf: vbf.into_inner().as_ref().to_vec(),
            asset_bf: abf.into_inner().as_ref().to_vec(),
        });
    }

    // Phase 2: blind the remaining outputs with blind_last so accumulated
    // scalars from phase 1 get consumed and the tx balances.
    if !last_set.is_empty() {
        for (i, orig) in &originals {
            pset.outputs_mut()[*i].blinder_index = if last_set.contains(i) { *orig } else { None };
        }

        if pset.blind_last(&mut rng, &secp, &inp_txout_sec).is_err() {
            return error_atom(env, "blind_last_failed");
        }
    }

    // Restore original blinder_index values for downstream consumers.
    for (i, orig) in &originals {
        pset.outputs_mut()[*i].blinder_index = *orig;
    }

    let bytes = serialize(&pset);
    let b64_out = base64::Engine::encode(&base64::engine::general_purpose::STANDARD, &bytes);

    let mut psbt_bin = NewBinary::new(env, b64_out.len());
    psbt_bin.as_mut_slice().copy_from_slice(b64_out.as_bytes());

    let tuple = rustler::types::tuple::make_tuple(
        env,
        &[
            Binary::from(psbt_bin).to_term(env),
            output_factors.encode(env),
        ],
    );

    ok_term(env, tuple)
}

/// Result of unblinding (or reading explicit fields from) a
/// TxOut. `value_bf` + `asset_bf` are 32-byte zeros for
/// unconfidential outputs.
#[derive(rustler::NifMap)]
pub struct UnblindedOutput {
    pub value: u64,
    pub asset: Vec<u8>,
    pub value_bf: Vec<u8>,
    pub asset_bf: Vec<u8>,
}

/// Reads the value/asset/blinding-factors of a Liquid transaction
/// output. Handles two cases:
///
/// - **Unconfidential** (`Value::Explicit` + `Asset::Explicit`):
///   returns the plaintext value + asset with 32-byte zero
///   blinding factors. `blinding_key_bin` is ignored.
/// - **Confidential** (`Value::Confidential` + `Asset::Confidential`):
///   calls `TxOut::unblind` with the caller-provided blinding
///   privkey (32 bytes) to recover `TxOutSecrets`. Returns
///   `{:error, :blinding_key_required}` if the key is empty.
///
/// Persistence via `Blinding.store/3` on the Elixir side turns the
/// returned `UnblindedOutput` into input secrets the next payout
/// that spends this UTXO can feed to `pset_blind`.
#[rustler::nif]
fn do_unblind_txout<'a>(env: Env<'a>, txout_bin: Binary, blinding_key_bin: Binary) -> Term<'a> {
    let txout: TxOut = match deserialize(txout_bin.as_slice()) {
        Ok(t) => t,
        Err(_) => return error_atom(env, "invalid_txout"),
    };

    match (txout.value, txout.asset) {
        (Value::Explicit(value), Asset::Explicit(asset_id)) => {
            let asset_bytes = asset_id.into_inner().to_byte_array().to_vec();
            let zero = vec![0u8; 32];

            let out = UnblindedOutput {
                value,
                asset: asset_bytes,
                value_bf: zero.clone(),
                asset_bf: zero,
            };

            ok_term(env, out.encode(env))
        }

        (Value::Confidential(_), Asset::Confidential(_)) => {
            if blinding_key_bin.as_slice().is_empty() {
                return error_atom(env, "blinding_key_required");
            }

            let sk = match secp256k1_zkp::SecretKey::from_slice(blinding_key_bin.as_slice()) {
                Ok(k) => k,
                Err(_) => return error_atom(env, "invalid_blinding_key"),
            };

            let secp = Secp256k1::new();

            let secrets = match txout.unblind(&secp, sk) {
                Ok(s) => s,
                Err(_) => return error_atom(env, "unblind_failed"),
            };

            let out = UnblindedOutput {
                value: secrets.value,
                asset: secrets.asset.into_inner().to_byte_array().to_vec(),
                value_bf: secrets.value_bf.into_inner().as_ref().to_vec(),
                asset_bf: secrets.asset_bf.into_inner().as_ref().to_vec(),
            };

            ok_term(env, out.encode(env))
        }

        _ => error_atom(env, "mixed_confidentiality"),
    }
}

/// Confidential P2TR address for the given tweaked x-only pubkey
/// + blinding pubkey. Network is one of the atoms `:liquid_mainnet`,
/// `:liquid_testnet`, `:elements_regtest`. Returns the blech32
/// address string (`el1...`, `tel1...`, or similar).
///
/// The x-only pubkey MUST already be Taproot-tweaked (i.e. the
/// output of BIP-341's `Q = P + t*G` — the same value used as the
/// witness program in the corresponding non-confidential P2TR
/// address). The blinding pubkey is a 33-byte compressed secp256k1
/// pubkey derived per-address from a SLIP-77-style blinding master
/// key.
#[rustler::nif]
fn do_p2tr_ct_address<'a>(
    env: Env<'a>,
    tweaked_x_only: Binary,
    blinding_pubkey_33: Binary,
    network: Atom,
) -> Term<'a> {
    if tweaked_x_only.as_slice().len() != 32 {
        return error_atom(env, "invalid_x_only_pubkey_length");
    }

    let x_only = match XOnlyPublicKey::from_slice(tweaked_x_only.as_slice()) {
        Ok(k) => k,
        Err(_) => return error_atom(env, "invalid_x_only_pubkey"),
    };

    // The Taproot tweak was applied on the Elixir side already;
    // `dangerous_assume_tweaked` tells the crate to trust that.
    let tweaked = x_only.dangerous_assume_tweaked();

    if blinding_pubkey_33.as_slice().len() != 33 {
        return error_atom(env, "invalid_blinding_pubkey_length");
    }

    let blinder = match PublicKey::from_slice(blinding_pubkey_33.as_slice()) {
        Ok(k) => k,
        Err(_) => return error_atom(env, "invalid_blinding_pubkey"),
    };

    let params: &'static AddressParams = if network == liquid_mainnet() {
        &AddressParams::LIQUID
    } else if network == liquid_testnet() {
        &AddressParams::LIQUID_TESTNET
    } else if network == elements_regtest() {
        &AddressParams::ELEMENTS
    } else {
        return error_atom(env, "invalid_network");
    };

    let addr = Address::p2tr_tweaked(tweaked, Some(blinder), params);
    let s = addr.to_string();

    let mut out = NewBinary::new(env, s.len());
    out.as_mut_slice().copy_from_slice(s.as_bytes());

    ok_term(env, Binary::from(out).to_term(env))
}

/// Unblinds a single output of a raw Liquid transaction. Wraps
/// `do_unblind_txout/2` for the common case where the caller has
/// the whole tx (from `getrawtransaction`) rather than a
/// pre-extracted TxOut binary.
///
/// `raw_tx_bin` is Elements-serialised transaction bytes.
/// `vout_index` selects which output to unblind. `blinding_key_bin`
/// is the 32-byte blinding privkey (may be `<<>>` for known-
/// unconfidential outputs).
#[rustler::nif]
fn do_unblind_tx_output<'a>(
    env: Env<'a>,
    raw_tx_bin: Binary,
    vout_index: u32,
    blinding_key_bin: Binary,
) -> Term<'a> {
    let tx: Transaction = match deserialize(raw_tx_bin.as_slice()) {
        Ok(t) => t,
        Err(_) => return error_atom(env, "invalid_tx"),
    };

    let idx = vout_index as usize;

    if idx >= tx.output.len() {
        return error_atom(env, "vout_index_out_of_range");
    }

    let txout = &tx.output[idx];

    match (txout.value, txout.asset) {
        (Value::Explicit(value), Asset::Explicit(asset_id)) => {
            let asset_bytes = asset_id.into_inner().to_byte_array().to_vec();
            let zero = vec![0u8; 32];

            let out = UnblindedOutput {
                value,
                asset: asset_bytes,
                value_bf: zero.clone(),
                asset_bf: zero,
            };

            ok_term(env, out.encode(env))
        }

        (Value::Confidential(_), Asset::Confidential(_)) => {
            if blinding_key_bin.as_slice().is_empty() {
                return error_atom(env, "blinding_key_required");
            }

            let sk = match secp256k1_zkp::SecretKey::from_slice(blinding_key_bin.as_slice()) {
                Ok(k) => k,
                Err(_) => return error_atom(env, "invalid_blinding_key"),
            };

            let secp = Secp256k1::new();

            let secrets = match txout.unblind(&secp, sk) {
                Ok(s) => s,
                Err(_) => return error_atom(env, "unblind_failed"),
            };

            let out = UnblindedOutput {
                value: secrets.value,
                asset: secrets.asset.into_inner().to_byte_array().to_vec(),
                value_bf: secrets.value_bf.into_inner().as_ref().to_vec(),
                asset_bf: secrets.asset_bf.into_inner().as_ref().to_vec(),
            };

            ok_term(env, out.encode(env))
        }

        _ => error_atom(env, "mixed_confidentiality"),
    }
}

rustler::init!("Elixir.Ciggy");
