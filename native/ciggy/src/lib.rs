use elements::address::AddressParams;
use elements::confidential::{Asset, AssetBlindingFactor, Nonce, Value, ValueBlindingFactor};
use elements::encode::{deserialize, serialize, Decodable};
use elements::hashes::hex::{DisplayHex, FromHex};
use elements::hashes::{sha256, Hash};
use elements::pset::{Output as PsetOutput, PartiallySignedTransaction};
use elements::schnorr::{TapTweak, XOnlyPublicKey};
use elements::secp256k1_zkp::PublicKey;
use elements::sighash::{Prevouts, SchnorrSighashType, SighashCache};
use elements::{
    Address, AssetId, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn,
    TxInWitness, TxOut, TxOutSecrets, TxOutWitness, Txid,
};
use rustler::{Atom, Binary, Encoder, Env, NewBinary, Term};
use std::str::FromStr;

rustler::atoms! {
    liquid_mainnet,
    liquid_testnet,
    elements_regtest,
    confidential,
    unknown,
    vout,
    address,
    fee,
    value,
    asset,
    outputs,
    inputs,
    prev_txid,
    prev_vout,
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

// Resolves the network atom to the crate's address parameters.
fn network_params(network: Atom) -> Option<&'static AddressParams> {
    if network == liquid_mainnet() {
        Some(&AddressParams::LIQUID)
    } else if network == liquid_testnet() {
        Some(&AddressParams::LIQUID_TESTNET)
    } else if network == elements_regtest() {
        Some(&AddressParams::ELEMENTS)
    } else {
        None
    }
}

// Parses a 64-char display-hex asset id (the elementsd / Liquid
// explorer convention) into an `AssetId`. Display hex is the byte
// reversal of the consensus (wire) byte order the crate stores —
// the same convention `Txid` display parsing follows.
fn asset_from_display_hex(s: &str) -> Result<AssetId, ()> {
    let mut bytes = Vec::<u8>::from_hex(s).map_err(|_| ())?;
    if bytes.len() != 32 {
        return Err(());
    }
    bytes.reverse();
    AssetId::from_slice(&bytes).map_err(|_| ())
}

// Inverse of `asset_from_display_hex`: consensus bytes → display hex.
fn asset_display_hex(asset: &AssetId) -> String {
    let mut bytes = asset.into_inner().to_byte_array().to_vec();
    bytes.reverse();
    format!("{}", bytes.as_hex())
}

// Renders a string term (Erlang binary) for the NIF return value.
fn str_term<'a>(env: Env<'a>, s: &str) -> Term<'a> {
    let mut bin = NewBinary::new(env, s.len());
    bin.as_mut_slice().copy_from_slice(s.as_bytes());
    Binary::from(bin).to_term(env)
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

// --- PSET construction + output inspection (payout verification) ---

/// One input spec for `do_create_pset`. `prev_txid` is the 64-char
/// display-hex txid; `asset` the 64-char display-hex asset id.
#[derive(rustler::NifMap)]
pub struct CreatePsetInput {
    pub prev_txid: String,
    pub vout: u32,
    pub value: u64,
    pub asset: String,
}

/// One output spec for `do_create_pset`. A `None` address builds a
/// fee output (empty scriptPubKey — the Elements fee convention).
#[derive(rustler::NifMap)]
pub struct CreatePsetOutput {
    pub address: Option<String>,
    pub value: u64,
    pub asset: String,
}

/// Field state for a decoded PSET value or asset id: the PSET may
/// carry the explicit (declared) form, only the blinded commitment,
/// or neither.
#[derive(Debug, PartialEq)]
pub enum Field<T> {
    Explicit(T),
    Confidential,
    Unknown,
}

/// One decoded PSET output — declared fields plus the reconstructed
/// address. Blinded PSETs keep the declared `amount`/`asset` output
/// fields alongside their commitments, so the explicit variants fire
/// for blinded artifacts too.
#[derive(Debug, PartialEq)]
pub struct OutputInfo {
    pub vout: u32,
    pub address: Option<String>,
    pub fee: bool,
    pub value: Field<u64>,
    pub asset: Field<String>,
}

/// One decoded PSET input — the spent prevout plus whatever the
/// witness_utxo reveals.
#[derive(Debug, PartialEq)]
pub struct InputInfo {
    pub prev_txid: String,
    pub prev_vout: u32,
    pub value: Field<u64>,
    pub asset: Field<String>,
}

/// Builds a minimal Liquid PSET from explicit input + output specs
/// and returns it base64-encoded. Address outputs carry the blinding
/// pubkey decoded from their confidential address and are marked
/// with `blinder_index` so downstream blinders pick them up, the
/// same shape elementsd's `createpsbt` produces.
///
/// The witness_utxo scriptPubKeys are deterministic synthetic
/// P2TR-shaped scripts, not real custody scripts: this constructor
/// exists for test/dev harnesses that need a spec-accurate PSET
/// without an elementsd. The sighash commits to prevout scripts, so
/// they must be stable for a given prevout — their concrete shape is
/// irrelevant to every consumer of this constructor.
fn build_pset(
    inputs: &[CreatePsetInput],
    outputs: &[CreatePsetOutput],
) -> Result<String, &'static str> {
    if inputs.is_empty() {
        return Err("no_inputs");
    }
    if outputs.is_empty() {
        return Err("no_outputs");
    }

    let mut pset_outputs: Vec<PsetOutput> = Vec::with_capacity(outputs.len());
    for out in outputs {
        let asset_id = asset_from_display_hex(&out.asset).map_err(|_| "invalid_output_asset")?;

        let pset_out = match &out.address {
            Some(addr_str) => {
                let addr = Address::from_str(addr_str).map_err(|_| "invalid_address")?;
                let mut o = PsetOutput::new_explicit(
                    addr.script_pubkey(),
                    out.value,
                    asset_id,
                    addr.blinding_pubkey
                        .map(|inner| elements::bitcoin::PublicKey {
                            inner,
                            compressed: true,
                        }),
                );
                o.blinder_index = Some(0);
                o
            }
            None => PsetOutput::new_explicit(Script::new(), out.value, asset_id, None),
        };

        pset_outputs.push(pset_out);
    }

    let mut txins: Vec<TxIn> = Vec::with_capacity(inputs.len());
    let mut prevouts: Vec<TxOut> = Vec::with_capacity(inputs.len());
    for inp in inputs {
        let txid = Txid::from_str(&inp.prev_txid).map_err(|_| "invalid_prev_txid")?;
        let asset_id = asset_from_display_hex(&inp.asset).map_err(|_| "invalid_input_asset")?;

        txins.push(TxIn {
            previous_output: OutPoint {
                txid,
                vout: inp.vout,
            },
            is_pegin: false,
            script_sig: Script::new(),
            sequence: Sequence::MAX,
            asset_issuance: Default::default(),
            witness: TxInWitness::default(),
        });

        prevouts.push(TxOut {
            asset: Asset::Explicit(asset_id),
            value: Value::Explicit(inp.value),
            nonce: Nonce::Null,
            script_pubkey: synth_prevout_script(&inp.prev_txid, inp.vout),
            witness: TxOutWitness::default(),
        });
    }

    let txouts: Vec<TxOut> = pset_outputs.iter().map(|o| o.to_txout()).collect();
    let tx = Transaction {
        version: 2,
        lock_time: LockTime::ZERO,
        input: txins,
        output: txouts,
    };

    let mut pset = PartiallySignedTransaction::from_tx(tx);
    // `from_tx` derives the output maps via `Output::from_txout`,
    // which drops the blinding pubkey for null-nonce txouts — swap
    // the hand-built maps back in so the blinding metadata survives.
    // Counts are identical by construction (one map per tx output).
    pset.outputs_mut().clone_from_slice(&pset_outputs);
    for (i, prevout) in prevouts.into_iter().enumerate() {
        pset.inputs_mut()[i].witness_utxo = Some(prevout);
    }

    let bytes = serialize(&pset);
    Ok(base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        &bytes,
    ))
}

// Deterministic P2TR-shaped scriptPubKey standing in for a real
// custody prevout script — see `build_pset`.
fn synth_prevout_script(prev_txid_display: &str, vout: u32) -> Script {
    let mut data = b"ciggy-create-pset-prevout:".to_vec();
    data.extend_from_slice(prev_txid_display.as_bytes());
    data.extend_from_slice(&vout.to_le_bytes());
    let digest = sha256::Hash::hash(&data);
    let mut spk = vec![0x51, 0x20];
    spk.extend_from_slice(&digest.to_byte_array());
    Script::from(spk)
}

// Decodes a base64 PSET into per-output + per-input summaries.
fn inspect_pset(
    psbt_b64: &str,
    params: &'static AddressParams,
) -> Result<(Vec<OutputInfo>, Vec<InputInfo>), &'static str> {
    let bin = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, psbt_b64.trim())
        .map_err(|_| "invalid_psbt_base64")?;

    let pset: PartiallySignedTransaction = deserialize(&bin).map_err(|_| "invalid_psbt")?;

    let out_infos = pset
        .outputs()
        .iter()
        .enumerate()
        .map(|(idx, out)| {
            let is_fee = out.script_pubkey.is_empty();

            let address = if is_fee {
                None
            } else {
                Address::from_script(
                    &out.script_pubkey,
                    out.blinding_key.as_ref().map(|pk| pk.inner),
                    params,
                )
                .map(|a| a.to_string())
            };

            let value = if let Some(v) = out.amount {
                Field::Explicit(v)
            } else if out.amount_comm.is_some() {
                Field::Confidential
            } else {
                Field::Unknown
            };

            let asset = if let Some(a) = &out.asset {
                Field::Explicit(asset_display_hex(a))
            } else if out.asset_comm.is_some() {
                Field::Confidential
            } else {
                Field::Unknown
            };

            OutputInfo {
                vout: idx as u32,
                address,
                fee: is_fee,
                value,
                asset,
            }
        })
        .collect();

    let unsigned_tx = pset.extract_tx().map_err(|_| "invalid_psbt")?;

    let inp_infos = pset
        .inputs()
        .iter()
        .zip(unsigned_tx.input.iter())
        .map(|(inp, txin)| {
            let (value, asset) = match &inp.witness_utxo {
                Some(txout) => (
                    match txout.value {
                        Value::Explicit(v) => Field::Explicit(v),
                        Value::Confidential(_) => Field::Confidential,
                        Value::Null => Field::Unknown,
                    },
                    match txout.asset {
                        Asset::Explicit(a) => Field::Explicit(asset_display_hex(&a)),
                        Asset::Confidential(_) => Field::Confidential,
                        Asset::Null => Field::Unknown,
                    },
                ),
                None => (Field::Unknown, Field::Unknown),
            };

            InputInfo {
                prev_txid: txin.previous_output.txid.to_string(),
                prev_vout: txin.previous_output.vout,
                value,
                asset,
            }
        })
        .collect();

    Ok((out_infos, inp_infos))
}

fn field_term_u64<'a>(env: Env<'a>, f: &Field<u64>) -> Term<'a> {
    match f {
        Field::Explicit(v) => v.encode(env),
        Field::Confidential => confidential().to_term(env),
        Field::Unknown => unknown().to_term(env),
    }
}

fn field_term_str<'a>(env: Env<'a>, f: &Field<String>) -> Term<'a> {
    match f {
        Field::Explicit(s) => str_term(env, s),
        Field::Confidential => confidential().to_term(env),
        Field::Unknown => unknown().to_term(env),
    }
}

fn output_info_term<'a>(env: Env<'a>, o: &OutputInfo) -> Term<'a> {
    let addr_term = match &o.address {
        Some(a) => str_term(env, a),
        None => rustler::types::atom::nil().to_term(env),
    };

    Term::map_new(env)
        .map_put(vout(), o.vout)
        .expect("map_put vout")
        .map_put(address(), addr_term)
        .expect("map_put address")
        .map_put(fee(), o.fee)
        .expect("map_put fee")
        .map_put(value(), field_term_u64(env, &o.value))
        .expect("map_put value")
        .map_put(asset(), field_term_str(env, &o.asset))
        .expect("map_put asset")
}

fn input_info_term<'a>(env: Env<'a>, i: &InputInfo) -> Term<'a> {
    Term::map_new(env)
        .map_put(prev_txid(), str_term(env, &i.prev_txid))
        .expect("map_put prev_txid")
        .map_put(prev_vout(), i.prev_vout)
        .expect("map_put prev_vout")
        .map_put(value(), field_term_u64(env, &i.value))
        .expect("map_put value")
        .map_put(asset(), field_term_str(env, &i.asset))
        .expect("map_put asset")
}

/// Builds a minimal Liquid PSET from explicit input + output specs.
/// Returns `{:ok, psbt_b64}`. See `build_pset` for the witness_utxo
/// script caveat — this is a test/dev-harness constructor, not a
/// replacement for elementsd's `createpsbt` in the payout pipeline.
#[rustler::nif]
fn do_create_pset<'a>(
    env: Env<'a>,
    inputs: Vec<CreatePsetInput>,
    outputs: Vec<CreatePsetOutput>,
) -> Term<'a> {
    match build_pset(&inputs, &outputs) {
        Ok(b64) => ok_term(env, str_term(env, &b64)),
        Err(reason) => error_atom(env, reason),
    }
}

/// Decodes a base64 PSET's declared inputs and outputs. Returns
/// `{:ok, %{outputs: [...], inputs: [...]}}` where each output is
/// `%{vout, address, fee, value, asset}` and each input
/// `%{prev_txid, prev_vout, value, asset}` — the prevout read from
/// the PSET's unsigned transaction (display-hex txid). Values are
/// integers, `:confidential` (only the blinded commitment is
/// present), or `:unknown`; assets are 64-char display-hex strings,
/// `:confidential`, or `:unknown`. `address` is the reconstructed
/// (confidential when the PSET carries the blinding pubkey) address
/// string, or nil for fee outputs and non-standard scripts.
#[rustler::nif]
fn do_pset_outputs<'a>(env: Env<'a>, psbt_b64: Binary, network: Atom) -> Term<'a> {
    let b64_str = match std::str::from_utf8(psbt_b64.as_slice()) {
        Ok(s) => s,
        Err(_) => return error_atom(env, "invalid_psbt_encoding"),
    };

    let params = match network_params(network) {
        Some(p) => p,
        None => return error_atom(env, "invalid_network"),
    };

    let (out_infos, inp_infos) = match inspect_pset(b64_str, params) {
        Ok(v) => v,
        Err(reason) => return error_atom(env, reason),
    };

    let output_terms: Vec<Term> = out_infos.iter().map(|o| output_info_term(env, o)).collect();
    let input_terms: Vec<Term> = inp_infos.iter().map(|i| input_info_term(env, i)).collect();

    let top = Term::map_new(env)
        .map_put(outputs(), output_terms)
        .expect("map_put outputs")
        .map_put(inputs(), input_terms)
        .expect("map_put inputs");

    ok_term(env, top)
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

    let params: &'static AddressParams = match network_params(network) {
        Some(p) => p,
        None => return error_atom(env, "invalid_network"),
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

#[cfg(test)]
mod tests {
    use super::*;
    use elements::address::AddressParams;
    use elements::schnorr::TapTweak;
    use secp256k1_zkp::rand::rngs::OsRng;
    use secp256k1_zkp::{Secp256k1, SecretKey};

    const USDT: &str = "ce091c998b83c78bb71a632313ba3760f1763d9cfcffae02258ffa9865a37bd2";
    const LBTC: &str = "6f0279e9ed041c3d710a9f57d0c02928416460c4b722ae3457a11eec381c526d";
    const TXID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const TXID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn decode_pset(b64: &str) -> PartiallySignedTransaction {
        let bin = base64::Engine::decode(&base64::engine::general_purpose::STANDARD, b64).unwrap();
        deserialize(&bin).unwrap()
    }

    fn ct_address() -> String {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[1u8; 32]).unwrap();
        let pk = PublicKey::from_secret_key(&secp, &sk);
        let (x_only, _) = pk.x_only_public_key();
        let blinder_sk = SecretKey::from_slice(&[2u8; 32]).unwrap();
        let blinder = PublicKey::from_secret_key(&secp, &blinder_sk);

        Address::p2tr_tweaked(
            x_only.dangerous_assume_tweaked(),
            Some(blinder),
            &AddressParams::ELEMENTS,
        )
        .to_string()
    }

    fn bare_address() -> String {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[3u8; 32]).unwrap();
        let pk = PublicKey::from_secret_key(&secp, &sk);
        let (x_only, _) = pk.x_only_public_key();

        Address::p2tr_tweaked(
            x_only.dangerous_assume_tweaked(),
            None,
            &AddressParams::ELEMENTS,
        )
        .to_string()
    }

    fn sample_inputs() -> Vec<CreatePsetInput> {
        vec![
            CreatePsetInput {
                prev_txid: TXID_A.to_string(),
                vout: 0,
                value: 200_000_000,
                asset: USDT.to_string(),
            },
            CreatePsetInput {
                prev_txid: TXID_B.to_string(),
                vout: 1,
                value: 10_000_000,
                asset: LBTC.to_string(),
            },
        ]
    }

    fn sample_outputs() -> Vec<CreatePsetOutput> {
        vec![
            CreatePsetOutput {
                address: Some(ct_address()),
                value: 100_000_000,
                asset: USDT.to_string(),
            },
            CreatePsetOutput {
                address: Some(bare_address()),
                value: 100_000_000,
                asset: USDT.to_string(),
            },
            CreatePsetOutput {
                address: None,
                value: 12_810,
                asset: LBTC.to_string(),
            },
        ]
    }

    #[test]
    fn asset_display_hex_roundtrips_display_form() {
        // The convention every caller compares against: L-BTC's
        // canonical display id must come back byte-for-byte.
        let id = asset_from_display_hex(LBTC).unwrap();
        assert_eq!(asset_display_hex(&id), LBTC);
        assert_eq!(id, AssetId::LIQUID_BTC);

        let usdt = asset_from_display_hex(USDT).unwrap();
        assert_eq!(asset_display_hex(&usdt), USDT);
    }

    #[test]
    fn asset_from_display_hex_rejects_garbage() {
        assert!(asset_from_display_hex("not-hex").is_err());
        assert!(asset_from_display_hex("abcd").is_err());
    }

    #[test]
    fn build_pset_produces_decodable_pset() {
        let b64 = build_pset(&sample_inputs(), &sample_outputs()).unwrap();
        let pset = decode_pset(&b64);

        assert_eq!(pset.inputs().len(), 2);
        assert_eq!(pset.outputs().len(), 3);

        // Declared fields + blinding metadata on the confidential
        // address output; none on the bare-address output.
        assert_eq!(pset.outputs()[0].amount, Some(100_000_000));
        assert!(pset.outputs()[0].blinding_key.is_some());
        assert!(pset.outputs()[0].blinder_index.is_some());
        assert!(pset.outputs()[1].blinding_key.is_none());
        assert!(pset.outputs()[2].script_pubkey.is_empty());

        let tx = pset.extract_tx().unwrap();
        assert_eq!(tx.input.len(), 2);
        assert_eq!(tx.output.len(), 3);

        let w0 = pset.inputs()[0].witness_utxo.clone().unwrap();
        assert_eq!(w0.value, Value::Explicit(200_000_000));
        assert_eq!(
            w0.asset,
            Asset::Explicit(asset_from_display_hex(USDT).unwrap())
        );
    }

    #[test]
    fn build_pset_rejects_bad_specs() {
        assert!(build_pset(&[], &sample_outputs()).is_err());
        assert!(build_pset(&sample_inputs(), &[]).is_err());

        let mut bad_addr = sample_outputs();
        bad_addr[0].address = Some("ert1qq...not-an-address".to_string());
        assert!(build_pset(&sample_inputs(), &bad_addr).is_err());

        let mut bad_asset = sample_outputs();
        bad_asset[0].asset = "zz".to_string();
        assert!(build_pset(&sample_inputs(), &bad_asset).is_err());

        let mut bad_txid = sample_inputs();
        bad_txid[0].prev_txid = "seed-utxo-1".to_string();
        assert!(build_pset(&bad_txid, &sample_outputs()).is_err());
    }

    #[test]
    fn inspect_pset_reads_declared_fields_and_addresses() {
        let b64 = build_pset(&sample_inputs(), &sample_outputs()).unwrap();
        let (outs, ins) = inspect_pset(&b64, &AddressParams::ELEMENTS).unwrap();

        assert_eq!(outs.len(), 3);
        assert_eq!(
            outs[0],
            OutputInfo {
                vout: 0,
                address: Some(ct_address()),
                fee: false,
                value: Field::Explicit(100_000_000),
                asset: Field::Explicit(USDT.to_string()),
            }
        );
        assert_eq!(outs[1].address, Some(bare_address()));
        assert_eq!(outs[1].asset, Field::Explicit(USDT.to_string()));
        assert!(outs[2].fee);
        assert_eq!(outs[2].address, None);
        assert_eq!(outs[2].value, Field::Explicit(12_810));
        assert_eq!(outs[2].asset, Field::Explicit(LBTC.to_string()));

        assert_eq!(ins.len(), 2);
        assert_eq!(ins[0].prev_txid, TXID_A);
        assert_eq!(ins[0].prev_vout, 0);
        assert_eq!(ins[0].value, Field::Explicit(200_000_000));
        assert_eq!(ins[0].asset, Field::Explicit(USDT.to_string()));
        assert_eq!(ins[1].prev_txid, TXID_B);
        assert_eq!(ins[1].prev_vout, 1);
        assert_eq!(ins[1].value, Field::Explicit(10_000_000));
        assert_eq!(ins[1].asset, Field::Explicit(LBTC.to_string()));
    }

    #[test]
    fn blinded_pset_keeps_declared_output_fields() {
        // The invariant the payout verification gate relies on:
        // blinding adds commitments but leaves the declared
        // amount/asset/script/blinding-key fields in place.
        let b64 = build_pset(&sample_inputs(), &sample_outputs()).unwrap();
        let mut pset = decode_pset(&b64);

        let mut inp_txout_sec: HashMap<usize, TxOutSecrets> = HashMap::new();
        for (i, inp) in sample_inputs().iter().enumerate() {
            inp_txout_sec.insert(
                i,
                TxOutSecrets {
                    asset: asset_from_display_hex(&inp.asset).unwrap(),
                    asset_bf: AssetBlindingFactor::from_slice(&[0u8; 32]).unwrap(),
                    value: inp.value,
                    value_bf: ValueBlindingFactor::from_slice(&[0u8; 32]).unwrap(),
                },
            );
        }

        let secp = Secp256k1::new();
        let mut rng = OsRng;
        pset.blind_last(&mut rng, &secp, &inp_txout_sec).unwrap();

        // The confidential-address output is now fully blinded...
        let blinded_out = &pset.outputs()[0];
        assert!(blinded_out.amount_comm.is_some());
        assert!(blinded_out.asset_comm.is_some());
        assert!(blinded_out.is_fully_blinded());

        let blinded_b64 =
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, serialize(&pset));
        let (outs, _ins) = inspect_pset(&blinded_b64, &AddressParams::ELEMENTS).unwrap();

        // ...but the declared fields the gate verifies are intact.
        assert_eq!(outs[0].value, Field::Explicit(100_000_000));
        assert_eq!(outs[0].asset, Field::Explicit(USDT.to_string()));
        assert_eq!(outs[0].address, Some(ct_address()));
        assert_eq!(outs[2].value, Field::Explicit(12_810));
    }
}
