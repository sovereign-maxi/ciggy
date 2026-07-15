use elements::confidential::{Asset, Nonce, Value};
use elements::encode::{deserialize, serialize, Decodable};
use elements::hashes::Hash;
use elements::pset::PartiallySignedTransaction;
use elements::sighash::{Prevouts, SchnorrSighashType, SighashCache};
use elements::{
    AssetId, BlockHash, LockTime, OutPoint, Script, Sequence, Transaction, TxIn, TxInWitness,
    TxOut, TxOutWitness, Txid,
};
use rustler::{Binary, Encoder, Env, NewBinary, Term};

/// Compute the BIP-341 Liquid Taproot key-path signature hash for
/// the input at `input_index` of `tx`. Returns a 32-byte binary
/// on success.
///
/// Arguments:
/// - `tx_bin`: serialised Liquid transaction bytes
/// - `input_index`: 0-based index of the input being signed
/// - `prevouts_bin`: list of serialised `TxOut` bytes, one per input in `tx`
/// - `sighash_type_byte`: BIP-341 sighash type (0 = DEFAULT, 1 = ALL, ...)
/// - `genesis_hash_bin`: 32-byte Liquid network genesis block hash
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
/// This is the primary entry point for TURBOS payout signing —
/// takes a blinded PSBT (post-`blindpsbt`) and returns everything
/// the signer needs to produce witness data.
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

rustler::init!("Elixir.Ciggy");
