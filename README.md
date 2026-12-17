# Ciggy

Because sometimes you just need one.

Elixir NIF bindings for Liquid Confidential Transaction sighash computation.

Source: [github.com/sovereign-maxi/ciggy](https://github.com/sovereign-maxi/ciggy)

Built with [Rustler](https://github.com/rustler-elixir/rustler) on top of the
[`elements`](https://crates.io/crates/elements) crate — the canonical Liquid
CT reference implementation.

## What it does

| Capability | Spec |
|---|---|
| BIP-341 Taproot key-path sighash | [BIP-341](https://github.com/bitcoin/bips/blob/master/bip-0341.mediawiki) + Elements CT extensions |
| PSBT (PSET) sighash extraction | [BIP-370](https://github.com/bitcoin/bips/blob/master/bip-0370.mediawiki) + Elements PSET |

The Liquid Taproot sighash pre-image extends BIP-341 with six
Elements-specific fields — genesis hash, outpoint flags, asset amounts,
issuances, issuance rangeproofs, output witnesses — whose wire serialisation
is easy to get wrong and impossible to observe wrong until a signed
transaction is rejected by `elementsd`. Ciggy delegates to the reference
implementation so correctness is a build-time concern, not a
debug-in-production concern.

All functions operate on raw binaries. There are no structs and no
protocol-level framing. Higher-level PSBT lifecycle lives in the consuming
application.

## Prerequisites

- Elixir 1.20.4 / OTP 28.5
- Rust toolchain 1.94.1; the NIF compiles automatically via Rustler

## Installation

Add as a path dependency in your `mix.exs`:

```elixir
{:ciggy, path: "../ciggy"}
```

## Usage

### Compute a sighash for a single input

```elixir
{:ok, sighash} = Ciggy.taproot_key_spend_sighash(
  tx_bin,             # serialised Liquid transaction bytes
  0,                  # input index
  [prevout_txout_bin],# serialised TxOuts for every input in the tx
  0x00,               # SIGHASH_DEFAULT
  liquid_genesis_hash # 32-byte network genesis hash
)
# => 32-byte sighash ready to feed into any BIP-340 Schnorr signer
```

### Extract sighashes from a PSBT (typical payout flow)

```elixir
{:ok, sighashes} = Ciggy.psbt_sighashes(
  psbt_base64,        # elementsd blindpsbt output, base64
  0x00,               # SIGHASH_DEFAULT
  liquid_genesis_hash
)
# => list of 32-byte sighashes, one per input, in input order
```

### Sign the sighash

```elixir
{:ok, {sig, _pubkey}} = Cashew.schnorr_sign(privkey, sighash)
# => 64-byte BIP-340 Schnorr signature
```

### Assert the NIF is loaded

```elixir
:ok = Ciggy.ensure_loaded!()
```

## API reference

| Function | Description |
|---|---|
| `taproot_key_spend_sighash/5` | Compute the BIP-341 Liquid Taproot key-path sighash for a specific input |
| `psbt_sighashes/3` | Extract tx + prevouts from a base64 PSET and compute the sighash for every input |
| `attach_tap_key_sig/3` | Attach a 64-byte BIP-340 Schnorr signature as `PSBT_IN_TAP_KEY_SIG` on the given input |
| `pset_blind/3` | Blind a PSET's outputs in two phases and return the blinding factors for a chosen subset (typically the change output) |
| `pset_outputs/2` | Decode a base64 PSET's declared inputs and outputs (addresses, fee flags, values, asset ids) — reads the explicit fields that survive blinding |
| `create_pset/2` | Build a minimal Liquid PSET from explicit input + output specs — test/dev-harness constructor, not a replacement for elementsd's `createpsbt` |
| `unblind_txout/2` | Recover value + asset + blinding factors from a serialised `TxOut` given its blinding privkey |
| `unblind_tx_output/3` | Same as `unblind_txout/2` but pulls the output at `vout_index` from a raw transaction first |
| `p2tr_ct_address/3` | Encode a confidential P2TR (blech32) address from a Taproot-tweaked x-only pubkey + blinding pubkey |
| `test_fixture/0` | Canonical serialised bytes for a minimal Liquid tx — exercises the sighash pipeline without external fixtures |
| `test_psbt_fixture/0` | Canonical serialised bytes for a minimal valid Liquid PSET — exercises the PSET codepath in tests |
| `ensure_loaded!/0` | Assert the NIF library is available (raises on failure) |

All functions return `{:ok, result}` on success or `{:error, reason}` on
input / decode / computation failure, except `ensure_loaded!/0` which
raises.

## Network genesis hashes

The genesis hash argument must match the network the transaction will be
broadcast to:

- **Liquid mainnet**: `1466275836220db2944ca059a3a10ef6fd2ea684b0688d2c379296888a206003`
- **Liquid testnet**: `a771da8e52ee6ad581ed1e9a99825e5b3b7992225534d75d4d31f38b1eb03e01`
- **Elements regtest**: varies per instance (`elementsd getblockhash 0`)

Pass as a raw 32-byte binary.

## Development

### Pre-commit hook

```bash
# Enable pre-commit hooks (cargo fmt/clippy, mix format/credo/test/dialyzer)
git config core.hooksPath hooks
```

### Tests

```bash
source $HOME/.cargo/env   # ensure Rust toolchain is on PATH
mix deps.get
mix test
```

## License

MIT. See [LICENSE](LICENSE).
