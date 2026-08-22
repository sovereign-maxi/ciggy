defmodule Ciggy do
  @moduledoc """
  NIF bindings for Liquid Confidential Transaction sighash computation.

  Wraps the `elements` Rust crate — the canonical Liquid CT reference
  implementation — to compute BIP-341 Taproot key-path signature
  hashes with the six Elements-specific extensions (genesis hash,
  outpoint flags, asset amounts, issuances, issuance rangeproofs,
  output witnesses).

  Consumers pass a serialised transaction + prevouts + genesis hash
  and get back a 32-byte sighash ready to sign with any BIP-340
  Schnorr signer (`Cashew`, `Hydra`, `libsecp256k1`, etc.).

  ## Why not roll our own

  The Liquid sighash pre-image includes CT-specific fields whose
  wire serialisation is easy to get wrong and impossible to observe
  wrong until a signed transaction is rejected by `elementsd`.
  Delegating to the reference implementation makes correctness a
  build-time concern rather than a debug-in-production concern.

  ## Genesis hashes

  Liquid networks have distinct genesis blocks. The 32-byte hash
  must match the network the tx will be broadcast to:

  - **Liquid mainnet**: `1466275836220db2944ca059a3a10ef6fd2ea684b0688d2c379296888a206003`
  - **Liquid testnet**: `a771da8e52ee6ad581ed1e9a99825e5b3b7992225534d75d4d31f38b1eb03e01`
  - **Elements regtest**: varies per instance (query `elementsd getblockhash 0`)

  Those are the conventional DISPLAY-hex forms. The binary passed to
  the NIF must be in CONSENSUS (internal) byte order — the byte
  reversal of the display hex. Passing display-hex bytes unreversed
  produces sighashes that `elementsd` rejects. Decode and reverse:

      genesis =
        "14662758...6003"
        |> Base.decode16!(case: :mixed)
        |> :binary.bin_to_list()
        |> Enum.reverse()
        |> :binary.list_to_bin()
  """

  use Rustler,
    otp_app: :ciggy,
    crate: "ciggy"

  @doc """
  Compute the BIP-341 Liquid Taproot key-path signature hash for
  `input_index` of `tx_bin`.

  ## Arguments

  - `tx_bin` — serialised Liquid transaction bytes
  - `input_index` — 0-based index of the input being signed
  - `prevouts` — list of serialised `TxOut` bytes, one per input in the tx
  - `sighash_type` — BIP-341 sighash type byte (default `0x00`,
    all `0x01`, none `0x02`, single `0x03`, and their `_anyonecanpay`
    variants at `0x81` / `0x82` / `0x83`)
  - `genesis_hash` — 32-byte network genesis block hash in CONSENSUS
    (internal) byte order — the byte-reversal of the conventional
    display hex. See the moduledoc's Genesis hashes section.

  Returns `{:ok, sighash}` where `sighash` is a 32-byte binary, or
  `{:error, reason}` on decode / parameter / computation failure.
  """
  @spec taproot_key_spend_sighash(
          binary(),
          non_neg_integer(),
          [binary()],
          0..255,
          binary()
        ) :: {:ok, binary()} | {:error, atom()}
  def taproot_key_spend_sighash(tx_bin, input_index, prevouts, sighash_type, genesis_hash)
      when is_binary(tx_bin) and is_integer(input_index) and input_index >= 0 and
             is_list(prevouts) and is_integer(sighash_type) and sighash_type >= 0 and
             sighash_type <= 255 and is_binary(genesis_hash) and byte_size(genesis_hash) == 32 do
    do_taproot_key_spend_sighash(tx_bin, input_index, prevouts, sighash_type, genesis_hash)
  end

  def taproot_key_spend_sighash(_tx, _idx, _prevouts, _type, _genesis),
    do: {:error, :invalid_input}

  # NIF entry point — implementation lives in native/ciggy/src/lib.rs.
  # Direct calls bypass the input-validation wrapper above.
  @spec do_taproot_key_spend_sighash(binary(), non_neg_integer(), [binary()], 0..255, binary()) ::
          {:ok, binary()} | {:error, atom()}
  def do_taproot_key_spend_sighash(_tx, _idx, _prevouts, _type, _genesis),
    do: :erlang.nif_error(:nif_not_loaded)

  @doc """
  Extract the tx + prevouts from a base64-encoded PSET and compute
  the BIP-341 Liquid Taproot key-path sighash for every input.

  Returns `{:ok, [sighash_per_input]}` — a list of 32-byte binaries
  in input order. Each input needs its own FROST signing round.

  Primary entry point for payout signing pipelines that already
  produced a blinded PSBT via `elementsd blindpsbt`.
  """
  @spec psbt_sighashes(binary(), 0..255, binary()) ::
          {:ok, [binary()]} | {:error, atom()}
  def psbt_sighashes(psbt_b64, sighash_type, genesis_hash)
      when is_binary(psbt_b64) and is_integer(sighash_type) and sighash_type >= 0 and
             sighash_type <= 255 and is_binary(genesis_hash) and byte_size(genesis_hash) == 32 do
    do_psbt_sighashes(psbt_b64, sighash_type, genesis_hash)
  end

  def psbt_sighashes(_psbt, _type, _genesis), do: {:error, :invalid_input}

  @spec do_psbt_sighashes(binary(), 0..255, binary()) :: {:ok, [binary()]} | {:error, atom()}
  def do_psbt_sighashes(_psbt, _type, _genesis), do: :erlang.nif_error(:nif_not_loaded)

  @doc """
  Asserts the NIF library loaded successfully. Raises with a
  useful message if the NIF failed to boot — call from application
  startup to fail-fast rather than crash mid-request.
  """
  @spec ensure_loaded!() :: :ok
  def ensure_loaded! do
    {:ok, _fixture} = test_fixture()
    :ok
  rescue
    e -> reraise "Ciggy NIF not loaded: #{inspect(e)}", __STACKTRACE__
  end

  @doc """
  Attach a 64-byte BIP-340 Schnorr signature as `PSBT_IN_TAP_KEY_SIG`
  on the input at `input_index` of `psbt_b64`. Returns the updated
  base64-encoded PSET.

  Assumes `SchnorrSighashType::Default` (64-byte signature) — the
  canonical Taproot key-path witness form. Callers signing with a
  non-default sighash type pass a 65-byte signature (sig ||
  hash_type_byte).
  """
  @spec attach_tap_key_sig(binary(), non_neg_integer(), binary()) ::
          {:ok, binary()} | {:error, atom()}
  def attach_tap_key_sig(psbt_b64, input_index, signature)
      when is_binary(psbt_b64) and is_integer(input_index) and input_index >= 0 and
             is_binary(signature) and byte_size(signature) in [64, 65] do
    do_attach_tap_key_sig(psbt_b64, input_index, signature)
  end

  def attach_tap_key_sig(_psbt, _idx, _sig), do: {:error, :invalid_input}

  @spec do_attach_tap_key_sig(binary(), non_neg_integer(), binary()) ::
          {:ok, binary()} | {:error, atom()}
  def do_attach_tap_key_sig(_psbt, _idx, _sig), do: :erlang.nif_error(:nif_not_loaded)

  @doc """
  Blinds a PSET's confidential outputs in two phases so the caller
  can recover blinding factors for a chosen subset of outputs
  (typically: the change output back to custody).

  ## Arguments

    * `psbt_b64` — base64-encoded PSET with outputs marked for
      blinding (`blinding_key` set + `blinder_index` pointing to a
      real input).
    * `input_secrets` — list of maps, one per confidential input the
      PSET spends. Each map is `%{input_index, value, asset,
      value_bf, asset_bf}` with 32-byte binaries for asset + blinding
      factors. The crate's blinder sums these to balance against the
      outputs — miss one and the balancing math produces garbage.
    * `save_output_indices` — list of output indices whose blinding
      factors the caller wants returned. All other blindable outputs
      are handled by `blind_last` (factors discarded).

  Returns `{:ok, {blinded_psbt_b64, [output_factor_map]}}` where
  each `output_factor_map` is `%{output_index, value, asset,
  value_bf, asset_bf}`.
  """
  @spec pset_blind(binary(), [map()], [non_neg_integer()]) ::
          {:ok, {binary(), [map()]}} | {:error, atom()}
  def pset_blind(psbt_b64, input_secrets, save_output_indices)
      when is_binary(psbt_b64) and is_list(input_secrets) and is_list(save_output_indices) do
    case do_pset_blind(psbt_b64, input_secrets, save_output_indices) do
      {:ok, {blinded, factors}} ->
        binarified = Enum.map(factors, &binarify_bytes(&1, [:asset, :value_bf, :asset_bf]))
        {:ok, {blinded, binarified}}

      err ->
        err
    end
  end

  def pset_blind(_psbt, _secrets, _indices), do: {:error, :invalid_input}

  @spec do_pset_blind(binary(), [map()], [non_neg_integer()]) ::
          {:ok, {binary(), [map()]}} | {:error, atom()}
  def do_pset_blind(_psbt, _secrets, _indices), do: :erlang.nif_error(:nif_not_loaded)

  @doc """
  Reads value / asset / blinding factors from a Liquid transaction
  output. Handles both flavours:

    * **Unconfidential** outputs return the explicit value + asset
      with 32-byte zero blinding factors. `blinding_key` is ignored.
    * **Confidential** outputs run through `TxOut::unblind` with the
      provided 32-byte blinding privkey to recover the sender's
      chosen factors. Pass `<<>>` when the caller is certain the
      output is unconfidential; the NIF returns
      `{:error, :blinding_key_required}` if it turns out to be
      confidential.

  Returns `%{value, asset, value_bf, asset_bf}` — persist via
  `Blinding.store/3` so the next payout spending this output can
  feed the factors to `pset_blind/3` as an input secret.
  """
  @spec unblind_txout(binary(), binary()) ::
          {:ok, map()} | {:error, atom()}
  def unblind_txout(txout_bin, blinding_key)
      when is_binary(txout_bin) and is_binary(blinding_key) do
    case do_unblind_txout(txout_bin, blinding_key) do
      {:ok, map} -> {:ok, binarify_bytes(map, [:asset, :value_bf, :asset_bf])}
      err -> err
    end
  end

  def unblind_txout(_txout, _key), do: {:error, :invalid_input}

  @spec do_unblind_txout(binary(), binary()) :: {:ok, map()} | {:error, atom()}
  def do_unblind_txout(_txout, _key), do: :erlang.nif_error(:nif_not_loaded)

  @doc """
  Same as `unblind_txout/2` but takes a whole raw Liquid transaction
  + a `vout` index — pull the specific output from the tx before
  unblinding. Convenience for the common deposit-observation path
  where the caller has the raw tx from `getrawtransaction`.
  """
  @spec unblind_tx_output(binary(), non_neg_integer(), binary()) ::
          {:ok, map()} | {:error, atom()}
  def unblind_tx_output(raw_tx, vout_index, blinding_key)
      when is_binary(raw_tx) and is_integer(vout_index) and vout_index >= 0 and
             is_binary(blinding_key) do
    case do_unblind_tx_output(raw_tx, vout_index, blinding_key) do
      {:ok, map} -> {:ok, binarify_bytes(map, [:asset, :value_bf, :asset_bf])}
      err -> err
    end
  end

  def unblind_tx_output(_tx, _vout, _key), do: {:error, :invalid_input}

  @spec do_unblind_tx_output(binary(), non_neg_integer(), binary()) ::
          {:ok, map()} | {:error, atom()}
  def do_unblind_tx_output(_tx, _vout, _key), do: :erlang.nif_error(:nif_not_loaded)

  @doc """
  Confidential P2TR address for a Taproot-tweaked x-only pubkey +
  blinding pubkey. `network` is one of `:liquid_mainnet`,
  `:liquid_testnet`, `:elements_regtest`.

  Returns the blech32 string (e.g. `"el1p..."`). The x-only pubkey
  must ALREADY be Taproot-tweaked (BIP-341 `Q = P + t*G`) — this
  NIF only encodes, it doesn't tweak.
  """
  @spec p2tr_ct_address(binary(), binary(), atom()) ::
          {:ok, String.t()} | {:error, atom()}
  def p2tr_ct_address(tweaked_x_only, blinding_pubkey, network)
      when is_binary(tweaked_x_only) and byte_size(tweaked_x_only) == 32 and
             is_binary(blinding_pubkey) and byte_size(blinding_pubkey) == 33 and
             is_atom(network) do
    do_p2tr_ct_address(tweaked_x_only, blinding_pubkey, network)
  end

  def p2tr_ct_address(_key, _blinder, _network), do: {:error, :invalid_input}

  @spec do_p2tr_ct_address(binary(), binary(), atom()) ::
          {:ok, String.t()} | {:error, atom()}
  def do_p2tr_ct_address(_key, _blinder, _network),
    do: :erlang.nif_error(:nif_not_loaded)

  # Rust's Vec<u8> encodes as an Erlang list; convert the byte
  # fields back to binaries so downstream Elixir code doesn't have
  # to remember which fields came through the NIF layer.
  defp binarify_bytes(map, fields) do
    Enum.reduce(fields, map, fn field, acc ->
      case Map.get(acc, field) do
        list when is_list(list) -> Map.put(acc, field, :binary.list_to_bin(list))
        _other -> acc
      end
    end)
  end

  @doc """
  Builds a minimal Liquid PSET from explicit input + output specs and
  returns it base64-encoded.

  ## Arguments

  - `inputs` — list of `%{prev_txid, vout, value, asset}` maps.
    `prev_txid` is the 64-char display-hex txid, `asset` the 64-char
    display-hex asset id, `value` the explicit prevout value.
  - `outputs` — list of `%{value, asset}` maps with an optional
    `:address`. Address outputs carry the blinding pubkey decoded
    from their confidential address and are marked `blinder_index: 0`
    (the shape elementsd's `createpsbt` produces); an output without
    `:address` becomes the fee output (empty scriptPubKey).

  The witness_utxo scriptPubKeys are deterministic synthetic
  P2TR-shaped scripts, not real custody scripts — this constructor
  exists for test/dev harnesses (e.g. `Elements.Fake`) that need a
  spec-accurate PSET without an elementsd. It is NOT a replacement
  for elementsd's `createpsbt` in the production payout pipeline.

  Returns `{:ok, psbt_b64}` or `{:error, reason}`.
  """
  @spec create_pset([map()], [map()]) :: {:ok, binary()} | {:error, atom()}
  def create_pset([_first_input | _rest_inputs] = inputs, [_first_output | _rest_outputs] = outputs)
      when is_list(inputs) and is_list(outputs) do
    # The NIF's map decoder wants every key present — fee outputs
    # carry `address: nil` explicitly.
    normalised = Enum.map(outputs, &Map.put_new(&1, :address, nil))
    do_create_pset(inputs, normalised)
  end

  def create_pset(_inputs, _outputs), do: {:error, :invalid_input}

  @spec do_create_pset([map()], [map()]) :: {:ok, binary()} | {:error, atom()}
  def do_create_pset(_inputs, _outputs), do: :erlang.nif_error(:nif_not_loaded)

  @doc """
  Decodes a base64 PSET's declared inputs and outputs.

  Returns `{:ok, %{outputs: [...], inputs: [...]}}`:

  - each output is `%{vout, address, fee, value, asset}` — `address`
    is the reconstructed address string (confidential when the PSET
    carries the output's blinding pubkey), or `nil` for fee outputs
    and non-standard scripts; `value` is the declared amount as an
    integer, `:confidential` when only the blinded commitment is
    present, or `:unknown`; `asset` is the 64-char lowercase
    display-hex asset id (the elementsd convention), `:confidential`,
    or `:unknown`.
  - each input is `%{prev_txid, prev_vout, value, asset}` —
    `prev_txid` is the display-hex txid of the output being spent
    and `prev_vout` its index, both read from the PSET's unsigned
    transaction; `value`/`asset` follow the same conventions as
    outputs, read from the input's witness_utxo (`:unknown` when
    absent).

  Blinded PSETs keep their declared `amount`/`asset` output fields
  alongside the blinding commitments, so explicit values come back
  for blinded artifacts too — that is what lets a verifier check a
  blinded payout PSET against the authorised payout.

  `network` is one of `:liquid_mainnet`, `:liquid_testnet`,
  `:elements_regtest` — used to reconstruct output addresses.
  """
  @spec pset_outputs(binary(), :liquid_mainnet | :liquid_testnet | :elements_regtest) ::
          {:ok, map()} | {:error, atom()}
  def pset_outputs(psbt_b64, network)
      when is_binary(psbt_b64) and network in [:liquid_mainnet, :liquid_testnet, :elements_regtest] do
    do_pset_outputs(psbt_b64, network)
  end

  def pset_outputs(_psbt, _network), do: {:error, :invalid_input}

  @spec do_pset_outputs(binary(), atom()) :: {:ok, map()} | {:error, atom()}
  def do_pset_outputs(_psbt, _network), do: :erlang.nif_error(:nif_not_loaded)

  @doc """
  Test-only: returns `{:ok, {tx_bin, prevout_bin, genesis_hash}}`
  — canonical Elements-serialised bytes for a minimal Liquid
  Taproot key-path spend. Use in tests to exercise
  `taproot_key_spend_sighash/5` without hand-serialising bytes.
  """
  @spec test_fixture() :: {:ok, {binary(), binary(), binary()}}
  def test_fixture, do: :erlang.nif_error(:nif_not_loaded)

  @doc """
  Test-only: returns `{:ok, {psbt_b64, genesis_hash}}` — a minimal
  valid Liquid PSET (single input with witness_utxo populated, single
  output) plus its network genesis hash. Consumers seed
  `Elements.Fake` (or similar) with the PSET so downstream sighash
  computation can run through real ciggy code paths in tests.
  """
  @spec test_psbt_fixture() :: {:ok, {binary(), binary()}}
  def test_psbt_fixture, do: :erlang.nif_error(:nif_not_loaded)
end
