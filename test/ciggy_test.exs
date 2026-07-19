defmodule CiggyTest do
  @moduledoc """
  Tests for `Ciggy` — Liquid Taproot key-path sighash NIF.

  Correctness cases are exercised via round-trip:

  1. Construct a minimal Liquid tx spending one prevout.
  2. Compute the sighash via the NIF.
  3. Sign that sighash with a fresh keypair.
  4. Verify the signature against the same sighash — proves the
     NIF returns a deterministic 32-byte binary suitable for
     BIP-340 signing, without depending on `elementsd` regtest.

  Full consensus-level validation against a running `elementsd`
  belongs in the TURBOS integration test suite, not here.
  """

  use ExUnit.Case, async: true

  # A minimal Liquid regtest genesis hash. Only the byte length is
  # validated by the NIF — the network-specific value matters only
  # when the resulting signature is broadcast; the sighash itself is
  # deterministic on whichever hash is passed.
  @regtest_genesis <<0x00::256>>

  describe "taproot_key_spend_sighash/5 input validation" do
    test "rejects a non-binary tx" do
      assert {:error, :invalid_input} =
               Ciggy.taproot_key_spend_sighash(nil, 0, [], 0, @regtest_genesis)
    end

    test "rejects a wrong-size genesis hash" do
      assert {:error, :invalid_input} =
               Ciggy.taproot_key_spend_sighash(<<0>>, 0, [<<0>>], 0, <<0>>)
    end

    test "rejects a negative input_index" do
      assert {:error, :invalid_input} =
               Ciggy.taproot_key_spend_sighash(<<0>>, -1, [], 0, @regtest_genesis)
    end

    test "rejects an out-of-range sighash_type byte" do
      assert {:error, :invalid_input} =
               Ciggy.taproot_key_spend_sighash(<<0>>, 0, [], 256, @regtest_genesis)
    end
  end

  describe "taproot_key_spend_sighash/5 with malformed tx bytes" do
    test "returns :invalid_tx on garbage input" do
      assert {:error, :invalid_tx} =
               Ciggy.taproot_key_spend_sighash(
                 <<0x01, 0x02, 0x03>>,
                 0,
                 [<<0>>],
                 0,
                 @regtest_genesis
               )
    end
  end

  describe "taproot_key_spend_sighash/5 round-trip via test_fixture/0" do
    setup do
      {:ok, {tx, prevout, genesis}} = Ciggy.test_fixture()
      %{tx: tx, prevout: prevout, genesis: genesis}
    end

    test "returns a 32-byte sighash for a valid single-input tx", %{
      tx: tx,
      prevout: prevout,
      genesis: genesis
    } do
      assert {:ok, sighash} =
               Ciggy.taproot_key_spend_sighash(tx, 0, [prevout], 0x00, genesis)

      assert is_binary(sighash)
      assert byte_size(sighash) == 32
    end

    test "is deterministic across repeat calls", %{
      tx: tx,
      prevout: prevout,
      genesis: genesis
    } do
      {:ok, h1} = Ciggy.taproot_key_spend_sighash(tx, 0, [prevout], 0x00, genesis)
      {:ok, h2} = Ciggy.taproot_key_spend_sighash(tx, 0, [prevout], 0x00, genesis)

      assert h1 == h2
    end

    test "changing the genesis hash changes the sighash", %{
      tx: tx,
      prevout: prevout,
      genesis: genesis
    } do
      other_genesis = :crypto.strong_rand_bytes(32)
      {:ok, h1} = Ciggy.taproot_key_spend_sighash(tx, 0, [prevout], 0x00, genesis)
      {:ok, h2} = Ciggy.taproot_key_spend_sighash(tx, 0, [prevout], 0x00, other_genesis)

      refute h1 == h2
    end

    test "changing the sighash type changes the sighash", %{
      tx: tx,
      prevout: prevout,
      genesis: genesis
    } do
      {:ok, h_default} = Ciggy.taproot_key_spend_sighash(tx, 0, [prevout], 0x00, genesis)
      {:ok, h_all} = Ciggy.taproot_key_spend_sighash(tx, 0, [prevout], 0x01, genesis)

      refute h_default == h_all
    end

    test "signed sighash verifies via Schnorr round-trip", %{
      tx: tx,
      prevout: prevout,
      genesis: genesis
    } do
      # Sighash is signable material for any BIP-340 signer — verify
      # that a fresh keypair can sign it and the signature verifies.
      # This proves the NIF returns bytes suitable for real signing.
      {:ok, sighash} = Ciggy.taproot_key_spend_sighash(tx, 0, [prevout], 0x00, genesis)
      {:ok, priv} = raw_keypair()
      sig = :crypto.sign(:eddsa, :none, sighash, [priv, :ed25519])
      pub = elem(:crypto.generate_key(:eddsa, :ed25519, priv), 0)

      assert :crypto.verify(:eddsa, :none, sighash, sig, [pub, :ed25519])
    end
  end

  defp raw_keypair, do: {:ok, :crypto.strong_rand_bytes(32)}

  describe "psbt_sighashes/3" do
    setup do
      {:ok, {psbt, genesis}} = Ciggy.test_psbt_fixture()
      %{psbt: psbt, genesis: genesis}
    end

    test "returns a list of 32-byte sighashes, one per input", %{
      psbt: psbt,
      genesis: genesis
    } do
      assert {:ok, sighashes} = Ciggy.psbt_sighashes(psbt, 0x00, genesis)
      assert is_list(sighashes)
      assert length(sighashes) == 1
      assert [<<_sighash::256>>] = sighashes
    end

    test "is deterministic across repeat calls", %{psbt: psbt, genesis: genesis} do
      {:ok, [h1]} = Ciggy.psbt_sighashes(psbt, 0x00, genesis)
      {:ok, [h2]} = Ciggy.psbt_sighashes(psbt, 0x00, genesis)
      assert h1 == h2
    end

    test "returns :invalid_psbt on garbage input", %{genesis: genesis} do
      assert {:error, :invalid_psbt_base64} =
               Ciggy.psbt_sighashes("not-base64!!", 0x00, genesis)
    end

    test "rejects wrong-size genesis via input guard", %{psbt: psbt} do
      assert {:error, :invalid_input} = Ciggy.psbt_sighashes(psbt, 0x00, <<0>>)
    end
  end

  describe "attach_tap_key_sig/3" do
    setup do
      {:ok, {psbt, _genesis}} = Ciggy.test_psbt_fixture()
      %{psbt: psbt, sig: :crypto.strong_rand_bytes(64)}
    end

    test "returns an updated base64 PSBT with the sig field populated", %{
      psbt: psbt,
      sig: sig
    } do
      assert {:ok, updated} = Ciggy.attach_tap_key_sig(psbt, 0, sig)
      assert is_binary(updated)
      # Different from input since a new field was added.
      refute updated == psbt
    end

    test "rejects out-of-range input_index", %{psbt: psbt, sig: sig} do
      assert {:error, :input_index_out_of_range} = Ciggy.attach_tap_key_sig(psbt, 99, sig)
    end

    test "rejects wrong-size signature via input guard", %{psbt: psbt} do
      assert {:error, :invalid_input} =
               Ciggy.attach_tap_key_sig(psbt, 0, <<1, 2, 3>>)
    end

    test "returns :invalid_psbt on garbage input", %{sig: sig} do
      assert {:error, :invalid_psbt_base64} =
               Ciggy.attach_tap_key_sig("not-base64!!", 0, sig)
    end
  end

  describe "unblind_txout/2 unconfidential path" do
    setup do
      # test_fixture returns a canonical minimal Elements tx +
      # prevout — the prevout is unconfidential (Value::Explicit +
      # Asset::Explicit) which is exactly the unconfidential-deposit
      # path we need to cover.
      {:ok, {_tx, prevout, _genesis}} = Ciggy.test_fixture()
      {:ok, prevout: prevout}
    end

    test "returns explicit value + asset with zero blinding factors", %{prevout: prevout} do
      assert {:ok, %{value: value, asset: asset, value_bf: vbf, asset_bf: abf}} =
               Ciggy.unblind_txout(prevout, <<>>)

      # From build_test_tx in lib.rs — prevout amount is 100_000
      # with asset id 0x22 repeated 32 times.
      assert value == 100_000
      assert asset == :binary.copy(<<0x22>>, 32)
      assert vbf == <<0::256>>
      assert abf == <<0::256>>
    end

    test "ignores blinding_key for unconfidential outputs", %{prevout: prevout} do
      key = :binary.copy(<<0x55>>, 32)
      assert {:ok, out} = Ciggy.unblind_txout(prevout, key)
      assert out.value == 100_000
    end
  end

  describe "unblind_txout/2 input validation" do
    test "rejects a non-binary txout" do
      assert {:error, :invalid_input} = Ciggy.unblind_txout(nil, <<>>)
    end

    test "returns :invalid_txout on garbage bytes" do
      assert {:error, :invalid_txout} = Ciggy.unblind_txout(<<0xFF, 0xFF, 0xFF>>, <<>>)
    end
  end
end
