import os
from pathlib import Path

import pytest

from quantumvault.crypto.encryption import decrypt_bytes, encrypt_bytes
from quantumvault.crypto.errors import CryptoDependencyError
from quantumvault.crypto.package_format import deserialize, serialize
from quantumvault.crypto.multi_recipient import decrypt_bytes_multi, encrypt_bytes_multi
from quantumvault.crypto.pqc_engine import OqsMlKemProvider
from quantumvault.storage import KeyManager, Vault


@pytest.fixture(scope="module")
def mlkem_provider() -> OqsMlKemProvider:
    if os.environ.get("RUN_LIVE_PQC") != "1":
        pytest.skip("Set RUN_LIVE_PQC=1 to run the native ML-KEM integration test")
    try:
        return OqsMlKemProvider()
    except CryptoDependencyError as exc:
        pytest.skip(str(exc))


@pytest.mark.live_pqc
def test_real_mlkem_768_round_trip(mlkem_provider: OqsMlKemProvider) -> None:
    public_key, private_key = mlkem_provider.generate_keys()
    result = mlkem_provider.encapsulate(public_key)

    assert len(public_key) == 1184
    assert len(private_key) == 2400
    assert len(result.kem_ciphertext) == 1088
    assert len(result.shared_secret) == 32
    assert mlkem_provider.decapsulate(private_key, result.kem_ciphertext) == result.shared_secret


@pytest.mark.live_pqc
def test_real_hybrid_encryption_round_trip(mlkem_provider: OqsMlKemProvider) -> None:
    plaintext = b"QuantumVault real ML-KEM integration"
    public_key, private_key = mlkem_provider.generate_keys()
    package = encrypt_bytes(
        plaintext,
        public_key,
        mlkem_provider,
        key_id="integration-test-key",
        metadata={"purpose": "live-test"},
    )

    recovered = decrypt_bytes(deserialize(serialize(package)), private_key, mlkem_provider)

    assert recovered == plaintext


@pytest.mark.live_pqc
def test_real_multi_recipient_flow(mlkem_provider: OqsMlKemProvider) -> None:
    alice_public, alice_private = mlkem_provider.generate_keys()
    bob_public, bob_private = mlkem_provider.generate_keys()
    package = encrypt_bytes_multi(
        b"shared real ML-KEM document",
        {"alice": alice_public, "bob": bob_public},
        mlkem_provider,
    )

    assert decrypt_bytes_multi(package, "alice", alice_private, mlkem_provider) == b"shared real ML-KEM document"
    assert decrypt_bytes_multi(package, "bob", bob_private, mlkem_provider) == b"shared real ML-KEM document"


def test_real_key_manager_and_vault_flow(mlkem_provider: OqsMlKemProvider, tmp_path: Path) -> None:
    source = tmp_path / "real-secret.txt"
    _ = source.write_bytes(b"real ML-KEM vault content")
    key_path = tmp_path / "keys" / "recipient.qvk"
    vault = Vault(tmp_path / "vault")
    key_manager = KeyManager(mlkem_provider)
    created = key_manager.create_and_save(key_path, "correct passphrase", "recipient-1")

    item = vault.store_file(source, created.public_key, mlkem_provider, key_id=created.key_id)
    unlocked = key_manager.load(key_path, "correct passphrase")
    recovered = vault.retrieve_file(item.package_id, tmp_path / "output", unlocked.private_key, mlkem_provider)

    assert recovered.read_bytes() == source.read_bytes()
