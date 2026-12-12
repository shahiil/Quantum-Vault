from quantumvault import cli
from quantumvault.crypto.pqc_engine import EncapsulationResult


class FakeKem:
    algorithm = "ML-KEM-768"

    def generate_keys(self) -> tuple[bytes, bytes]:
        return b"public-key", b"private-key"

    def encapsulate(self, public_key: bytes) -> EncapsulationResult:
        return EncapsulationResult(b"kem-ciphertext", b"test-shared-secret" * 2)

    def decapsulate(self, private_key: bytes, kem_ciphertext: bytes) -> bytes:
        if private_key != b"private-key" or kem_ciphertext != b"kem-ciphertext":
            raise ValueError("Unexpected test key material")
        return b"test-shared-secret" * 2


def test_demo_command_runs_full_workflow_and_reports_results(monkeypatch, capsys):
    monkeypatch.setattr(cli, "OqsMlKemProvider", FakeKem)

    assert cli.main(["demo"]) == 0

    output = capsys.readouterr().out
    assert "Provider: ML-KEM-768" in output
    assert "Temporary protected key creation: PASS" in output
    assert "Encrypted and stored: quantumvault-demo.txt" in output
    assert "Retrieved and authenticated: PASS" in output
    assert "Vault integrity: PASS (1 package(s))" in output
    assert "Audit chain: PASS" in output
    assert "Temporary demo files are removed" in output
