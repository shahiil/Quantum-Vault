# QuantumVault

**Windows x64 · Desktop preview 0.5.0 · Local storage**

[**Download QuantumVault for Windows x64**](https://github.com/shahiil/Quantum-Vault/releases/latest/download/QuantumVault-Setup.exe) · [Release notes and checksums](https://github.com/shahiil/Quantum-Vault/releases) · [Contribute](CONTRIBUTING.md)

Encrypt a document, preview it inside the vault, and recover a copy when you need it. QuantumVault runs locally without a cloud account. The original file stays where you left it.

![QuantumVault dashboard showing vault status, key counts and quick actions](screenshots/overview.png)

## From file to vault

1. **Create a local account.** In Keys & Access, generate a key. Save its encrypted backup separately and keep the passphrase safe.
2. **Import a test file.** Choose the recipient key and select Encrypt & Store. Large files can be encrypted in chunks.
3. **Preview or retrieve.** Open a supported file inside the app or decrypt a copy to a folder you choose. Compare it with the original before relying on the vault.

| Import and encrypt | Check vault integrity |
| --- | --- |
| [![Import dialog with file selection and recipient key](screenshots/import.png)](screenshots/import.png) | [![Security Center reporting seven checks on a test vault](screenshots/security.png)](screenshots/security.png) |

## What stays private

File contents are encrypted with AES-256-GCM. QuantumVault uses ML-KEM-768 for key encapsulation and HKDF-SHA-256 for key derivation. The Security Center checks the local audit chain, package structure and key availability. Retrieval verifies file contents.

Filenames, sizes, key identifiers and event history remain readable on the device. A login password cannot replace a lost key. Keep a separate backup of the entire vault and your keys. This preview has not been independently audited. Use sample data for evaluation.

## Install and verify

Download the Windows installer above. This preview has no Windows publisher certificate. Before running it, compare the SHA-256 printed by PowerShell with the checksum on the release page. Stop if they differ.

```powershell
Get-FileHash .\QuantumVault-Setup.exe -Algorithm SHA256
```

After installation, open QuantumVault from Start. Python and Node.js are bundled or unnecessary for end users. Version 0.5.0 has no public in-app update feed. Check [Releases](https://github.com/shahiil/Quantum-Vault/releases) for new downloads. Screenshots show a temporary account with sample files.

## Help improve QuantumVault

[Report a bug or suggest a feature](https://github.com/shahiil/Quantum-Vault/issues/new) or follow the [contribution guide](CONTRIBUTING.md) to build locally and submit a pull request. Please keep personal files, credentials and vault data out of reports.

The [desktop app](desktop/) uses Electron and a [Python worker](src/quantumvault/). Read the [build guide](desktop/README.md) and [security notes](SECURITY.md) before testing.

## Credits and license

Desktop application by [Shahiil](https://github.com/shahiil), built on the QuantumVault group internship project. See the [license](LICENSE.txt) for terms covering original contributions. Third-party rights remain with their respective owners.

