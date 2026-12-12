# QuantumVault desktop for Windows x64

Run out/QuantumVault-Setup.exe for a per-user installation. Close any old version first. Account checks run locally with no server or first-run download. The app bundles Electron, the Python engine, ML-KEM-768 support, icons and fonts.

## Desktop preview

See LICENSE.txt, GUIDE.txt and UPDATES.md. The top-left speaker toggles local audio cues. A startup trace and rotating rings indicate work in progress. The rings are indeterminate.

The app now verifies the account password for deletion and records a recipient fingerprint locally when a public key is first seen. A changed key is flagged as invalid. This cannot detect a replacement that predates enrollment or someone changing both the vault and the profile database. Back up trusted keys separately.

## Accounts and upgrades

Close the old version and open QuantumVault. Select **Sign up**. The first account in your Windows profile inherits the existing default vault and selected storage path. Set it up yourself before allowing anyone else to register. Later accounts start with separate vaults. The app does not move existing files.

Use a username of 3�24 letters, numbers, underscores or dashes. Choose a password of 12�256 characters. There is no email reset. The local worker checks a salted scrypt password verifier before opening a vault. It pauses login for a minute after five incorrect passwords. Store your password separately from your key passphrases.

Click your username to change your password or automatic lock setting. Use the top bar to sign out or switch themes. The theme is saved per account. Automatic lock defaults to five minutes of inactivity. A Windows lock event also signs you out. Running operations can complete before sign-out finishes.

Use **Vault Tools** for streaming and multi-recipient imports, detailed integrity checks and an isolated self-test that creates a temporary key and compares a recovered sample to the original. Open the actions menu on any file to review its ID, recipients and sizes.

## First use

1. Choose **Generate new key** and enter a memorable, unique key name and a passphrase of at least 12 characters. Save the passphrase separately. There is no reset.
2. In **Keys & Access**, select the key and choose **Backup key**. Save the encrypted .qvk file outside the vault. A backup indicator records a successful export. It cannot tell whether that copy still exists.
3. Choose **Import file**, drop a file or browse for it, select the key and choose **Encrypt & store**. The original stays in place. Test retrieval before relying on the copy.
4. In **Vault Files**, click the filename or eye and enter the key passphrase for read-only preview (up to 32 MiB). Use **Retrieve file** in the viewer or three-dot menu to save a plaintext copy. Existing output files are never intentionally replaced. The retrieved file is plaintext.
5. Run **Security Center → Run security check** to inspect package structure, database consistency, key presence, local audit chain and the native ML-KEM round trip. Content authentication happens on retrieval.

## Storage and recovery

Find the current path under Settings → Storage path. The default is %APPDATA%\QuantumVault\LocalVault\Vault. Switching paths opens another vault or initializes an empty directory. It leaves the previous folder in place. To move or back up a whole vault, close the app, copy the entire directory including metadata.sqlite3, packages, keys, and audit.jsonl, then open the copied directory in Settings. A key backup alone contains no files. Use Restore key with its passphrase if the corresponding .qvk is missing.

Key rotation retires an old key for new imports. The optional migration checkbox re-encrypts existing files only for a vault of standard packages under that one key. Keep retired keys for old files and backups. Multi-recipient imports use up to 32 local keys. At the 100 MiB boundary the app uses single-recipient streaming to allow for authentication overhead. Choose Chunked for smaller files to limit memory use.

## Limits

This is an unsigned prototype. The vault protects file content. Filenames, sizes, key IDs, event history and public keys are readable locally. Anyone with write access to the vault folder can modify metadata or delete packages. The local audit chain has no external trust anchor. Local accounts control access through this app. Anyone with direct filesystem access or an older version can bypass the login screen. Use separate Windows accounts for separate OS permissions. Keep independent backups and use a trusted computer. See ../SECURITY.md for the project threat model.

## Rebuild

Use Windows x64, PowerShell 7, Python 3.11, Node 22 and the native build from ../docs/native-pqc-setup.md. Close running development instances before rebuilding. Run from desktop.

```powershell
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt
npm ci
node node_modules/electron/install.js
node assets.mjs
node release.cjs --prepare
./notices.ps1 -Source 'C:\path\to\liboqs-source'
./engine.ps1
npm start
```

The renderer is sandboxed. A preload bridge exposes file selection and a serialized request channel to the local worker. The build replaces automatic liboqs installation in a build-only copy of the binding with a direct bundled DLL load. No Python packages are installed on the recipient computer.

```powershell
$env:RUN_LIVE_PQC='1'
.venv/Scripts/python -m pytest -q ../tests 
npm test
$env:ELECTRON_BUILDER_COMPRESSION_LEVEL='1'
npm run package

.venv/Scripts/python verify_release.py build/distribution/win-unpacked/resources/worker/worker.exe
```

The installer is built in build/distribution. The release disables Node inspection, so run the UI tests against the development shell. The UI test uses a temporary profile, substitutes the Windows file picker result with a random fixture, and writes screenshots under reports. The release check launches the packaged worker twice with a minimal PATH, compares the decrypted outputs and checks the diagnostic results.

See [UPDATES.md](UPDATES.md) for subsequent releases and signing key backup.


