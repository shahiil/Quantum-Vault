# Shipping QuantumVault for Windows

Open QuantumVault from Start. Use **Check for updates** from the login screen or Settings. **Update & restart** signs you out, installs the new version in place and reopens the app. Back up important vaults before upgrading. The installer can also be opened directly. On a current per-user installation it opens the app.

## Build a local release

From the desktop directory on the build PC, run `npm run release`. This rebuilds and tests the Python engine, runs the updater tests, increments the patch version and packages the app. If packaging fails after the version bump, retry with `npm run package`. For a specific higher version, run `./engine.ps1`, then `npm version 0.6.0 --no-git-tag-version` (using your chosen version), then `npm run package`.

The output folder always uses QuantumVault-Setup.exe, latest.json and SHA256SUMS.txt. Keep them together. After building, use Check for updates on this PC. No upload takes place. The local source pointer is %LOCALAPPDATA%\QuantumVaultPublisher\source.txt. It takes priority over the online address. Another PC with this private build has no source unless you set that same text file to the absolute directory of a trusted copy of the output folder.

Back up %LOCALAPPDATA%\QuantumVaultPublisher\release.pem privately in encrypted storage. This is the Ed25519 signing key. Anyone who obtains it can sign releases. Never upload or commit it. Preserve update-config.json with its matching public key. A new key would require existing users to install a new trusted build manually. The release signature covers the Windows target, version, byte count and SHA-256 digest. Windows Authenticode signing is separate and is not configured.

## Enable public updates later

1. After distribution approval, choose a stable public HTTPS directory under your control. Set feed in update-config.json to this URL including the trailing slash before building the first public installer. Keep the same key and URL in future builds.
2. Run `npm run release`. Test in a separate Windows profile without the local pointer. Upload QuantumVault-Setup.exe and SHA256SUMS.txt to the directory, then upload latest.json last. Serve these exact names directly without redirects or sign-in, with cache revalidation. Keep your own private recovery copy of each known-good release.
3. For itch.io website downloads, upload the same setup file to the project and replace it on subsequent releases. Test with two successive versions on a clean PC. The installed app uses your HTTPS feed independently of itch.io. It requests the full installer when the user accepts an update. No vault contents or credentials are required for this request.
4. For future releases repeat steps 2 and 3. If a bad version ships, publish a corrected build with a higher version. A private build without a feed address cannot discover a new site on its own.

The current build has no public URL. No hosting, marketplace project or upload is created by these commands.

