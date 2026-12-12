# Native ML-KEM Setup

QuantumVault uses `liboqs-python==0.16.0.2` as the proposed ML-KEM-768 adapter. The Python binding does not include the native `liboqs` library, so Windows also requires a native build toolchain.

## Windows prerequisites

Install the following using trusted official sources:

1. Visual Studio Build Tools with **Desktop development with C++** selected.
2. CMake, with the option to add it to the system `PATH`.
3. Git, available in the terminal `PATH`.
4. Python 3.11 or newer.

Open a new terminal after installation and verify:

```text
python --version
cmake --version
git --version
cl
```

`cl` should be run from a Visual Studio Developer Command Prompt, or from a terminal where the Visual Studio C++ environment has been loaded.

## Build and install liboqs

From a Developer Command Prompt:

```text
git clone --depth=1 https://github.com/open-quantum-safe/liboqs.git
cmake -S liboqs -B liboqs/build -DBUILD_SHARED_LIBS=ON -DCMAKE_WINDOWS_EXPORT_ALL_SYMBOLS=TRUE
cmake --build liboqs/build --config Release --parallel
cmake --install liboqs/build --config Release
```

Install the Python binding in the project environment:

```text
python -m pip install -e ".[test,pqc]"
```

The existing development install is under `%USERPROFILE%\_oqs-install`. The `liboqs-python` binding uses `OQS_INSTALL_PATH` to locate the install root, and Windows also needs the `bin` directory on `PATH` to resolve the DLL and its dependencies.

For a temporary PowerShell setup (current terminal only), run:

```powershell
$oqsRoot = Join-Path $env:USERPROFILE "_oqs-install"
$env:OQS_INSTALL_PATH = $oqsRoot
$env:PATH = "$oqsRoot\bin;$env:PATH"
```

For a permanent per-user setting (no administrator rights required), run this once, then close and reopen PowerShell/VS Code:

```powershell
$oqsRoot = Join-Path $env:USERPROFILE "_oqs-install"
$oqsBin = Join-Path $oqsRoot "bin"
if (-not (Test-Path (Join-Path $oqsBin "liboqs.dll"))) {
    throw "liboqs.dll was not found in $oqsBin"
}
[Environment]::SetEnvironmentVariable("OQS_INSTALL_PATH", $oqsRoot, "User")
$userPath = [Environment]::GetEnvironmentVariable("Path", "User")
$pathEntries = @($userPath -split ';' | Where-Object { $_ })
if ($pathEntries -notcontains $oqsBin) {
    $pathEntries += $oqsBin
    [Environment]::SetEnvironmentVariable("Path", ($pathEntries -join ';'), "User")
}
```

Then verify in the new terminal:

```powershell
Test-Path "$env:OQS_INSTALL_PATH\bin\liboqs.dll"
python -c "from quantumvault.crypto.pqc_engine import OqsMlKemProvider; print(OqsMlKemProvider().algorithm)"
```

The second command should print `ML-KEM-768`. The development machine used for this project already has the DLL at `%USERPROFILE%\_oqs-install\bin`, so a native rebuild is not needed there.

## Verify ML-KEM

Run the live integration tests from PowerShell after configuring `PATH` as above:

```powershell
$env:RUN_LIVE_PQC = "1"
python -m pytest -q
```

The live suite checks both the ML-KEM primitive and the complete ML-KEM + HKDF + AES-GCM hybrid encryption round trip.

A successful test must verify:

- ML-KEM-768 public key length: 1184 bytes.
- ML-KEM-768 private key length: 2400 bytes.
- ML-KEM-768 ciphertext length: 1088 bytes.
- Shared secret length: 32 bytes.
- Encapsulation and decapsulation produce the same shared secret.

If the native backend is unavailable, the test skips with a clear dependency message. A skipped test is not evidence that ML-KEM works.

## Current environment result

On the development machine used for this project, CMake and LLVM-MinGW were installed, `liboqs.dll` was built and installed, and the live ML-KEM and hybrid round-trip tests passed when the native DLL directory was added to `PATH`.

Do not commit generated native build directories, downloaded source trees, DLLs, private keys, or test secrets to the repository.
