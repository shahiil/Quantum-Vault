$ErrorActionPreference="Stop"
Set-Location $PSScriptRoot
$oqs=if ($env:OQS_INSTALL_PATH) {$env:OQS_INSTALL_PATH} else {"$HOME\_oqs-install"}
$env:OQS_INSTALL_PATH=$oqs
$env:PATH="$oqs\bin;$env:PATH"
# Bundle only the local loader. Upstream otherwise attempts an online native install.
New-Item -ItemType Directory -Force build/offline/oqs | Out-Null
Copy-Item .venv/Lib/site-packages/oqs/*.py build/offline/oqs
$p="build/offline/oqs/oqs.py"
$source=Get-Content -Raw $p
$start=$source.IndexOf('def _install_liboqs(')
$end=$source.IndexOf('_liboqs = _load_liboqs()')
if ($start -lt 0 -or $end -lt $start) { throw 'Unexpected binding version' }
($source.Substring(0,$start)+'def _load_liboqs():
    return ct.CDLL(str(Path(environ["OQS_INSTALL_PATH"]) / "bin" / "liboqs.dll"))

'+$source.Substring($end)) | Set-Content -Encoding utf8 $p
.venv/Scripts/python -m PyInstaller --clean -y --log-level WARN --paths ../src --exclude-module oqs --add-data "build/offline/oqs;oqs" --hidden-import ctypes.util --hidden-import platform --hidden-import tomllib --hidden-import importlib.metadata --copy-metadata liboqs-python --add-binary "$oqs\bin\liboqs.dll;bin" --name worker ../src/quantumvault/local_service.py
if ($LASTEXITCODE) { throw "Engine packaging failed" }
.venv/Scripts/python verify_release.py dist/worker/worker.exe
if ($LASTEXITCODE) { throw "Engine tests failed" }

