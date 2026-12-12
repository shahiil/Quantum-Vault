# Contributing to QuantumVault

Review the [source terms](LICENSE.txt) first. Use a fork and a short-lived branch based on main. Submit only changes you have permission to contribute. Keep pull requests focused and describe what you tested.

## Run the project

Follow the [Windows setup](desktop/README.md#rebuild) for the full app. For backend tests alone, use Python 3.11 from the repository root.

```powershell
python -m venv .venv
.venv/Scripts/python -m pip install -e ".[test]"
.venv/Scripts/python -m pytest -q
node --test desktop/update.test.cjs
```

Native ML-KEM tests require [liboqs](docs/native-pqc-setup.md), the pqc extra and RUN_LIVE_PQC set to 1. For interface changes run npm test from desktop after building the worker. Include screenshots using synthetic data and check both themes.

## Keep data out of Git

Use a disposable profile. Never submit vault files, signing keys, environment files, installer binaries, generated update configuration or personal paths. For security issues, avoid posting private data or detailed reproduction steps in public issues. Contact the maintainer privately first.
