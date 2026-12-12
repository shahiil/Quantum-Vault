param([Parameter(Mandatory)][string]$Source)
$ErrorActionPreference="Stop"
Set-Location $PSScriptRoot
New-Item -ItemType Directory -Force licenses | Out-Null
Copy-Item "$Source/LICENSE.txt" licenses/liboqs.txt
Copy-Item ".venv/Lib/site-packages/liboqs_python-*/licenses/LICENSE.txt" licenses/liboqs-python.txt
Copy-Item ".venv/Lib/site-packages/cryptography-45*/licenses/LICENSE*" licenses/
Copy-Item ".venv/Lib/site-packages/cffi-*/licenses/LICENSE*" licenses/cffi.txt
Copy-Item ".venv/Lib/site-packages/pycparser-*/licenses/LICENSE*" licenses/pycparser.txt
Copy-Item node_modules/@fontsource/rajdhani/LICENSE licenses/rajdhani.txt
Copy-Item node_modules/lucide-static/LICENSE licenses/lucide.txt
Copy-Item node_modules/pdfjs-dist/LICENSE licenses/pdfjs.txt
Copy-Item .venv/Lib/site-packages/defusedxml-*/LICENSE licenses/defusedxml.txt
$pythonRoot=.venv/Scripts/python -c "import sys; print(sys.base_prefix)"
Copy-Item "$pythonRoot/LICENSE.txt" licenses/python.txt


