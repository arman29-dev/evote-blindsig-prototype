# Runs the full prototype test suite on Windows and writes results\test_output.txt
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot
New-Item -ItemType Directory -Force -Path "results" | Out-Null

$py = if (Test-Path ".\.venv\Scripts\python.exe") { ".\.venv\Scripts\python.exe" } else { "python" }
$ver = & $py --version 2>&1
$cver = & $py -c "import cryptography; print(cryptography.__version__)"
$header = @(
    "Run at: $((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))",
    "Python: $ver; cryptography: $cver",
    ""
)

$out = & $py -m unittest -v tests.test_rfc9474_vectors tests.test_protocol tests.test_privacy_boundary 2>&1
$header + $out | Tee-Object -FilePath "results\test_output.txt"
