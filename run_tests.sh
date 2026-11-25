#!/usr/bin/env bash
# Runs every test suite and keeps the full output in results/test_output.txt
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p results
{
  echo "Run at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "Python: $(python3 --version 2>&1); cryptography: $(python3 -c 'import cryptography;print(cryptography.__version__)')"
  echo
  python3 -m unittest -v tests.test_rfc9474_vectors tests.test_protocol tests.test_privacy_boundary 2>&1
} | tee results/test_output.txt
