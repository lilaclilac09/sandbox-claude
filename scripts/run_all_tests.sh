#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> 1/5 Unit tests"
python3 -m unittest tests/test_unit.py -v

echo "==> 2/5 Layer contract & model-swap tests"
python3 -m unittest tests/test_contracts.py -v

echo "==> 3/5 Sandbox escape-attempt negative tests"
python3 -m unittest tests/test_sandbox_escape.py -v

echo "==> 4/5 Resilience soak, 24-agent semaphore & crash recovery tests"
python3 -m unittest tests/test_resilience_soak.py -v

echo "==> 5/5 E2E acceptance & offline RSI loop tests"
python3 -m unittest tests/test_e2e_acceptance_and_rsi.py -v

echo "==> All test environments GREEN"
