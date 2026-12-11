#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

mkdir -p artifacts

python3 -m compileall -q lustre_ldlm_replay_validator tests validate.py run_validator.py
python3 -m unittest discover -s tests
python3 -m lustre_ldlm_replay_validator acceptance --strict \
  --output artifacts/lustre-ldlm-replay-report.json
