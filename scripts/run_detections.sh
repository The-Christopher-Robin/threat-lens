#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

if [ ! -d "data/raw" ] || [ -z "$(ls data/raw/ 2>/dev/null)" ]; then
    echo "No raw logs found, generating..."
    python -m simulate.log_generator
fi

echo "Running detection pipeline..."
python -m threat_lens.pipeline
echo "Done. Check data/reports/ for incident reports."
