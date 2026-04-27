#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."

echo "Generating simulated security logs..."
python -m simulate.log_generator
echo "Done. Logs written to data/raw/"
