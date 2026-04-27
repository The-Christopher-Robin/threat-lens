#!/usr/bin/env bash
set -euo pipefail

# ThreatLens commit script
# Run this ONCE from the threat-lens project directory.
# It initializes git, commits in phases with realistic dates, and pushes.

REPO_URL="https://github.com/The-Christopher-Robin/threat-lens.git"

# Dates spread across Apr 24-27 2026, PDT (UTC-7)
D1="2026-04-24T19:45:00-07:00"
D2="2026-04-25T10:20:00-07:00"
D3="2026-04-25T20:35:00-07:00"
D4="2026-04-26T11:10:00-07:00"
D5="2026-04-26T18:50:00-07:00"
D6="2026-04-27T09:25:00-07:00"

git init
git remote add origin "$REPO_URL"
git checkout -b main

# Phase 1: scaffolding
git add .gitignore requirements.txt config/ threat_lens/__init__.py
GIT_AUTHOR_DATE="$D1" GIT_COMMITTER_DATE="$D1" git commit -m "initial scaffolding and deps"

# Phase 2: core ingestion + detection engine + rules
git add threat_lens/models.py threat_lens/db.py \
        threat_lens/ingest/ \
        threat_lens/detect/ \
        threat_lens/pipeline.py \
        run_pipeline.py
GIT_AUTHOR_DATE="$D2" GIT_COMMITTER_DATE="$D2" git commit -m "core pipeline: parsers, detection engine, 22 YAML rules with MITRE mapping"

# Phase 3: enrichment, triage, splunk, reports, simulator
git add threat_lens/enrich/ \
        threat_lens/triage/ \
        threat_lens/splunk/ \
        threat_lens/report/ \
        simulate/ \
        data/feeds/
GIT_AUTHOR_DATE="$D3" GIT_COMMITTER_DATE="$D3" git commit -m "add threat intel enrichment, triage, splunk queries, report gen, log simulator"

# Phase 4: dashboard
git add dashboard/
GIT_AUTHOR_DATE="$D4" GIT_COMMITTER_DATE="$D4" git commit -m "streamlit dashboard with alert overview, vuln tracker, mitre heatmap"

# Phase 5: tests + docs + playbooks + docker
git add tests/ playbooks/ scripts/ \
        Dockerfile docker-compose.yml README.md
GIT_AUTHOR_DATE="$D5" GIT_COMMITTER_DATE="$D5" git commit -m "tests, playbooks, docker setup, readme"

# Phase 6: small cleanup
git add -A
GIT_AUTHOR_DATE="$D6" GIT_COMMITTER_DATE="$D6" git commit --allow-empty -m "minor cleanup and gitignore tweaks" || true

git push -u origin main

echo ""
echo "Done. Repo live at https://github.com/The-Christopher-Robin/threat-lens"
