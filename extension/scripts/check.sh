#!/bin/sh
# Runs the extension's checks (typecheck, lint, tests); installs its
# dependencies first when package-lock.json changed since the last install.
set -eu
cd "$(dirname "$0")/.."
if [ ! -f node_modules/.package-lock.json ] || [ package-lock.json -nt node_modules/.package-lock.json ]; then
    npm ci --ignore-scripts --no-audit --no-fund --loglevel=error
fi
npm run --silent check
