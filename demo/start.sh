#!/usr/bin/env bash
# A fresh local chain is created on every start. Stop it with Ctrl-C.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd -P)"

if command -v systemd-run >/dev/null && systemctl --user show-environment >/dev/null 2>&1; then
    exec systemd-run --user --scope --quiet -p MemoryHigh=5G -p MemoryMax=6G -p MemorySwapMax=512M \
        python3 -B "$here/server.py" "$@"
fi
exec python3 -B "$here/server.py" "$@"
