#!/usr/bin/env bash
set -euo pipefail

here="$(cd "$(dirname "$0")" && pwd -P)"
root="${1:-${ANTELOPE_REPOS_ROOT:-$here/../../..}}"
cdt="${CDT_ROOT:-${CDT_SOURCE:-$root/cdt}/build}"
if [[ ! -x "$cdt/bin/cdt-cpp" ]]; then
    echo "Missing $cdt/bin/cdt-cpp. Set CDT_ROOT to a CDT build or install prefix." >&2
    exit 1
fi
cdt="$(cd "$cdt" && pwd -P)"
cd "$here"
"$cdt/bin/cdt-cpp" -abigen -contract hello -std=c++2a \
    -I "$cdt/include/eosiolib/contracts" \
    -I "$cdt/include/eosiolib/core" \
    -I "$cdt/include/eosiolib/capi" \
    -o hello.wasm hello.cpp
