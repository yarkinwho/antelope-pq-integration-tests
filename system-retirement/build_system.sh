#!/bin/bash
# Rebuild only eosio.system from the immutable v3.10.0 source archive with the local PQ CDT.
set -euo pipefail
if [[ $# != 3 ]]; then
    echo "Usage: $0 <verified source archive> <CDT build directory> <empty work directory>" >&2
    exit 2
fi
archive=$(realpath "$1")
cdt=$(realpath "$2")
out=$(realpath -m "$3")
cmake_bin=${CMAKE:-cmake}
printf '%s  %s\n' 33490c83973cf3ebf066d94e22bc0ef84597b008a61ef60fa2d371dfc5a8895c "$archive" | sha256sum --check -
mkdir -p "$out"
mkdir "$out/official" "$out/contract-build"
tar --no-same-owner -xzf "$archive" -C "$out/official" --strip-components=1
cdtcmake="$cdt/lib/cmake/cdt"
"$cmake_bin" -S "$out/official/contracts" -B "$out/contract-build" \
  -DCMAKE_BUILD_TYPE=Release -DCMAKE_TOOLCHAIN_FILE="$cdtcmake/CDTWasmToolchain.cmake" \
  -DCDT_ROOT="$cdt" -Dcdt_DIR="$cdtcmake" -DSYSTEM_ENABLE_CDT_VERSION_CHECK=ON
"$cmake_bin" --build "$out/contract-build" --target eosio.system --parallel 1
sha256sum "$out/contract-build/eosio.system/eosio.system."{wasm,abi}
