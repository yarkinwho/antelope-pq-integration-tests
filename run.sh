#!/usr/bin/env bash
# Source your local configuration explicitly. Never auto-execute a checkout's .env.
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd -P)"
root="${ANTELOPE_REPOS_ROOT:-$(dirname "$here")}"
export SPRING_SOURCE="${SPRING_SOURCE:-$root/spring}"
export SPRING_BUILD="${SPRING_BUILD:-$SPRING_SOURCE/build}"
export WHARFKIT_ROOT="${WHARFKIT_ROOT:-$root/wharfkit}"
export CDT_SOURCE="${CDT_SOURCE:-$root/cdt}"
export CDT_ROOT="${CDT_ROOT:-$CDT_SOURCE/build}"
export SYSTEM_CONTRACTS_SOURCE="${SYSTEM_CONTRACTS_SOURCE:-$root/system-contracts}"
contracts="${SYSTEM_CONTRACTS_BUILD:-$here/build/system-contracts}"
artifacts="${PQ_ARTIFACTS_DIR:-$here/system-retirement/artifacts}"
spring=(--source "$SPRING_SOURCE" --build "$SPRING_BUILD")
sdk=(--wharfkit "$WHARFKIT_ROOT")
bios=()
output=()
if [[ -n "${SYSTEM_CONTRACTS_BUILD:-}" ]]; then
    bios=(--contracts-build "$contracts")
fi
if [[ -n "${PQ_RUNS_DIR:-}" ]]; then
    output=(--output "$PQ_RUNS_DIR")
fi

usage() {
    cat <<'HELP'
Usage: ./run.sh <command> [arguments]
  build-pqcheck [four-pq|dual-pq]  Compile the key recovery test contract
  build-hello                       Compile the demo contract
  build-system                      Build eosio.system and both BIOS variants, one job
  prepare --fetch|--source-dir DIR  Verify pinned public deployment files
  finality                          Run elections, rotation and governance
  verify-finality RESULTS_JSON      Check the saved QCs offline
  retirement                        Run formal system contract retirement
  four-pq                           Exercise all four schemes on five nodes
  wallet-selection                  Exercise the local wallet and CLI
  check-b64                         Compare spring-util and WharfKit encodings
  demo                              Start the loopback-only web demo
  check                             Scan the Git publication set for sensitive files
See README.md for prerequisites, configuration and historical tests.
HELP
}

action="${1:-help}"
if (( $# > 0 )); then shift; fi
case "$action" in
    help|-h|--help) usage ;;
    build-pqcheck)
        suite="${1:-four-pq}"
        case "$suite" in four-pq|dual-pq) ;; *) usage >&2; exit 2 ;; esac
        cdt="$(cd "$CDT_ROOT" && pwd -P)"
        cd "$here/$suite/contract"
        exec "$cdt/bin/cdt-cpp" -abigen -contract pqcheck -std=c++2a -stack-size=57344 \
            -I "$cdt/include/eosiolib/contracts" -I "$cdt/include/eosiolib/core" \
            -I "$cdt/include/eosiolib/capi" -o pqcheck.wasm pqcheck.cpp
        ;;
    build-hello) exec bash "$here/demo/contract/build.sh" "$@" ;;
    build-system)
        cmake_bin="${CMAKE:-cmake}"
        toolchain="$CDT_ROOT/lib/cmake/cdt"
        "$cmake_bin" -S "$SYSTEM_CONTRACTS_SOURCE/contracts" -B "$contracts/contracts" \
            -DCMAKE_BUILD_TYPE=Release -DCMAKE_POLICY_VERSION_MINIMUM=3.5 \
            -DCMAKE_TOOLCHAIN_FILE="$toolchain/CDTWasmToolchain.cmake" -Dcdt_DIR="$toolchain" \
            -DSYSTEM_ENABLE_PQ_FINALITY=ON "$@"
        exec "$cmake_bin" --build "$contracts/contracts" --parallel 1 \
            --target eosio.system eosio.bios eosio.bios.pq
        ;;
    prepare) exec python3 -B "$here/system-retirement/prepare_deployment.py" --output "$artifacts" "$@" ;;
    finality)
        exec python3 -B "$here/system-finality/run_system_finality.py" "${spring[@]}" "${sdk[@]}" \
            --contracts-build "$contracts" --artifacts "$artifacts" "${output[@]}" "$@"
        ;;
    verify-finality)
        exec python3 -B "$here/system-finality/verify_finality.py" "${sdk[@]}" "$@"
        ;;
    retirement)
        exec python3 -B "$here/system-retirement/run_system_retirement.py" "${spring[@]}" "${sdk[@]}" \
            "${bios[@]}" --artifacts "$artifacts" "${output[@]}" "$@"
        ;;
    four-pq)
        exec python3 -B "$here/four-pq/run_consensus_pq.py" "${spring[@]}" "${sdk[@]}" \
            "${bios[@]}" "${output[@]}" "$@"
        ;;
    wallet-selection)
        exec python3 -B "$here/wallet-selection/wallet_selection.py" "${spring[@]}" "${output[@]}" "$@"
        ;;
    check-b64) exec node "$here/system-finality/check_b64.mjs" "$WHARFKIT_ROOT" "$SPRING_BUILD/programs/spring-util/spring-util" ;;
    demo) exec bash "$here/demo/start.sh" "$@" ;;
    check) exec python3 -B "$here/tools/check_release.py" "$@" ;;
    *) usage >&2; exit 2 ;;
esac
