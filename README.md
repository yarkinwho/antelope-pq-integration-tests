# Antelope PQ Integration Tests

[简体中文](README.zh-CN.md)

Run a local Antelope network to exercise post-quantum transaction keys, finalizer elections, block signing, and transaction signature retirement. The web demo uses a test BIOS. The production-contract test upgrades a local deployment of the pinned v3.10.0 system contract, then uses BP voting and `eosio.msig` to change the finalizer committee.

The tests generate disposable keys and start real processes on loopback. Use a development machine with no production wallet or signing configuration. Only the explicit `prepare --fetch` command contacts public chain APIs. It reads public data and sends no transactions.

## Prerequisites

Use Linux, Bash, Git, Python 3.10+, Node.js (tested with 24), CMake and Make. Building WharfKit also requires Bun. Keep at least 21 GiB free on the filesystem used for temporary files. Run one test network at a time, separate builds from tests and use a single compiler job on memory-constrained machines.

Use the `yarkin/pq-signature-retirement` branches for the complete suite. The source repositories can live anywhere. Build Spring and CDT using their own instructions first.

| Component | Expected input |
|---|---|
| [Spring](https://github.com/yarkinwho/spring) | Source tree with the test BIOS and a matching build containing `programs/{nodeos,cleos,keosd,spring-util}/` |
| [CDT](https://github.com/yarkinwho/cdt) | PQ-enabled build or install prefix with `bin/cdt-cpp`, headers and CMake files |
| [WharfKit](https://github.com/yarkinwho/wharfkit) | Built JavaScript workspace, including Antelope, Session and the private-key wallet plugin |
| [system-contracts](https://github.com/yarkinwho/system-contracts) | Needed for formal elections or an alternative BIOS build |

For a sibling layout, name the four external directories `spring`, `cdt`, `wharfkit`, and `system-contracts`. Spring and CDT default to their respective `build` directories. This test repository can have any directory name. Run the examples from its root.

## Configure paths

For custom paths, copy [env.example](env.example) to `.env`, edit the paths, then load it explicitly in each shell. The launcher never sources local files automatically.

```bash
cp -n env.example .env
# Edit .env before continuing.
source ./.env
```

| Variable | Purpose |
|---|---|
| `ANTELOPE_REPOS_ROOT` | Parent directory for sibling repositories. Individual overrides take priority. |
| `SPRING_SOURCE`, `SPRING_BUILD` | Spring source and build directories. |
| `CDT_SOURCE`, `CDT_ROOT` | Optional CDT source and compiler prefix. Set `CDT_ROOT` directly for an installed toolkit. |
| `WHARFKIT_ROOT` | WharfKit workspace root. |
| `SYSTEM_CONTRACTS_SOURCE` | Source directory for building the formal contract. |
| `SYSTEM_CONTRACTS_BUILD` | Optional dedicated build directory containing `contracts/`. If unset, formal elections use `build/system-contracts` here and the demo uses Spring’s test BIOS. |
| `PQ_ARTIFACTS_DIR` | Verified deployment files. Defaults to `system-retirement/artifacts`. |
| `PQ_RUNS_DIR`, `TMPDIR` | Optional test output and temporary directories. Use short absolute paths for Unix wallet sockets. |
| `CMAKE` | Optional CMake executable. |

If WharfKit is not built, load the environment above and run the following once.

```bash
(
  set -e
  cd "$WHARFKIT_ROOT"
  bun install --frozen-lockfile
  for package in antelope common signing-request abicache contract session wallet-plugin-privatekey; do
    make -C "packages/$package" -j1 lib
  done
)
```

## Run the web demo

```bash
./run.sh build-hello
./run.sh demo
```

Open [127.0.0.1:8787](http://127.0.0.1:8787/) and wait for the new local chain. Walk through K1 transactions, PQ enrollment, ML-DSA-87 transactions, finality and block-key changes, and rejection of retired signatures. The browser never receives a private key. Stop with Ctrl-C. To drive a **fresh** demo automatically, run the following in a second terminal.

```bash
python3 -B demo/verify_demo.py --drive
```

Use `--port` on both commands for another port. Running `verify_demo.py` without `--drive` checks a completed demo. Stop the demo before starting any other test.

## Run formal elections

```bash
./run.sh build-system
./run.sh prepare --fetch
./run.sh finality
```

`build-system` builds the two BIOS variants and the PQ-enabled system contract with one job. Use a dedicated build directory. Skip this step if you already have compatible artifacts. The generated contract requires all four PQ finality features, which the test activates on its local chain before deployment.

`prepare` verifies the recorded chain ID, deployment and pinned hashes of `eosio`, `eosio.token` and `eosio.msig`. The ABI inputs are packed bytes. Public endpoints may change or stop serving the pinned versions. In that case supply previously verified files via `PQ_ARTIFACTS_DIR`, or run `./run.sh prepare --source-dir DIR` with saved public RPC responses in the [expected format](system-retirement/prepare_deployment.py). Skip the download when using an existing deployment. Keep the hash checks enabled.

The test starts four voting producers and a fifth validator, migrates from BLS through all four PQ algorithms, rotates a key, changes the elected membership, and replays the chain on the validator. It prints the path to `results.json`. Verify the raw quorum certificates (QCs) offline with the same WharfKit build.

```bash
./run.sh verify-finality "$RESULTS_JSON"
```

Set `RESULTS_JSON` to the printed file path. The offline check uses the historical policies and digests recorded by the live test.

## Other tests

| Command | Coverage |
|---|---|
| `./run.sh check-b64` | Compare the current `spring-util --b64` output with WharfKit for four PQ algorithms. |
| `./run.sh build-pqcheck` then `./run.sh four-pq` | Transactions, KeyIDs, contract intrinsics and consensus using the test BIOS. |
| `./run.sh build-pqcheck` then `./run.sh retirement` | Transaction algorithm retirement through the pinned formal contracts. Run `prepare` first. |
| `./run.sh wallet-selection` | Key selection and explicit offline export of retired signatures. |
| `python3 -B qc-verify-benchmark/run_benchmark.py --help` | CPU benchmark using the Spring BoringSSL build and Linux CPU affinity. |

Older harnesses remain for comparison in `cleos/`, `wharfkit/`, `falcon-consensus/`, `dual-pq/` and `wallet-assessment/`. Their expectations can depend on earlier branches. `./run.sh build-pqcheck dual-pq` builds the older contract. The initial `run_tests.py` harness needs a fresh `python3 -B build_fixture.py` against a Spring Unix Makefiles build with `test_fc` enabled. Use the scenarios above for current acceptance.

## Before publishing

```bash
git status --short
./run.sh check
git diff --cached --stat
```

The source allowlist excludes credentials, local configuration, binaries, chain state, logs, generated contracts, evidence and timestamped archives. Update [.gitignore](.gitignore) deliberately when adding source directories. Never force-add a run directory. The [scanner](tools/check_release.py) checks visible files, staged blobs and reachable commits for common secret formats, machine-specific paths, oversized files, symlinks and ignored files. Review changes manually as well. It cannot identify every possible secret.

The optional local pre-push hook runs the same check. Enable it after reviewing the hook with `git config --local core.hooksPath .githooks`. This setting applies only to the current checkout. Keep test outputs private. If a run is interrupted, stop its processes and remove leftover temporary keys before sharing any diagnostics.

Git records your author and committer email in commit history. Before the first public commit, check `git config user.email`. To keep your email private, set your GitHub-provided no-reply address with `git config --local user.email "YOUR_GITHUB_NOREPLY_ADDRESS"`.
