# Antelope PQ 集成测试

[English](README.md)

在本地启动真实的 Antelope 网络，测试后量子交易签名、最终性委员会选举、出块签名和交易签名算法退役。网页演示使用测试 BIOS。正式合约测试在本地部署固定版本的 v3.10.0 系统合约，执行升级，并通过 BP 投票和 `eosio.msig` 更新最终性委员会。

测试会生成一次性密钥，在本机回环地址上启动服务。请使用没有生产钱包和签名配置的开发环境。测试中只有显式执行 `prepare --fetch` 才会访问公共链 API。该命令仅读取公开数据，不发送交易。

## 准备环境

需要 Linux、Bash、Git、Python 3.10+、Node.js（已使用 24 验证）、CMake 和 Make。构建 WharfKit 还需要 Bun。临时目录所在文件系统请预留至少 21 GiB 空间。一次只运行一个测试网络。构建和实链测试分开执行，内存有限时请使用单任务编译。

要运行完整套件，四个项目均使用 `yarkin/pq-signature-retirement` 分支。各项目可放在不同目录。先按 Spring 和 CDT 各自的说明完成构建。

| 项目 | 所需内容 |
|---|---|
| [Spring](https://github.com/yarkinwho/spring) | 带测试 BIOS 的源码，以及包含 `programs/{nodeos,cleos,keosd,spring-util}/` 的对应构建目录 |
| [CDT](https://github.com/yarkinwho/cdt) | 支持 PQ 的构建或安装目录，含 `bin/cdt-cpp`、头文件和 CMake 配置 |
| [WharfKit](https://github.com/yarkinwho/wharfkit) | 已构建的 JavaScript 工作区，含 Antelope、Session 和私钥钱包插件 |
| [system-contracts](https://github.com/yarkinwho/system-contracts) | 正式选举测试或自行构建 BIOS 时需要 |

默认布局下，四个外部项目与本仓库同级，目录名分别为 `spring`、`cdt`、`wharfkit`、`system-contracts`。Spring 和 CDT 默认使用各自的 `build` 目录。本仓库可使用任意目录名。下列示例都从本仓库根目录运行。

## 配置路径

如需覆盖默认值，复制 [env.example](env.example) 到 `.env`，编辑后在每个终端中手动加载。启动脚本不会自动执行本地配置文件。

```bash
cp -n env.example .env
# 编辑 .env 后再加载。
source ./.env
```

| 变量 | 用途 |
|---|---|
| `ANTELOPE_REPOS_ROOT` | 各项目的公共父目录。单独指定的路径优先。 |
| `SPRING_SOURCE`、`SPRING_BUILD` | Spring 源码和构建目录。 |
| `CDT_SOURCE`、`CDT_ROOT` | CDT 源码和编译器目录。使用已安装的工具链时只需指定 `CDT_ROOT`。 |
| `WHARFKIT_ROOT` | WharfKit 工作区根目录。 |
| `SYSTEM_CONTRACTS_SOURCE` | 构建正式合约所用的源码目录。 |
| `SYSTEM_CONTRACTS_BUILD` | 可选的专用构建目录，内含 `contracts/`。未设置时正式选举使用本仓库的 `build/system-contracts`，演示使用 Spring 自带的测试 BIOS。 |
| `PQ_ARTIFACTS_DIR` | 已校验的合约部署文件，默认为 `system-retirement/artifacts`。 |
| `PQ_RUNS_DIR`、`TMPDIR` | 可选的测试结果和临时文件目录。建议使用较短的绝对路径，避免超出 Unix 钱包套接字路径限制。 |
| `CMAKE` | 可选的 CMake 可执行文件路径。 |

若尚未构建 WharfKit，先加载以上配置，然后执行一次以下命令。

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

## 网页演示

```bash
./run.sh build-hello
./run.sh demo
```

打开 [127.0.0.1:8787](http://127.0.0.1:8787/)，等待本地链就绪。依次演示 K1 交易、PQ 密钥注册、ML-DSA-87 交易、最终性和出块密钥切换，以及拒绝已退役的签名。浏览器不会收到私钥。按 Ctrl+C 停止。也可在另一个终端对**刚启动的链**自动执行完整流程。

```bash
python3 -B demo/verify_demo.py --drive
```

更改端口时，启动和验证命令均传入相同的 `--port`。省略 `--drive` 可检查已演示完的链。运行其他测试之前请先关闭演示。

## 正式系统合约与委员会选举

```bash
./run.sh build-system
./run.sh prepare --fetch
./run.sh finality
```

`build-system` 以单任务方式编译两版 BIOS 和支持 PQ 的系统合约。请使用专用的构建目录。如已有兼容产物，可跳过此步骤。部署新合约前，测试会在本地激活四种 PQ 最终性功能。

`prepare` 校验记录的链 ID、部署信息和 `eosio`、`eosio.token`、`eosio.msig` 的固定哈希。ABI 使用二进制格式。公共端点可能发生变化或不再提供固定版本。此时可通过 `PQ_ARTIFACTS_DIR` 指定已校验的部署文件并跳过下载，也可以按[脚本要求的格式](system-retirement/prepare_deployment.py)保存公共 RPC 响应，再执行 `./run.sh prepare --source-dir DIR`。请保留哈希校验。

测试启动四个投票出块节点和一个独立验证节点，从 BLS 依次切换到四种 PQ 算法，轮换密钥、改变当选成员，并在验证节点重放链。完成后会输出 `results.json` 的路径。将 `RESULTS_JSON` 设为该文件路径，使用同一份 WharfKit，结合记录的历史策略和摘要离线复核原始法定人数证书（QC）。

```bash
./run.sh verify-finality "$RESULTS_JSON"
```

## 其他测试

| 命令 | 覆盖内容 |
|---|---|
| `./run.sh check-b64` | 比较当前 `spring-util --b64` 和 WharfKit 对四种 PQ 算法的编码结果。 |
| `./run.sh build-pqcheck` 后运行 `./run.sh four-pq` | 使用测试 BIOS 验证交易、KeyID、合约内置函数和共识。 |
| `./run.sh build-pqcheck` 后运行 `./run.sh retirement` | 通过固定版本的正式合约退役交易签名算法。请先执行 `prepare`。 |
| `./run.sh wallet-selection` | 钱包选钥和显式离线导出已退役算法的签名。 |
| `python3 -B qc-verify-benchmark/run_benchmark.py --help` | 使用 Spring 构建的 BoringSSL 和 Linux CPU 亲和性执行基准测试。 |

`cleos/`、`wharfkit/`、`falcon-consensus/`、`dual-pq/`、`wallet-assessment/` 保留早期测试，部分预期依赖当时的分支。`./run.sh build-pqcheck dual-pq` 可构建旧版测试合约。最早的 `run_tests.py` 需要使用启用 `test_fc` 的 Spring Unix Makefiles 构建目录，并重新运行 `python3 -B build_fixture.py`。当前验收使用上面的流程。

## 发布前检查

```bash
git status --short
./run.sh check
git diff --cached --stat
```

源码允许清单排除了凭据、本地配置、二进制、链状态、日志、生成的合约、测试证据和带时间戳的归档。新增源码目录时请同步更新 [.gitignore](.gitignore)。请勿强制添加测试输出目录。[检查脚本](tools/check_release.py)扫描 Git 可见文件、暂存内容和可达历史，识别常见密钥和令牌格式、本机路径、过大文件、符号链接及已被忽略的文件。自动扫描无法识别所有敏感信息，还需人工检查改动。

可选的推送前钩子执行相同的检查。审阅后可使用 `git config --local core.hooksPath .githooks` 启用，仅影响当前仓库。请妥善保管本地测试结果。若测试中断，在分享诊断信息前先停止残留进程并清理临时密钥。

Git 会将作者和提交者邮箱写入提交历史。首次公开提交前可用 `git config user.email` 核对邮箱。如需隐藏个人邮箱，使用 `git config --local user.email "YOUR_GITHUB_NOREPLY_ADDRESS"` 在本仓库设置 GitHub 提供的隐私邮箱。
