#!/usr/bin/env python3
"""Build and measure standalone ML-DSA-87 QC verification batches."""

import argparse
import csv
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys


SCENARIOS = {
    "single_signature": 1,
    "qc_15": 15,
    "qc_21": 21,
    "dual_qc_15": 30,
    "dual_qc_21": 42,
}
MODES = ("cached_parsed_key", "parse_each_verify")
SIGNATURE_BYTES = 4627


def utc_now():
    return datetime.now(timezone.utc).isoformat()


def sha256(path):
    digest = hashlib.sha256()
    with path.open("rb") as source:
        for block in iter(lambda: source.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def write_json(path, value):
    path.write_text(json.dumps(value, indent=2) + "\n")


def capture(command, cwd=None):
    result = subprocess.run(command, cwd=cwd, capture_output=True, text=True, timeout=30)
    return {"command": command, "exit_code": result.returncode,
            "stdout": result.stdout.strip(), "stderr": result.stderr.strip()}


def git_state(path):
    commit = capture(["git", "rev-parse", "HEAD"], path)
    status = capture(["git", "status", "--porcelain"], path)
    branch = capture(["git", "branch", "--show-current"], path)
    if commit["exit_code"] or status["exit_code"] or branch["exit_code"]:
        raise RuntimeError(f"Cannot record repository state: {path}")
    return {"path": str(path), "commit": commit["stdout"], "branch": branch["stdout"],
            "clean": not status["stdout"], "status": status["stdout"]}


def environment(cpu):
    details = {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "python": platform.python_version(),
        "allowed_cpus": sorted(os.sched_getaffinity(0)),
        "benchmark_cpu": cpu,
        "load_average": list(os.getloadavg()),
        "lscpu": capture(["lscpu"]),
        "virtualization": capture(["systemd-detect-virt"]),
    }
    for name in ("/proc/device-tree/model", "/sys/class/dmi/id/product_name",
                 f"/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor"):
        path = Path(name)
        if path.exists():
            details[name] = path.read_text().replace("\0", "").strip()
    memory = Path("/proc/meminfo")
    if memory.exists():
        details["memory"] = {
            line.split(":", 1)[0]: line.split(":", 1)[1].strip()
            for line in memory.read_text().splitlines()
            if line.startswith(("MemTotal:", "MemAvailable:", "SwapTotal:"))
        }
    return details


def compiler_from_cache(build):
    cache = build / "CMakeCache.txt"
    if cache.exists():
        for line in cache.read_text().splitlines():
            if line.startswith("CMAKE_CXX_COMPILER:"):
                return line.split("=", 1)[1]
    return "c++"


def distribution(values):
    ordered = sorted(values)

    def percentile(fraction):
        return ordered[max(0, math.ceil(fraction * len(ordered)) - 1)] / 1_000_000

    return {
        "n": len(ordered),
        "mean": statistics.fmean(ordered) / 1_000_000,
        "min": ordered[0] / 1_000_000,
        "p50": percentile(0.50),
        "p95": percentile(0.95),
        "p99": percentile(0.99),
        "max": ordered[-1] / 1_000_000,
    }


def summarize(samples_path, samples_per_trial, trials):
    expected_columns = ["trial", "mode", "scenario", "signatures", "wall_ns", "cpu_ns"]
    groups = {(mode, scenario): [] for mode in MODES for scenario in SCENARIOS}
    trial_ids = set()
    with samples_path.open(newline="") as source:
        reader = csv.DictReader(source)
        if reader.fieldnames != expected_columns:
            raise ValueError(f"Unexpected sample columns: {reader.fieldnames}")
        for row in reader:
            group = (row["mode"], row["scenario"])
            if group not in groups or int(row["signatures"]) != SCENARIOS[row["scenario"]]:
                raise ValueError(f"Unexpected benchmark scenario: {row}")
            trial = int(row["trial"])
            wall = int(row["wall_ns"])
            cpu = int(row["cpu_ns"])
            if wall <= 0 or cpu <= 0 or not math.isfinite(wall) or not math.isfinite(cpu):
                raise ValueError(f"Invalid timing sample: {row}")
            trial_ids.add(trial)
            groups[group].append((trial, wall, cpu))
    if trial_ids not in (set(range(trials)), set(range(1, trials + 1))):
        raise ValueError(f"Unexpected trial identifiers: {sorted(trial_ids)}")

    def describe(rows):
        wall = distribution([row[1] for row in rows])
        cpu = distribution([row[2] for row in rows])
        return {"wall_ms": wall, "cpu_ms": cpu,
                "p99_pct_500ms": wall["p99"] / 500 * 100}

    summary = {
        "quantile_method": "nearest rank: sorted[ceil(p * n) - 1]",
        "timing_unit": "milliseconds",
        "window_ms": 500,
        "samples_per_trial": samples_per_trial,
        "trials": trials,
        "sample_count": sum(len(rows) for rows in groups.values()),
        "groups": [],
    }
    expected_total = len(MODES) * len(SCENARIOS) * samples_per_trial * trials
    if summary["sample_count"] != expected_total:
        raise ValueError(f"Expected {expected_total} samples, got {summary['sample_count']}")
    for (mode, scenario), rows in groups.items():
        if len(rows) != samples_per_trial * trials:
            raise ValueError(f"Incorrect group sample count: {mode}/{scenario}")
        per_trial = []
        for trial in sorted(trial_ids):
            selected = [row for row in rows if row[0] == trial]
            if len(selected) != samples_per_trial:
                raise ValueError(f"Incorrect trial sample count: {mode}/{scenario}/{trial}")
            per_trial.append({"trial": trial, **describe(selected)})
        summary["groups"].append({
            "mode": mode,
            "scenario": scenario,
            "signatures": SCENARIOS[scenario],
            "raw_signature_bytes": SCENARIOS[scenario] * SIGNATURE_BYTES,
            "merged": describe(rows),
            "per_trial": per_trial,
        })
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    workspace = Path(os.environ.get("ANTELOPE_REPOS_ROOT", Path(__file__).resolve().parents[2]))
    parser.add_argument("--spring-source", type=Path, default=os.environ.get("SPRING_SOURCE", workspace / "spring"))
    parser.add_argument("--spring-build", type=Path, default=os.environ.get("SPRING_BUILD"))
    parser.add_argument("--samples", type=int, default=1000)
    parser.add_argument("--trials", type=int, default=3)
    parser.add_argument("--warmup", type=int, default=100)
    parser.add_argument("--cpu", type=int)
    args = parser.parse_args()
    if min(args.samples, args.trials, args.warmup) <= 0:
        parser.error("samples, trials, and warmup must be positive")
    allowed = sorted(os.sched_getaffinity(0))
    cpu = args.cpu if args.cpu is not None else allowed[-1]
    if cpu not in allowed:
        parser.error(f"CPU {cpu} is not allowed; allowed CPUs: {allowed}")

    root = Path(__file__).resolve().parent
    os.umask(0o077)
    spring = args.spring_source.expanduser().resolve()
    spring_build = (args.spring_build or spring / "build").expanduser().resolve()
    boringssl = spring / "libraries/libfc/libraries/boringssl/bssl"
    crypto_build = spring_build / "libraries/libfc/libraries/boringssl/bssl"
    library = crypto_build / "libbscrypto.a"
    source = root / "qc_verify_benchmark.cpp"
    build = root / "build"
    build.mkdir(exist_ok=True)
    run = root / "runs" / datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    run.mkdir(parents=True)
    binary = build / "qc_verify_benchmark"
    compiler = compiler_from_cache(spring_build)
    command = [compiler, "-O3", "-DNDEBUG", "-std=c++17", "-Wall", "-Wextra",
               "-I", str(boringssl / "include"), str(source), str(library),
               "-pthread", "-ldl", "-o", str(binary)]
    benchmark_command = [str(binary), str(run), str(args.samples), str(args.trials), str(args.warmup)]
    flags = {}
    for target in ("crypto", "fipsmodule"):
        path = crypto_build / f"CMakeFiles/{target}.dir/flags.make"
        if path.exists():
            flags[str(path)] = path.read_text()
    manifest = {
        "status": "started",
        "started_at": utc_now(),
        "run_directory": str(run),
        "compile_command": command,
        "benchmark_command": benchmark_command,
        "benchmark_affinity": [cpu],
        "source_sha256": {str(path): sha256(path) for path in (source, Path(__file__).resolve())},
        "library_sha256": {str(library): sha256(library)},
        "spring": git_state(spring),
        "boringssl": git_state(boringssl),
        "boringssl_build_flags": flags,
        "compiler": capture([compiler, "--version"]),
        "environment_before": environment(cpu),
    }
    manifest_path = run / "manifest.json"
    write_json(manifest_path, manifest)
    print(f"Run directory: {run}", flush=True)
    try:
        with (run / "build.log").open("w") as log:
            subprocess.run(command, stdout=log, stderr=subprocess.STDOUT, check=True)
        manifest["binary_sha256"] = sha256(binary)
        write_json(manifest_path, manifest)
        with (run / "benchmark.log").open("w") as log:
            completed = subprocess.run(benchmark_command, stdout=log, stderr=subprocess.STDOUT,
                                       preexec_fn=lambda: os.sched_setaffinity(0, {cpu}))
        manifest["benchmark_exit_code"] = completed.returncode
        if completed.returncode:
            raise RuntimeError(f"Benchmark failed; see {run / 'benchmark.log'}")
        metadata_path = run / "metadata.json"
        manifest["benchmark_metadata"] = json.loads(metadata_path.read_text())
        summary = summarize(run / "samples.csv", args.samples, args.trials)
        write_json(run / "summary.json", summary)
        manifest["artifacts_sha256"] = {
            name: sha256(run / name)
            for name in ("samples.csv", "metadata.json", "fixtures.bin", "summary.json",
                         "build.log", "benchmark.log")
        }
        manifest["status"] = "passed"
        print("mode | scenario | signatures | n | p50 ms | p95 ms | p99 ms | max ms | p99 / 500 ms")
        for group in summary["groups"]:
            stats = group["merged"]["wall_ms"]
            percentage = group["merged"]["p99_pct_500ms"]
            print(f"{group['mode']} | {group['scenario']} | {group['signatures']} | {stats['n']} | "
                  f"{stats['p50']:.4f} | {stats['p95']:.4f} | {stats['p99']:.4f} | "
                  f"{stats['max']:.4f} | {percentage:.3f}%")
    except Exception as error:
        manifest["status"] = "failed"
        manifest["error"] = str(error)
        raise
    finally:
        manifest["finished_at"] = utc_now()
        manifest["environment_after"] = environment(cpu)
        write_json(manifest_path, manifest)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        print(f"ERROR: {error}", file=sys.stderr)
        sys.exit(1)
