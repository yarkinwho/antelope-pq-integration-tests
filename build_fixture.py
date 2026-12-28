#!/usr/bin/env python3
"""Build a standalone FC/BoringSSL signer using an existing Spring CMake build."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--spring-build", type=Path, default=os.environ.get("SPRING_BUILD"),
                        required=not os.environ.get("SPRING_BUILD"))
    args = parser.parse_args()
    root = Path(__file__).resolve().parent
    build = args.spring_build.expanduser().resolve()
    os.umask(0o077)
    output = root / "build"
    output.mkdir(exist_ok=True)
    flags = {}
    for line in (build / "libraries/libfc/CMakeFiles/fc.dir/flags.make").read_text().splitlines():
        if " = " in line:
            key, value = line.split(" = ", 1)
            flags[key] = shlex.split(value)
    original = shlex.split((build / "libraries/libfc/test/CMakeFiles/test_fc.dir/link.txt").read_text())
    compile_command = [original[0], *flags["CXX_DEFINES"], *flags["CXX_INCLUDES"], *flags["CXX_FLAGS"],
                       "-c", str(root / "sign_fixture.cpp"), "-o", str(output / "sign_fixture.o")]
    link_command = []
    added = False
    for item in original:
        if item.endswith(".o"):
            if not added:
                link_command.append(str(output / "sign_fixture.o"))
                added = True
        else:
            link_command.append(item)
    link_command[link_command.index("-o") + 1] = str(output / "sign_fixture")
    commands = {"cwd": str(build / "libraries/libfc/test"), "compile": compile_command, "link": link_command}
    (output / "commands.json").write_text(json.dumps(commands, indent=2) + "\n")
    with (output / "build.log").open("w") as log:
        subprocess.run(compile_command, cwd=commands["cwd"], stdout=log, stderr=subprocess.STDOUT, check=True)
        subprocess.run(link_command, cwd=commands["cwd"], stdout=log, stderr=subprocess.STDOUT, check=True)
    manifest = {"source_sha256": hashlib.sha256((root / "sign_fixture.cpp").read_bytes()).hexdigest(),
                "binary_sha256": hashlib.sha256((output / "sign_fixture").read_bytes()).hexdigest()}
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    print("Built standalone signer:", output / "sign_fixture")


if __name__ == "__main__":
    main()
