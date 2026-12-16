"""Run named, bounded regressions in the isolated container. Never log peer data."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import time


MANIFEST = Path(__file__).with_name("regressions.txt")
RUST_BINARIES = {"mesh_relay", "ncmesh", "relay_node", "reconnect", "exit_after_messages"}


def read_cases(path):
    groups = {}
    aliases = {}
    seen = set()
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        fields = line.partition("#")[0].split()
        if not fields:
            continue
        location = f"{path.name}:{number}"
        if len(fields) != 4:
            raise ValueError(f"{location}: expected issue, group, binary and test name")
        issue, group, binary, name = fields
        if not re.fullmatch(r"[1-9][0-9]*", issue) or not re.fullmatch(r"[a-z][a-z0-9-]*", group) or group == "all":
            raise ValueError(f"{location}: invalid issue or group")
        if binary not in RUST_BINARIES and binary != "meshgo-tests":
            raise ValueError(f"{location}: unknown test binary {binary}")
        if (binary, name) in seen:
            raise ValueError(f"{location}: duplicate test {binary} {name}")
        seen.add((binary, name))
        key = group, issue
        for label in key:
            if aliases.setdefault(label, key) != key:
                raise ValueError(f"{location}: conflicting group or issue {label}")
        groups.setdefault(key, []).append((binary, name))
    if not groups:
        raise ValueError(f"{path.name}: empty test list")
    return groups, aliases


def select_cases(path, selection):
    groups, aliases = read_cases(path)
    if selection == "all":
        return groups
    selected = {}
    for label in selection.split(","):
        if label not in aliases:
            raise ValueError(f"unknown group or issue {label!r}, use --list to see available cases")
        key = aliases[label]
        selected[key] = groups[key]
    return selected


def cargo_artifacts():
    # Use the executables from this Cargo run, never stale files from target/.
    programs = {}
    for item in map(json.loads, sys.stdin):
        if item["reason"] != "compiler-artifact" or not item["profile"]["test"] or not item["executable"]:
            continue
        name = item["target"]["name"]
        if name in RUST_BINARIES:
            programs[name] = item["executable"]
    missing = RUST_BINARIES - programs.keys()
    if missing:
        sys.exit("Missing test binaries: " + ", ".join(sorted(missing)))
    for name, program in programs.items():
        print(name, program, sep="\t")


def run_case(binary, name):
    if binary == "meshgo-tests":
        args = ["-test.v", "-test.run", f"^{re.escape(name)}$"]
        success = f"--- PASS: {name} "
    else:
        args = ["--exact", name, "--format", "pretty"]
        success = f"test {name} ... ok"
    try:
        result = subprocess.run(
            [binary, *args], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True, errors="replace", timeout=45, check=False,
        )
    except subprocess.TimeoutExpired:
        return "TIMEOUT"
    # Both harnesses exit successfully on an empty filter. Require an actual pass.
    if result.returncode:
        return "FAIL"
    return "PASS" if success in result.stdout else "MISSING OR SKIPPED"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--validate", action="store_true")
    mode.add_argument("--list", action="store_true")
    mode.add_argument("--cargo-artifacts", action="store_true")
    parser.add_argument("behaviors", nargs="?", default="all")
    args = parser.parse_args()
    if args.cargo_artifacts:
        return cargo_artifacts()
    try:
        selected = select_cases(MANIFEST, args.behaviors)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    if args.validate:
        return
    failed = total = 0
    for (behavior, issue), cases in selected.items():
        for binary, name in cases:
            if args.list:
                print(issue, behavior, binary, name)
                continue
            start = time.monotonic()
            status = run_case(binary, name)
            total += 1
            failed += status != "PASS"
            print(f"{behavior} #{issue} {status} {binary} {name} ({time.monotonic() - start:.2f}s)", flush=True)
    if not args.list:
        print(f"{len(selected)} behaviors, {total - failed}/{total} cases passed")
        raise SystemExit(int(failed != 0))


if __name__ == "__main__":
    main()
