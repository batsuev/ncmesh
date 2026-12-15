"""Run a Go check in every module listed in the repository's go.work."""

import json
from pathlib import Path
import subprocess
import sys


def main():
    root = Path(__file__).resolve().parents[1]
    workspace = json.loads(subprocess.check_output(["go", "work", "edit", "-json"], cwd=root))
    for module in workspace["Use"]:
        path = module["DiskPath"]
        print(f"Go module {path}", flush=True)
        result = subprocess.run(sys.argv[1:], cwd=root / path)
        if result.returncode:
            sys.exit(result.returncode)


if __name__ == "__main__":
    main()
