"""Generate simulator messages and bundle the matching Gremlin runtime."""
from pathlib import Path
import subprocess
import sys

source = Path(sys.argv[1])
generated = Path("target/gremlin-py")
destination = Path("src/sim/python")
subprocess.run(
    [
        sys.executable, "-B", source / "gremlin.py",
        "--proto-root", "protobufs/mesh",
        "--target-root", generated,
        "--project-root", generated,
    ],
    check=True,
)


def install(src, dst):
    # Keep upstream formatting apart from whitespace on blank lines.
    lines = (line.rstrip() for line in src.read_text().splitlines())
    dst.write_text("\n".join(lines).rstrip() + "\n")


(destination / "gremlin").mkdir(parents=True, exist_ok=True)
for schema in Path("protobufs/mesh").glob("*.proto"):
    file = schema.with_suffix(".py").name
    install(generated / file, destination / file)
for file in ("__init__.py", "reader.py", "writer.py", "sizes.py", "types.py"):
    install(source / "gremlin" / file, destination / "gremlin" / file)
