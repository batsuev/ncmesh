"""Check the structure and documentation of Mesh wire schemas."""
from pathlib import Path
import re
import sys

for path in Path("protobufs").rglob("*.proto"):
    source = path.read_text()
    code = re.sub(r"//[^\n]*|/\*.*?\*/", "", source, flags=re.S)
    if re.search(r"\boneof\b", code):
        sys.exit(f"{path} contains a oneof. Use ordinary fields.")
    previous = ""
    for i, line in enumerate(source.splitlines()):
        if re.match(r"\s*message\s+", line) and not previous.startswith("//"):
            sys.exit(f"{path}:{i + 1} needs a comment explaining the message.")
        previous = line.strip()
