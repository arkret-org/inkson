from pathlib import Path
import subprocess
import sys

raise SystemExit(subprocess.run(
    ["node", str(Path(__file__).with_suffix(".mjs"))],
    stdin=sys.stdin.buffer, timeout=110,
).returncode)
