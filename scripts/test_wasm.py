"""Run every wasm-bindgen integration target with its declared test features."""
import argparse
import os
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[1]


def targets(root):
    tests = []
    features = {"web"}
    included = set()
    for path in sorted((root / "tests").glob("*.rs")):
        source = path.read_text(encoding="utf-8")
        if "wasm_bindgen_test" in source:
            tests.append(path.stem)
            for child in re.findall(r'#\[path\s*=\s*"([^"]+)"\]', source):
                module = path.parent / child
                if module.parent.name in {"browser_logic", "browser_views"}:
                    if module in included:
                        raise ValueError(f"Duplicate WASM module {module}")
                    included.add(module)
                    source += "\n" + module.read_text(encoding="utf-8")
            features.update(re.findall(r'feature\s*=\s*"([\w-]+)"', source))
    for folder in ("browser_logic", "browser_views"):
        for module in (root / "tests" / folder).glob("*.rs"):
            if module not in included:
                raise ValueError(f"Unregistered WASM module {module}")
    if not tests:
        raise SystemExit("No wasm-bindgen integration tests found")
    return tests, features


def main():
    tests, features = targets(ROOT)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--test", action="append", choices=tests,
                        help="Rerun one browser target (repeatable)")
    args = parser.parse_args()
    selected = list(dict.fromkeys(args.test or tests))
    print("WASM targets:", ", ".join(selected), flush=True)
    env = os.environ.copy()
    env.setdefault("CARGO_TARGET_WASM32_UNKNOWN_UNKNOWN_RUNNER", "wasm-bindgen-test-runner")
    env.setdefault("WASM_BINDGEN_TEST_TIMEOUT", "300")
    subprocess.run(
        ["cargo", "test", "--locked", "--target", "wasm32-unknown-unknown",
         "--features", ",".join(sorted(features)), "--no-fail-fast",
         *[arg for test in selected for arg in ("--test", test)]],
        cwd=ROOT, env=env, check=True,
    )


if __name__ == "__main__":
    main()
