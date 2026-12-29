"""Measure cold login, WebAssembly size/memory and native storage on one checkout."""
import argparse
import functools
import gzip
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import platform
import re
import statistics
import subprocess
import threading
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]


class Handler(SimpleHTTPRequestHandler):
    def do_GET(self):
        if urlsplit(self.path).path == "/login":
            self.path = "/index.html"
        return super().do_GET()

    def log_message(self, *args):
        pass


def browser_metrics(bundle):
    wasm = (bundle / "assets/pkg/inkson_bg.wasm").read_bytes()
    handler = functools.partial(Handler, directory=str(bundle))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as server:
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            report = json.loads(subprocess.check_output(
                ["node", "scripts/measure_startup.mjs", f"http://127.0.0.1:{server.server_port}"],
                cwd=ROOT, text=True, timeout=420))
        finally:
            server.shutdown()
            thread.join()
    samples = report["samples"]
    if len(samples) != 3:
        raise RuntimeError("Missing browser measurements")
    report["metrics"] = {
        "wasm_bytes": len(wasm),
        "wasm_gzip_bytes": len(gzip.compress(wasm, compresslevel=6, mtime=0)),
        "login_visible_ms": statistics.median(row["login_visible_ms"] for row in samples),
        "wasm_memory_bytes": max(row["wasm_memory_bytes"] for row in samples),
    }
    return report


def storage_metrics(output):
    metrics = {}
    for line in output.splitlines():
        match = re.search(r"(current_index_capacity|account_items) realms=(\d+) (.+)", line)
        if match:
            name, size, fields = match.groups()
            for key, value in re.findall(r"(\w+)=(\d+)", fields):
                metrics[f"{name}.{size}.{key}"] = int(value)
    for size in (1, 100, 1000):
        for series, field in (("current_index_capacity", "point_read_us"),
                              ("account_items", "cursor_payload_bytes")):
            if f"{series}.{size}.{field}" not in metrics:
                raise ValueError(f"Missing {series} measurement for {size}")
    return metrics


def regressions(report, baseline, tolerance):
    if report["environment"] != baseline["environment"]:
        raise ValueError("Use the same browser, machine and build profile for comparison")
    failures = []
    for key, previous in baseline["metrics"].items():
        current = report["metrics"][key]
        # A rounded zero cannot serve as a ratio baseline.
        if previous > 0 and current > previous * (1 + tolerance / 100):
            failures.append(f"{key}: {previous} -> {current}")
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path)
    parser.add_argument("--profile", required=True)
    parser.add_argument("--output", type=Path, default=ROOT / "artifacts/performance/client.json")
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--tolerance-percent", type=float)
    parser.add_argument("--native-log", type=Path, help="Reuse the output of bench-smoke")
    args = parser.parse_args()
    if args.baseline and (args.tolerance_percent is None or not 0 <= args.tolerance_percent < float("inf")
                          or args.output.resolve() == args.baseline.resolve()):
        parser.error("Specify a separate baseline file and a finite non-negative tolerance")
    bundle = args.bundle
    if bundle is None:
        info = json.loads(subprocess.check_output(
            ["cargo", "metadata", "--format-version", "1", "--no-deps"], cwd=ROOT))
        bundle = Path(info["target_directory"]) / "web"
    report = browser_metrics(bundle.resolve())
    report["environment"] = [platform.system(), platform.machine(), platform.processor(),
                             report.pop("browser"), args.profile]
    if args.native_log:
        output = args.native_log.read_text(encoding="utf-8")
    else:
        output = subprocess.check_output(
            ["cargo", "test", "--locked", "--lib", "--", "--include-ignored", "--nocapture",
             "--test-threads=1", "current_index_capacity_for_one_hundred_and_thousand_realms",
             "account_cursor_transaction_is_bounded_at_realm_and_member_scale"],
            cwd=ROOT, text=True, stderr=subprocess.STDOUT)
    if "test result: ok." not in output or "test result: FAILED" in output:
        raise ValueError("Storage tests did not pass")
    report["metrics"].update(storage_metrics(output))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(args.output)
    if args.baseline:
        failed = regressions(report, json.loads(args.baseline.read_bytes()), args.tolerance_percent)
        if failed:
            raise SystemExit("Regression limit exceeded:\n" + "\n".join(failed))


if __name__ == "__main__":
    main()
