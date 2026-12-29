"""Check verified-query import boundaries for migrated inkson view modules.

Separates production code from `#[cfg(test)]` modules and rejects direct use of
raw HTTP/session clients, `use` aliases, re-exports, and wrapper leaks returning
transport clients. Plain display types remain allowed.
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

MIGRATED_VIEWS = (
    "src/views/applets/audit.rs",
    "src/views/chat/pin_notes.rs",
    "src/views/realm_admin/admin_panel/agent_policy.rs",
    "src/views/realm_admin/members_panel/owned_authority.rs",
)

FORBIDDEN_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "direct own_station_results client_for_http bypass",
        re.compile(r"\bclient_for_http\b"),
    ),
    (
        "direct OwnStationStateClient reference",
        re.compile(r"\bOwnStationStateClient\b"),
    ),
    (
        "direct own_station_results snapshot consumption",
        re.compile(r"\bconsume_bound_snapshot\b"),
    ),
    (
        "direct own_station_results authority bypass",
        re.compile(r"\bcurrent_realm_authority_verified\b"),
    ),
    (
        "aliased own_station_results module import",
        re.compile(r"\b(?:pub\s+)?use\s+[^;]*\bown_station_results\s+as\s+\w+"),
    ),
    (
        "aliased sdk http_client import",
        re.compile(r"\b(?:pub\s+)?use\s+[^;]*\barkret_sdk\s*::\s*http_client(?:\s+as\s+\w+|::\{)"),
    ),
    (
        "re-export of transport or http_client",
        re.compile(r"\bpub(?:\s*\([^)]*\))?\s+use\s+[^;]*\b(?:own_station_results|http_client)\b"),
    ),
    (
        "wrapper returning raw HTTP or own-station client",
        re.compile(
            r"->\s*(?:Result\s*<\s*)?(?:&?\s*(?:arkret_sdk\s*::\s*http_client\s*::\s*Client|OwnStationStateClient))\b"
        ),
    ),
)


def strip_comments(source: str) -> str:
    """Remove line and block comments while keeping newlines for line numbers."""
    result: list[str] = []
    i = 0
    n = len(source)
    in_string = False
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if in_string:
            result.append(ch)
            if ch == "\\" and i + 1 < n:
                result.append(nxt)
                i += 2
                continue
            if ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            result.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            depth = 1
            i += 2
            while i < n and depth > 0:
                if source[i] == "/" and i + 1 < n and source[i + 1] == "*":
                    depth += 1
                    i += 2
                elif source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    depth -= 1
                    i += 2
                else:
                    if source[i] == "\n":
                        result.append("\n")
                    i += 1
            continue
        result.append(ch)
        i += 1
    return "".join(result)


def strip_cfg_test_items(source: str) -> str:
    """Blank out `#[cfg(test)]` / `#[cfg(all(test, ...))]` items, preserving line numbers."""
    lines = source.splitlines(keepends=True)
    out: list[str] = []
    i = 0
    cfg_test_re = re.compile(r"^\s*#\s*\[\s*cfg\s*\(\s*(?:test|all\s*\(\s*test\b)")
    while i < len(lines):
        if cfg_test_re.match(lines[i]):
            brace_depth = 0
            seen_brace = False
            while i < len(lines):
                line = lines[i]
                out.append("\n")
                brace_depth += line.count("{") - line.count("}")
                if "{" in line:
                    seen_brace = True
                i += 1
                if seen_brace and brace_depth <= 0:
                    break
                if not seen_brace and ";" in line:
                    break
            continue
        out.append(lines[i])
        i += 1
    return "".join(out)


def check_source(label: str, source: str) -> list[str]:
    production = strip_cfg_test_items(strip_comments(source))
    violations: list[str] = []
    for reason, pattern in FORBIDDEN_PATTERNS:
        for match in pattern.finditer(production):
            line_no = production.count("\n", 0, match.start()) + 1
            violations.append(f"{label}:{line_no}: {reason}")
    return violations


DIRECT_TRANSPORT = re.compile(
    r"\bcrate\s*::\s*transport\b|\b(?:with_authed_api|with_authed_sdk_client|with_event_submitter)\b"
)


def transport_counts(root: Path) -> dict[str, int]:
    counts = {}
    for area in ("views", "components", "app", "presentation"):
        for path in (root / "src" / area).rglob("*.rs"):
            if "tests" in path.parts or path.name == "tests.rs" or path.name.endswith("_tests.rs"):
                continue
            production = strip_cfg_test_items(strip_comments(path.read_text(encoding="utf-8")))
            count = len(DIRECT_TRANSPORT.findall(production))
            if count:
                counts[path.relative_to(root).as_posix()] = count
    return counts


def run_self_test() -> int:
    alias_sample = """
use crate::transport::own_station_results as osr;
fn view_load() { let _ = osr::client_for_http; }
"""
    wrapper_sample = """
fn leak_client() -> OwnStationStateClient { todo!() }
"""
    legal_sample = """
#[derive(Clone)]
struct AuditLine {
    label: &'static str,
    value: String,
}

#[cfg(test)]
mod tests {
    use arkret_sdk::http_client::own_station_results::OwnStationStateClient;
    #[test]
    fn ok() { let _: Option<OwnStationStateClient> = None; }
}
"""
    if len(DIRECT_TRANSPORT.findall(alias_sample + "with_event_submitter()")) != 2:
        return 1
    alias_hits = check_source("alias_sample.rs", alias_sample)
    wrapper_hits = check_source("wrapper_sample.rs", wrapper_sample)
    legal_hits = check_source("legal_sample.rs", legal_sample)
    if not alias_hits:
        print("SELF-TEST FAIL: alias direct import was not rejected", file=sys.stderr)
        return 1
    if not wrapper_hits:
        print("SELF-TEST FAIL: wrapper leaking client was not rejected", file=sys.stderr)
        return 1
    if legal_hits:
        print(f"SELF-TEST FAIL: legal display type was rejected: {legal_hits}", file=sys.stderr)
        return 1
    print("SELF-TEST PASS: alias rejected, wrapper leak rejected, legal display type allowed.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    violations: list[str] = []
    limits = {}
    for row in (args.root / "scripts/view_transport_counts.txt").read_text(encoding="utf-8").splitlines():
        name, count = row.rsplit(" ", 1)
        limits[name] = int(count)
    current = transport_counts(args.root)
    for name in sorted(limits.keys() | current.keys()):
        actual, limit = current.get(name, 0), limits.get(name, 0)
        if actual > limit:
            violations.append(f"{name}: new direct transport access ({actual} > {limit})")
        elif actual < limit:
            violations.append(f"{name}: lower the transport baseline from {limit} to {actual}")
    for rel_path in MIGRATED_VIEWS:
        target = args.root / rel_path
        if not target.is_file():
            violations.append(f"{rel_path}: missing file")
            continue
        violations.extend(check_source(rel_path, target.read_text(encoding="utf-8")))

    if violations:
        for violation in violations:
            print(violation, file=sys.stderr)
        return 1

    print(f"OK: {len(MIGRATED_VIEWS)} migrated views and {len(current)} files with existing transport access checked.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
