"""Produce the complete archival read corpus through the native Coland contract.

Run after freezing Rust and normative artifacts. The source fence covers the
entire invocation; a failed or moving producer cannot update checked-in data.
Cargo configuration and the caller's environment choose the actual target.
"""
from __future__ import annotations
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time
from check_native_read_evidence import ROOT, REPO, PRODUCER_TEST, accept, digest, validate_error_surface

def source_files():
    files = [
        "../savfox-ai/savfox/Cargo.toml",
        "inkson/tools/run_native_read_evidence.py",
        "inkson/tools/check_native_read_evidence.py",
        "coland/Cargo.toml",
        "coland/Cargo.lock",
        "arkret-rust-sdk/Cargo.toml",
        "arkret-rust-sdk/Cargo.lock",
        "arkret-rust-sdk/crates/models-applet/src/applet_models.rs",
        "arkret-rust-sdk/crates/http-client/src/endpoints/applet.rs",
        "arkret-rust-sdk/crates/mls/src/roster_authority.rs",
        "arkret-rust-sdk/crates/identity/src/service_resolution_evidence.rs",
        "bridges/crates/runtime/src/web.rs",
        "cotest/joint/realm-bot-consumer/Cargo.toml",
        "cotest/joint/realm-bot-consumer/Cargo.lock",
        "cotest/scripts/run-native-rust-tests.py",
        "coland/crates/storage-postgres/src/test_fixtures/pcr_genesis.rs",
        "coland/crates/storage-postgres/src/test_fixtures/device_authorization_history.rs",
        "coland/crates/services/src/authority_commit.rs",
        "coland/crates/storage-postgres/src/authority_commit.rs",
        "coland/crates/storage-postgres/src/actor_profiles.rs",
        "coland/crates/storage-postgres/src/mls_roster_authority_read.rs",
        "coland/crates/storage-postgres/src/mls_group_state_material_read.rs",
        "coland/crates/http/src/routing/identity/account.rs",
        "coland/crates/http/src/routing/identity/consent.rs",
        "coland/crates/http/src/routing/identity/realm_actor_material.rs",
        "coland/crates/http/src/routing/identity/realm_actor_account_material.rs",
        "coland/crates/http/src/routing/system/principal_resolution.rs",
        "coland/crates/http/src/routing/self_current_reads.rs",
        "coland/crates/http/src/routing/media_service_binding.rs",
        "coland/crates/http/src/routing/realm_join.rs",
        "coland/crates/http/src/state/replica_anchor.rs",
    ]
    files += [str(path.relative_to(ROOT)).replace("\\", "/") for path in
              (ROOT / "cotest/joint/realm-bot-consumer/tests").rglob("*.rs")]
    files += [str(path.relative_to(ROOT)).replace("\\", "/") for path in
              (ROOT / "arkret/spec/v1/artifacts").rglob("*.json")]
    files.append("arkret/spec/v1/artifacts/openapi/arkret-service-api.openapi.yaml")
    # Wire serializers and native admission/read implementations are part of
    # the producing SUT, including transitive helpers beyond the test module.
    for repository, crates in (
        ("../savfox-ai/savfox", ("channels", "gateway-server")),
        ("arkret-rust-sdk", ("canonical", "crypto", "identifiers", "wire", "models-kernel", "models-crypto", "models-identity",
            "models-collaboration", "models-discovery", "models-applet", "identity", "signatures", "mls", "sdk", "http-client",
            "policy", "test-kit", "event-draft", "egress-reqwest")),
        ("coland", ("contracts", "domain", "storage", "storage-postgres", "services", "http", "test-support")),
        ("bridges", ("runtime",)),
    ):
        for crate in crates:
            files.append(f"{repository}/crates/{crate}/Cargo.toml")
            files += [str(path.relative_to(ROOT)).replace("\\", "/") for path in
                (ROOT / repository / "crates" / crate / "src").rglob("*.rs")]
    return sorted(set(files))

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=REPO / "artifacts/native-read-evidence")
    parser.add_argument("--accept", action="store_true", help="update the checked-in corpus only after native success")
    args = parser.parse_args()
    validate_error_surface()
    output = args.output_dir.resolve()
    output.mkdir(parents=True, exist_ok=True)
    corpus = output / "native-read-evidence.json"
    log = output / "native-read-contract.log"
    result = output / "native-read-contract-result.json"
    before = {path: digest(ROOT / path) for path in source_files()}
    env = {**os.environ, "ARKRET_NATIVE_READ_EVIDENCE_OUTPUT": str(corpus), "PYTHONUTF8": "1"}
    metadata = subprocess.run(["cargo", "metadata", "--format-version", "1", "--no-deps", "--locked"],
        cwd=ROOT / "cotest/joint/realm-bot-consumer", env=env, capture_output=True, text=True, encoding="utf-8", timeout=1800)
    assert metadata.returncode == 0, metadata.stderr
    (output / "producer-metadata.json").write_text(metadata.stdout, encoding="utf-8", newline="\n")
    command = [sys.executable, "-B", str(ROOT / "cotest/scripts/run-native-rust-tests.py"), "--",
        "cargo", "test", "--locked", "-p", "cotest-realm-bot-consumer",
        "--test", "realm_bot_consumer", f"realm_actor_control::{PRODUCER_TEST}", "--", "--exact", "--nocapture"]
    started = time.monotonic()
    with log.open("w", encoding="utf-8", newline="\n") as stream:
        completed = subprocess.run(command, cwd=ROOT / "cotest/joint/realm-bot-consumer", env=env, stdout=stream, stderr=subprocess.STDOUT, timeout=7200)
    after = {path: digest(ROOT / path) for path in source_files()}
    record = {"command": command, "exit_code": completed.returncode, "seconds": time.monotonic() - started,
        "source_sha256": before, "source_unchanged": before == after,
        "corpus_sha256": digest(corpus) if corpus.is_file() else None,
        "target_directory": json.loads(metadata.stdout)["target_directory"]}
    result.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8", newline="\n")
    assert before == after, "native source changed during validation"
    if completed.returncode:
        return completed.returncode
    summaries = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored", log.read_text(encoding="utf-8"))
    assert summaries == [("1", "0", "0")], "exact native producer must execute"
    if args.accept:
        accept(corpus, log, result)
    print(json.dumps({"native_read_operations": len(json.loads(corpus.read_text(encoding="utf-8"))["operations"]), "exit_code": 0, "output": str(corpus)}))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
