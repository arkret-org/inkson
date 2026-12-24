"""Keep the remaining-operation review exact and separate from executed coverage."""
from __future__ import annotations
import json
from pathlib import Path
import re
from check_native_read_evidence import FIXTURE, MANIFEST, digest as native_digest, operation_ids as native_ids, validate as validate_native
from check_mock_operation_inventory import OPERATION_REGISTRY_PATH

REPO = Path(__file__).resolve().parents[1]
ROOT = REPO.parent
REVIEW = REPO / "tests/contract/mock-operation-review.json"

# These browser handlers can exercise valid responses, while their native
# tests independently authenticate a device handover or an exact governor cut.
NATIVE_AUTHORITY_REQUIRED = {
    "ak.gate.account.device_pairing.command.create.v1",
    "ak.self.current_state.read.exact.v1",
    "ak.peer.current_state.read.exact.v1",
}


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))

def implemented_ids():
    source = (REPO / "tests/contract/remainingOperationProbes.ts").read_text(encoding="utf-8")
    section = source.split("IMPLEMENTED_REMAINING_OPERATIONS = new Set([", 1)[1].split("]);", 1)[0]
    return set(re.findall(r'"(ak\.[^"\n]+)"', section))

def verify_contract_bindings(document):
    assert set(document) == {"operations"}, "review has redundant or unknown root fields"
    registry = {row["operation_id"]: row for row in read(OPERATION_REGISTRY_PATH)["operations"]}
    source = (REPO / "tests/contract/mockOperationCoverage.ts").read_text(encoding="utf-8")
    expected = set(re.findall(r'"(ak\.[^"\n]+)"', source)) - {"ak.self.realm_join.command.prepare.v1", "ak.self.realm_join.read.preview.v1"}
    implemented, native = implemented_ids(), native_ids()
    expected |= implemented
    rows = document["operations"]
    identifiers = {row["operation_id"] for row in rows}
    assert len(rows) == len(identifiers), "duplicate reviewed operation"
    assert identifiers == expected, "review operation set drift"
    assert NATIVE_AUTHORITY_REQUIRED <= identifiers, "native operation missing from review"
    required = {"operation_id", "verification_need", "reason", "normative_documents", "source_references", "mock_test"}
    for row in rows:
        identifier = row["operation_id"]
        assert set(row) == required, identifier
        assert identifier in registry, f"reviewed operation is absent from the current registry: {identifier}"
        assert len(row["reason"]) >= 100 and "TODO" not in row["reason"], identifier
        assert row["source_references"], f"missing implementation reference: {identifier}"
        for reference in row["source_references"]:
            assert isinstance(reference, str) and (ROOT / reference).is_file(), reference
        for path in row["normative_documents"]:
            assert (ROOT / "arkret/spec/v1" / path).is_file(), path
    for row in rows:
        identifier = row["operation_id"]
        if identifier in NATIVE_AUTHORITY_REQUIRED:
            assert row["verification_need"] == "native_authority", identifier
        if identifier in native:
            assert row["verification_need"] == "native_fixture_replay", identifier
            assert row["mock_test"] == {"file": "tests/contract/native-read-evidence.spec.ts", "name": f"native accepted read replay preserves original contract: {identifier}"}, identifier
            assert "native accepted read replay preserves original contract: ${id}, install ${index}" in (REPO / row["mock_test"]["file"]).read_text(encoding="utf-8")
        elif row["verification_need"] == "native_authority":
            # A positive schema/mock probe does not discharge a real authority
            # obligation. Its independent mock test remains in the probe set.
            assert row["mock_test"] is None, identifier
        elif identifier in implemented:
            assert row["verification_need"] == "mock_behavior", identifier
            test = row["mock_test"]
            assert test["name"] == f"remaining valid request and response contract: {identifier}", identifier
            assert "remaining valid request and response contract: ${id}, install ${index}" in (REPO / test["file"]).read_text(encoding="utf-8")
        else:
            assert row["mock_test"] is None, identifier
            assert row["verification_need"] in {"native_authority", "native_evidence_fixture"}, identifier
    return registry


def validate(document):
    verify_contract_bindings(document)
    native = native_ids()
    validate_native(read(FIXTURE), read(MANIFEST), native_digest(FIXTURE))
    rows = document["operations"]
    return {"operations": len(rows),
            "mock_behavior": sum(row["verification_need"] == "mock_behavior" for row in rows),
            "native_fixture_replay": len(native),
            "uncovered": sum(row["verification_need"] in {"native_authority", "native_evidence_fixture"} for row in rows)}


def render(document):
    uncovered = sum(row["verification_need"] in {"native_authority", "native_evidence_fixture"}
                    for row in document["operations"])
    labels = {"mock_behavior": "mock behavior", "native_authority": "native authority", "native_evidence_fixture": "native evidence fixture missing", "native_fixture_replay": "native accepted fixture / archival replay"}
    implemented, native = implemented_ids(), native_ids()
    coverage = (REPO / "tests/contract/mockOperationCoverage.ts").read_text(encoding="utf-8")
    response_only = coverage.split("NATIVE_AUTHORITY_OPERATIONS_WITH_MOCK_RESPONSES = new Set([", 1)[1].split("]);", 1)[0]
    implemented.update(re.findall(r'"(ak\.[^"\n]+)"', response_only))
    lines = ["# Remaining mock operation contract review", "", "Generated from mock-operation-review.json. Classification is not executed coverage.", f"{len(native)} reads have a mandatory native PostgreSQL/registered-route fixture producer and exact archival replay. The replay is not live authorization; StandardGrant introspection uses the trusted native test channel. The inventory covers current MLS claim finality and owner disposal. Withdrawn operations earn no native coverage. The remaining {uncovered} native contracts remain independently tracked. Source references alone never certify execution.", "",
             "To verify a complete run, supply `--evidence-dir <run>/observations --execution <run>/native-result.json` to `tools/check_mock_operation_review.py`. The command checks the current source digests, original exchanges, registered schemas and authority effects before crediting each operation.", "",
             "| Operation | Mock implementation | Verification need | Test source | Reason / scope |",
             "| --- | --- | --- | --- | --- |"]
    for row in document["operations"]:
        implementation = "implemented" if row["operation_id"] in implemented else "archival_fixture" if row["operation_id"] in native else "missing"
        sources = [ref for ref in row["source_references"] if ref.startswith("cotest/src/scenarios/native_operation_contracts")]
        test_source = sources[-1] if sources else (row.get("mock_test") or {}).get("file", "")
        lines.append(f"| `{row['operation_id']}` | {implementation} | {labels[row['verification_need']]} | `{test_source}` | {row['reason'].replace('|', '/')} |")
    return "\n".join(lines) + "\n"


def verify_execution(document, directory, execution):
    execution = execution.resolve(strict=True)
    directory = directory.resolve(strict=True)
    run = read(execution)
    if (execution.name != "native-result.json" or not execution.is_relative_to((ROOT / "cotest/artifacts").resolve())
            or directory != execution.parent / "observations"
            or directory != Path(run["evidence_directory"]).resolve()
            or any(token.split("=")[0] in {"--skip", "--exact", "--ignored", "--list", "--no-run"}
                   for token in run["command"])):
        raise ValueError("full owned native execution required")
    import sys
    sys.path.insert(0, str(ROOT / "cotest/scripts"))
    import audit_native_operation_schemas as schemas
    import check_native_operation_contracts as contracts

    bindings = contracts.declarations()
    required = {row["operation_id"] for row in document["operations"]
                if row["verification_need"] in {"native_authority", "native_evidence_fixture"}}
    covered = contracts.evidence_coverage(bindings, directory, execution)
    if covered != required:
        raise ValueError("native operation execution omitted required authority proofs")
    audit = schemas.audit(bindings, directory)
    if not audit["schema_valid"] or audit["checked_bodies"] < 2 * len(required):
        raise ValueError("native execution did not validate all registered bodies")
    return {row["operation_id"]: row["native_case"] for row in bindings["operations"]}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--write", action="store_true")
    parser.add_argument("--evidence-dir", type=Path)
    parser.add_argument("--execution", type=Path)
    args = parser.parse_args()
    if bool(args.evidence_dir) != bool(args.execution) or (args.write and args.execution):
        parser.error("supply --evidence-dir with --execution separately from --write")
    document = read(REVIEW)
    result = validate(document)
    table = REVIEW.with_suffix(".md")
    if args.write:
        table.write_text(render(document), encoding="utf-8", newline="\n")
    else:
        assert table.read_text(encoding="utf-8") == render(document), "stale human-readable operation review"
    if args.execution:
        accepted = verify_execution(document, args.evidence_dir, args.execution)
        result["native_cases"] = accepted
        result["native_covered"] = len(accepted)
        result["uncovered"] -= len(accepted)
    print(json.dumps(result, sort_keys=True))
