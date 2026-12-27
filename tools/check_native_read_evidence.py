"""Keep archival responses coupled to the native producer and accepted originals."""
from __future__ import annotations
import argparse
import hashlib
import json
from pathlib import Path
import re
from datetime import datetime
from functools import cache
from urllib.parse import parse_qs, unquote, urlsplit

from jsonschema import Draft202012Validator
from referencing import Registry, Resource

from check_mock_operation_inventory import SPEC_ARTIFACTS, generate

REPO = Path(__file__).resolve().parents[1]
ROOT = REPO.parent
FIXTURE = REPO / "tests/contract/fixtures/native-read-evidence.json"
MANIFEST = FIXTURE.with_suffix(".manifest.json")
PRODUCER_TEST = "public_read_contracts_preserve_native_authority_closures"

def check_human_genesis_commits(body):
    originals = (
        ("principal_genesis_event", "ak.realm.create"),
        ("founding_device_authorize_event", "ak.device.authorize"),
        ("initial_recovery_policy_event", "ak.policy.set"),
    )
    commits = body["genesis_commits"]
    assert len(commits) == len(originals)
    stream = {"kind": "realm", "realm_id": body["principal_control_realm_id"]}
    genesis = body["principal_genesis_event"]["event_id"]
    assert isinstance(genesis, str) and genesis.startswith("ak:event:")
    assert stream["realm_id"] == "ak:realm:" + genesis.removeprefix("ak:event:")
    assert len({row["commit_id"] for row in commits}) == len(originals)
    assert len({row["event_id"] for row in commits}) == len(originals)
    for position, (field, kind) in enumerate(originals):
        original, commit = body[field], commits[position]
        assert original["kind"] == kind, field
        assert original["scope_ref"] == (stream if position else {"kind": "realm_genesis"}), field
        assert original["event_id"] == commit["event_id"], field
        assert isinstance(commit["commit_id"], str) and commit["commit_id"].startswith("ak:stream_commit:"), field
        assert commit["previous_commit_id"] == (commits[position - 1]["commit_id"] if position else None), field
        assert commit["authority_ref"] == genesis, field
        assert commit["signature"] and commit["signature"]["signature"], field
        assert commit["stream_ref"] == stream, field
        assert type(commit["stream_position"]) is int and commit["stream_position"] == position, field


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def operation_ids():
    source = (REPO / "tests/contract/nativeReadEvidence.ts").read_text(encoding="utf-8")
    section = source.split("NATIVE_READ_OPERATIONS = new Set([", 1)[1].split("]);", 1)[0]
    ids = set(re.findall(r'"(ak\.[^"\n]+)"', section))
    return ids

def validate_error_surface():
    rows = read(SPEC_ARTIFACTS / "registry/operations-error-mapping.json")["operations"]
    mapping = {row["operation"]: row for row in rows}
    for identifier in ("ak.edge.applet.ghost.read.resolve.v1", "ak.self.realm_actor.material.read.resolve.v1"):
        assert "not_found" in mapping[identifier]["operation_specific"], f"native non-enumerating error missing: {identifier}"
    assert "not_found" not in mapping["ak.self.consent.read.list.v1"]["operation_specific"], "an unavailable archive is not an absent Consent collection"

def walk(value):
    if isinstance(value, dict):
        yield value
        for child in value.values(): yield from walk(child)
    elif isinstance(value, list):
        for child in value: yield from walk(child)

@cache
def current_contract():
    schema_root = SPEC_ARTIFACTS / "schemas"
    documents = (read(path) for path in schema_root.glob("*.schema.json"))
    registry = Registry().with_resources(
        (document["$id"], Resource.from_contents(document))
        for document in documents if "$id" in document
    ).crawl()
    return {row["operation_id"]: row for row in generate()["operations"]}, registry


def validate_schema(registry, schema, value, location):
    if isinstance(schema, str):
        schema = {"$ref": f"https://arkret.org/v1/{schema}"}
    validator = Draft202012Validator(
        {"$id": "https://arkret.org/v1/openapi/native-read", **schema},
        registry=registry,
        format_checker=Draft202012Validator.FORMAT_CHECKER,
    )
    error = next(validator.iter_errors(value), None)
    assert error is None, f"{location}: {error.json_path}: {error.message}"


def validate_request_target(registry, operation, path):
    url = urlsplit(path)
    location = operation["operation_id"]
    assert not (url.scheme or url.netloc or url.fragment), location
    template_segments = operation["path_template"].split("/")
    actual_segments = url.path.split("/")
    assert len(template_segments) == len(actual_segments), f"{location}: request path"
    path_parameters = {}
    for template, actual in zip(template_segments, actual_segments, strict=True):
        if template.startswith("{") and template.endswith("}"):
            assert actual and "{" not in actual and "}" not in actual, f"{location}: unbound path parameter"
            path_parameters[template[1:-1]] = [unquote(actual)]
        else:
            assert actual == template, f"{location}: request path"
    parameters = {"path": path_parameters, "query": parse_qs(
        url.query, keep_blank_values=True, strict_parsing=True,
    )}
    for parameter in operation["parameters"]:
        kind = parameter["in"]
        if kind not in parameters:
            continue
        name = parameter["name"]
        values = parameters[kind].pop(name, [])
        if not values:
            assert not parameter.get("required"), f"{location}: missing {kind} parameter {name}"
            continue
        schema = parameter.get("schema", {})
        if schema.get("type") == "array" and parameter.get("explode", kind == "query"):
            value = values
        else:
            assert len(values) == 1, f"{location}: repeated {kind} parameter {name}"
            value = values[0]
            if schema.get("type") == "array":
                value = value.split(",")
            elif "content" in parameter:
                schema = parameter["content"]["application/json"]["schema"]
                value = json.loads(value)
            elif schema.get("type") in {"integer", "number", "boolean"}:
                value = json.loads(value)
        validate_schema(registry, schema, value, f"{location}: {kind} parameter {name}")
    assert not any(parameters.values()), f"{location}: unregistered path or query parameters"


def validate(corpus, manifest, fixture_digest=None):
    validate_error_surface()
    assert corpus["semantics"] == "archival_native_read_transcript"
    rows = corpus["operations"]
    archived_ids = {row["operation_id"] for row in rows}
    assert len(rows) == len(archived_ids), "duplicate native read transcript"
    assert archived_ids == operation_ids(), "current native read transcript coverage changed"
    assert manifest["producer_test"] == PRODUCER_TEST
    assert manifest["native_result"] == {"passed": 1, "failed": 0, "ignored": 0}
    assert fixture_digest is None or fixture_digest == manifest["corpus_sha256"], "archival response bytes changed; rerun the native producer"
    assert set(manifest) == {"producer_test", "native_result", "corpus_sha256"}, "unexpected native evidence manifest fields"
    inventory, registry = current_contract()
    for row in rows:
        identifier = row["operation_id"]
        operation = inventory[identifier]
        assert row["method"] == operation["method"]
        validate_request_target(registry, operation, row["path"])
        request = operation["request"]
        request_schema = request["schema_ref"] or request["inline_schema"]
        if row["request_body"] is None:
            assert not request["required"], f"{identifier}: required request body"
        else:
            assert request_schema is not None, f"{identifier}: unregistered request body"
            validate_schema(registry, request_schema, row["request_body"], f"{identifier}: request body")
        assert row["accepted_originals"] and row["response_body"] and row["verified_at"]
        response_schema = operation["responses"]["200"]["schema_ref"]
        assert response_schema, f"{identifier}: no registered JSON success schema"
        validate_schema(registry, response_schema, row["response_body"], f"{identifier}: response body")
        originals = list(walk(row["accepted_originals"]))
        assert any("event" in item and "commit" in item for item in originals), identifier
        for item in originals:
            if "event" in item and "commit" in item:
                validate_schema(registry, "schemas/event-envelope.schema.json", item["event"], f"{identifier}: original Event")
                validate_schema(registry, "schemas/stream-commit.schema.json", item["commit"], f"{identifier}: original StreamCommit")
                assert item["event"]["event_id"] == item["commit"]["event_id"], identifier
                assert item["event"].get("producer_proof") and item["commit"].get("signature"), identifier
        body = row["response_body"]
        observed = datetime.fromisoformat(row["verified_at"].replace("Z", "+00:00"))
        expiry = body.get("expires_at")
        if identifier == "ak.open.principal.resolution.resource.get.v1":
            expiry = body["projection_attestation"]["attestation"]["expires_at"]
        if expiry:
            assert observed < datetime.fromisoformat(expiry.replace("Z", "+00:00")), identifier
        if identifier == "ak.edge.applet.actor.read.resolve.v1":
            assert body["exists"] is True and body["actor_id"]["kind"] == "realm", identifier
        if identifier == "ak.edge.applet.ghost.read.resolve.v1":
            creation = row["accepted_originals"]["creation"]["event"]
            query = parse_qs(urlsplit(row["path"]).query, strict_parsing=True)
            assert creation["kind"] == "ak.realm.ghost.create", identifier
            assert query["applet_id"] == [creation["payload"]["applet_id"]], identifier
            assert body["exists"] is True and body["status"] == "active", identifier
            assert body["actor_id"] == {"kind": "ghost", "realm_ghost_id": {
                "realm_id": creation["scope_ref"]["realm_id"],
                "ghost_id": creation["event_id"].replace("ak:event:", "ak:ghost:", 1),
            }}, identifier
            assert query["realm_id"] == [body["actor_id"]["realm_ghost_id"]["realm_id"]], identifier
            original = creation["payload"]["external_ref"]
            assert body["external_ref"] == {
                "protocol": original["protocol"], "external_instance_id": original["external_instance_id"],
                "external_id": original["external_user_id"],
            }, identifier
            assert all(query[key] == [value] for key, value in body["external_ref"].items()), identifier
        if identifier == "ak.self.actor_profile.read.resolve.v1":
            assert body["profiles"] and all(profile["profile_event"] and profile["profile_commit"] for profile in body["profiles"])
        if identifier == "ak.self.consent.read.list.v1": assert body["consents"] and body["consents"][0]["permission_scopes"]
        if identifier == "ak.self.media_service_binding.read.resolve.v1": assert body["signing_keys"] and body["route"]["service_kind"] == "station"
        if ".mls.group_state_material.read.resolve." in identifier: assert body["group_info_base64url"] and body["ratchet_tree_base64url"]
        if ".mls.roster_authority.read.resolve." in identifier:
            roster = body.get("roster", body)
            assert roster["records"] and roster["manifest"]["signature"]
        if identifier == "ak.self.identity.resolution_audit.read.list.v1":
            check_human_genesis_commits(body)
        if ".realm_actor.material.read.resolve." in identifier:
            assert any(item.get("status") == "present" and item.get("source_ref") for item in walk(body)), identifier
    return {"native_read_operations": len(archived_ids), "archival_replay_is_live_authorization": False}

def accept(output: Path, log: Path, result: Path):
    run = read(result)
    assert run["exit_code"] == 0 and f"realm_actor_control::{PRODUCER_TEST}" in run["command"], "only a completed native producer may update the corpus"
    assert "--no-default-features" not in run["command"], "native evidence requires the default Savfox consumer"
    summaries = re.findall(r"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored", log.read_text(encoding="utf-8"))
    assert summaries == [("1", "0", "0")], "a nonempty exact native contract must pass"
    corpus = read(output)
    manifest = {"producer_test": PRODUCER_TEST,
                "native_result": {"passed": 1, "failed": 0, "ignored": 0},
                "corpus_sha256": digest(output)}
    assert run["source_unchanged"] is True, "native invocation did not freeze its source"
    assert run["corpus_sha256"] == manifest["corpus_sha256"], "native run output differs from the accepted corpus"
    validate(corpus, manifest, digest(output))
    FIXTURE.parent.mkdir(parents=True, exist_ok=True)
    FIXTURE.write_bytes(output.read_bytes())
    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--accept-output", type=Path)
    parser.add_argument("--native-log", type=Path)
    parser.add_argument("--native-result", type=Path)
    args = parser.parse_args()
    if args.accept_output:
        assert args.native_log and args.native_result
        accept(args.accept_output, args.native_log, args.native_result)
    print(json.dumps(validate(read(FIXTURE), read(MANIFEST), digest(FIXTURE))))
