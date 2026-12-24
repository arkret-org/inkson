"""Tooling unit tests for exact scope, semantic drift and false coverage claims."""
import copy
import unittest
from unittest.mock import patch

import check_mock_operation_review as gate


class ReviewGateTests(unittest.TestCase):
    def setUp(self):
        self.document = gate.read(gate.REVIEW)

    def test_current_bindings_need_no_revision_or_copied_contract_members(self):
        gate.verify_contract_bindings(self.document)

    def test_pairing_and_current_reads_cannot_replace_native_authority_with_mocks(self):
        rows = {row["operation_id"]: row for row in self.document["operations"]}
        for identifier in gate.NATIVE_AUTHORITY_REQUIRED:
            with self.subTest(operation=identifier):
                row = rows[identifier]
                self.assertEqual(row["verification_need"], "native_authority")
                self.assertIsNone(row["mock_test"])
                row["verification_need"] = "mock_behavior"
                with self.assertRaises(AssertionError):
                    gate.verify_contract_bindings(self.document)
                row["verification_need"] = "native_authority"

    def test_logout_mock_probe_preserves_its_native_authority_obligation(self):
        identifier = "ak.gate.account.command.logout.v1"
        row = next(row for row in self.document["operations"] if row["operation_id"] == identifier)
        self.assertIn(identifier, gate.implemented_ids())
        self.assertEqual(row["verification_need"], "native_authority")
        self.assertIsNone(row["mock_test"])
        gate.verify_contract_bindings(self.document)
        row["mock_test"] = {"file": "tests/contract/remaining-operations.spec.ts",
                            "name": f"remaining valid request and response contract: {identifier}"}
        with self.assertRaises(AssertionError):
            gate.verify_contract_bindings(self.document)

    def test_summary_counts_native_logout_even_while_its_mock_probe_remains(self):
        identifier = "ak.gate.account.command.logout.v1"
        self.assertIn(identifier, gate.implemented_ids())
        operations = self.document["operations"]
        logout = next(row for row in operations if row["operation_id"] == identifier)
        mock = next(row for row in operations if row["verification_need"] == "mock_behavior")
        replay = next(row for row in operations if row["verification_need"] == "native_fixture_replay")
        document = {**self.document, "operations": [logout, mock, replay]}
        # Isolate arithmetic only; these stubs grant no native evidence credit.
        with patch.object(gate, "verify_contract_bindings"), \
             patch.object(gate, "native_ids", return_value={replay["operation_id"]}), \
             patch.object(gate, "read", return_value={}), \
             patch.object(gate, "native_digest", return_value="fixture-digest"), \
             patch.object(gate, "validate_native") as producer:
            result = gate.validate(document)
        producer.assert_called_once_with({}, {}, "fixture-digest")
        self.assertEqual(result, {"operations": 3, "mock_behavior": 1,
                                  "native_fixture_replay": 1, "uncovered": 1})

    def test_render_counts_remaining_native_obligations(self):
        rows = [row for row in self.document["operations"]
                if row["verification_need"] == "native_authority"][:2]
        self.assertEqual(len(rows), 2)
        rendered = gate.render({"operations": rows})
        self.assertIn("remaining 2 native contracts", rendered)
        self.assertNotIn("remaining 92 native contracts", rendered)

    def test_partial_run_never_certifies_native_authority(self):
        from tempfile import TemporaryDirectory
        from pathlib import Path
        with TemporaryDirectory() as root, patch.object(gate, "ROOT", Path(root)):
            directory = Path(root) / "cotest/artifacts/test/observations"
            directory.mkdir(parents=True)
            result = directory.parent / "native-result.json"
            result.touch()
            with patch.object(gate, "read", return_value={
                "evidence_directory": str(directory), "command": ["cargo", "test", "--skip", "other"]
            }), self.assertRaisesRegex(ValueError, "full owned"):
                gate.verify_execution(self.document, directory, result)

    def test_missing_operation(self):
        self.document["operations"].pop()
        with self.assertRaisesRegex(AssertionError, "operation set drift"):
            gate.verify_contract_bindings(self.document)

    def test_duplicate_operation(self):
        self.document["operations"][-1] = copy.deepcopy(self.document["operations"][0])
        with self.assertRaisesRegex(AssertionError, "duplicate"):
            gate.verify_contract_bindings(self.document)

    def test_redundant_digest_is_rejected(self):
        self.document["operations"][0]["contract_digest"] = "sha256:" + "0" * 64
        with self.assertRaises(AssertionError):
            gate.verify_contract_bindings(self.document)

    def test_retired_operation_requires_review(self):
        registry = gate.read(gate.OPERATION_REGISTRY_PATH)
        identifier = self.document["operations"][0]["operation_id"]
        registry["operations"] = [row for row in registry["operations"] if row["operation_id"] != identifier]
        with patch.object(gate, "read", return_value=registry):
            with self.assertRaisesRegex(AssertionError, "absent from the current registry"):
                gate.verify_contract_bindings(self.document)

    def test_source_cannot_certify_native_execution(self):
        self.document["operations"][0]["native_authority_contract"] = "covered"
        with self.assertRaises(AssertionError):
            gate.verify_contract_bindings(self.document)

    def test_missing_mock_cannot_claim_success(self):
        row = next(row for row in self.document["operations"] if row["verification_need"] == "native_authority")
        row["verification_need"] = "mock_behavior"
        with self.assertRaises(AssertionError):
            gate.verify_contract_bindings(self.document)

    def test_redundant_scope_and_revision_are_rejected(self):
        for field in ("scope", "version", "classification_is_not_coverage"):
            with self.subTest(field=field):
                document = {**self.document, field: "unused"}
                with self.assertRaisesRegex(AssertionError, "root fields"):
                    gate.verify_contract_bindings(document)

    def test_binding_success_cannot_bypass_native_evidence(self):
        with patch.object(gate, "validate_native", side_effect=AssertionError("native producer not accepted")):
            with self.assertRaisesRegex(AssertionError, "native producer not accepted"):
                gate.validate(self.document)


if __name__ == "__main__":
    unittest.main()
