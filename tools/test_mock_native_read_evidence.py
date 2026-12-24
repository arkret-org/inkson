"""Regress missing, empty, substituted and stale native fixture claims."""
import copy
import unittest
from check_native_read_evidence import FIXTURE, MANIFEST, digest, read, validate

class NativeReadEvidenceTests(unittest.TestCase):
    def setUp(self):
        self.corpus = read(FIXTURE)
        self.manifest = read(MANIFEST)
    def test_complete_actual_corpus(self):
        self.assertEqual(validate(self.corpus, self.manifest, digest(FIXTURE))["native_read_operations"], 13)
    def test_ghost_query_cannot_rebind_the_original(self):
        row = next(r for r in self.corpus["operations"] if r["operation_id"] == "ak.edge.applet.ghost.read.resolve.v1")
        row["path"] += "x"
        with self.assertRaises(AssertionError): validate(self.corpus, self.manifest)
    def test_missing_operation_is_not_coverage(self):
        self.corpus["operations"].pop()
        with self.assertRaises(AssertionError): validate(self.corpus, self.manifest)
    def test_duplicate_operation_is_not_coverage(self):
        self.corpus["operations"][-1] = copy.deepcopy(self.corpus["operations"][0])
        with self.assertRaises(AssertionError): validate(self.corpus, self.manifest)
    def test_empty_response_is_not_native_evidence(self):
        self.corpus["operations"][0]["response_body"] = {}
        with self.assertRaises(AssertionError): validate(self.corpus, self.manifest)
    def test_missing_originals_is_not_native_evidence(self):
        self.corpus["operations"][0]["accepted_originals"] = {}
        with self.assertRaises(AssertionError): validate(self.corpus, self.manifest)
    def test_unexecuted_producer_cannot_certify_fixture(self):
        self.manifest["native_result"]["passed"] = 0
        with self.assertRaises(AssertionError): validate(self.corpus, self.manifest)
    def test_changed_corpus_must_be_reproduced(self):
        with self.assertRaises(AssertionError): validate(self.corpus, self.manifest, "0" * 64)
    def test_response_schema_violation_requires_a_new_capture(self):
        self.corpus["operations"][0]["response_body"]["unregistered_member"] = True
        with self.assertRaisesRegex(AssertionError, "response body"):
            validate(self.corpus, self.manifest)
    def test_request_target_must_match_current_openapi(self):
        row = self.corpus["operations"][0]
        row["path"] = "/unregistered/" + row["path"].lstrip("/")
        with self.assertRaisesRegex(AssertionError, "request path"):
            validate(self.corpus, self.manifest)
    def test_placeholder_positive_actor_lookup_is_forbidden(self):
        row = next(row for row in self.corpus["operations"] if row["operation_id"] == "ak.edge.applet.actor.read.resolve.v1")
        row["response_body"] = {"exists": False}
        with self.assertRaises(AssertionError): validate(self.corpus, self.manifest)
    def test_capture_cannot_extend_a_signed_expiry(self):
        row = next(row for row in self.corpus["operations"] if row["operation_id"] == "ak.open.principal.resolution.resource.get.v1")
        row["verified_at"] = "2099-01-01T00:00:00Z"
        with self.assertRaises(AssertionError): validate(self.corpus, self.manifest)

if __name__ == "__main__": unittest.main()
