"""Regression tests for the browser build and performance gates."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from build_guard import build_locks, exclusive_build, verify_inputs
from measure_client import regressions, storage_metrics
import test_wasm


class BrowserBuildTests(unittest.TestCase):
    def test_shared_cargo_artifact_and_shared_publication_are_both_locked(self):
        target = Path("target")
        def locks(profile, bundle):
            return set(build_locks(target, profile, target / bundle))
        original = locks("release", "web")
        self.assertEqual(len(original), 2)
        self.assertEqual(len(original & locks("release", "preview")), 1)
        self.assertEqual(len(original & locks("wasm-dev", "web")), 1)
        self.assertTrue(original.isdisjoint(locks("wasm-dev", "preview")))

    def test_change_after_build_is_rejected(self):
        verify_inputs({"source": 1}, {"source": 1})
        for after in ({}, {"source": 2}, {"source": 1, "new": 3}):
            with self.assertRaises(RuntimeError):
                verify_inputs({"source": 1}, after)

    def test_output_is_locked_across_processes_and_released_after_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            lock = Path(directory) / "output.lock"
            script = (
                "from build_guard import build_locks, exclusive_build\n"
                "from pathlib import Path\n"
                "import sys\n"
                "print('waiting',flush=True)\n"
                "with exclusive_build(Path(sys.argv[1])):print('acquired')\n"
            )
            with self.assertRaisesRegex(RuntimeError, "interrupt"):
                with exclusive_build(lock):
                    child = subprocess.Popen([sys.executable, "-B", "-c", script, str(lock)],
                                             cwd=Path(__file__).parent, stdout=subprocess.PIPE,
                                             text=True)
                    self.assertEqual(child.stdout.readline().strip(), "waiting")
                    with self.assertRaises(subprocess.TimeoutExpired):
                        child.wait(timeout=0.4)
                    raise RuntimeError("interrupt")
            self.assertEqual(child.communicate(timeout=20)[0].strip(), "acquired")
            self.assertEqual(child.returncode, 0)

    def test_selection_keeps_features_and_cold_targets(self):
        targets, features = test_wasm.targets(test_wasm.ROOT)
        self.assertTrue({"wasm_views", "wasm_logic", "wasm_current_index",
                         "wasm_account_switch", "wasm_indexed_db_capacity"} <= set(targets))
        self.assertTrue({"web", "spec-conformance", "wasm-localstorage-secrets-test"} <= features)
        with patch.object(sys, "argv", ["script", "--test", "wasm_views"]), \
             patch.object(test_wasm.subprocess, "run") as run:
            test_wasm.main()
            cmd = run.call_args.args[0]
            self.assertEqual(cmd[-2:], ["--test", "wasm_views"])
            self.assertEqual(cmd.count("--test"), 1)

    def test_orphaned_browser_module_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            module = Path(directory) / "tests/browser_views/example.rs"
            module.parent.mkdir(parents=True)
            module.write_text("#[wasm_bindgen_test] fn example() {}")
            with self.assertRaisesRegex(ValueError, "Unregistered"):
                test_wasm.targets(Path(directory))

    def test_missing_scale_fails_measurement(self):
        with self.assertRaisesRegex(ValueError, "Missing"):
            storage_metrics("account_items realms=1000 cursor_payload_bytes=888")

    def test_budgets_reject_different_environments_and_detect_growth(self):
        reference = {"environment": ["same"], "metrics": {"wasm_bytes": 100}}
        self.assertFalse(regressions(reference, reference, 10))
        self.assertTrue(regressions(dict(reference, metrics={"wasm_bytes": 111}), reference, 10))
        with self.assertRaises(ValueError):
            regressions(dict(reference, environment=["different"]), reference, 10)
