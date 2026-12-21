"""Regression coverage for automatic SDK repair and dependency rebuilds."""

from pathlib import Path
import tempfile
import subprocess
import threading
import unittest
from unittest.mock import Mock, patch

import sdk_registry as dev


class ArtifactSelectionTests(unittest.TestCase):
    def test_explicit_spec_is_checked_without_rewriting_the_sdk(self):
        with tempfile.TemporaryDirectory() as root:
            artifacts = Path(root).resolve()
            registry = artifacts / "registry/contract-registry.json"
            registry.parent.mkdir()
            registry.write_text("{}")
            with patch.dict(dev.os.environ, {"ARKRET_SPEC_ARTIFACTS": str(artifacts)}):
                self.assertEqual(dev.spec_registry_path(Path("workspace")), registry)
                with patch.object(dev, "SPEC_REGISTRY", registry), patch.object(
                    dev, "run_sdk_generator", side_effect=RuntimeError("stale")
                ) as run:
                    with self.assertRaisesRegex(RuntimeError, "stale"):
                        dev.ensure_registry_alignment()
                    self.assertEqual(run.call_count, 1)
                    self.assertIn("-Check", run.call_args.args)


class RegistryRepairTests(unittest.TestCase):
    def setUp(self):
        environment = patch.dict(dev.os.environ, {"ARKRET_SPEC_ARTIFACTS": ""})
        environment.start()
        self.addCleanup(environment.stop)
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.root = Path(self.directory.name)
        self.registry = self.root / "artifacts" / "registry" / "contract-registry.json"
        self.registry.parent.mkdir(parents=True)
        self.registry.write_bytes(b'{"version": "v1"}\n')
        self.generated = self.root / "event_kinds.rs"
        for name, value in (
            ("SPEC_REGISTRY", self.registry),
            ("SDK_EVENT_KINDS", self.generated),
            ("WORKSPACE_ROOT", self.root),
            ("PROJECT_ROOT", self.root),
        ):
            patcher = patch.object(dev, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.generated.write_text("// stale\n", encoding="utf-8")

    def write_aligned_output(self):
        self.generated.write_bytes(b"// generated\n")

    def synchronize(self, command, cwd):
        self.assertEqual(cwd, self.root)
        self.assertEqual(command[0], "pwsh")
        if "-Check" in command:
            self.assertIn("generate-sdk-event-kinds.ps1", Path(command[command.index("-File") + 1]).name)
            if not self.generated.exists() or self.generated.read_bytes() != b"// generated\n":
                raise RuntimeError("generated output is stale")
            return "Verified catalog"
        self.assertIn(str(self.root / "arkret-rust-sdk" / "tools" / "sync-spec.ps1"), command)
        self.assertEqual(command[-2:], ["-ArtifactsDir", str(self.registry.parent.parent)])
        self.write_aligned_output()
        return "Synchronized all SDK spec-derived surfaces\n"

    def test_stale_missing_and_malformed_generated_sources_are_repaired(self):
        for state in ("stale", "missing", "malformed"):
            with self.subTest(state=state):
                if state == "stale":
                    self.generated.write_text("// stale\n", encoding="utf-8")
                elif state == "missing":
                    self.generated.unlink()
                else:
                    self.generated.write_text("// incomplete generation\n", encoding="utf-8")
                with patch.object(dev.shutil, "which", return_value="pwsh"), patch.object(
                    dev, "run_captured", side_effect=self.synchronize
                ) as run:
                    dev.ensure_registry_alignment()
                    self.assertEqual(run.call_count, 3)
                    self.assertEqual(sum("-Check" in call.args[0] for call in run.call_args_list), 2)
                    dev.require_registry_alignment()

    def test_aligned_sources_do_not_run_generator(self):
        self.write_aligned_output()
        with patch.object(dev.shutil, "which", return_value="pwsh"), patch.object(
            dev, "run_captured", side_effect=self.synchronize,
        ) as run:
            dev.ensure_registry_alignment()
        run.assert_called_once()
        self.assertIn("-Check", run.call_args.args[0])

    def test_success_exit_without_alignment_is_rejected(self):
        with patch.object(dev.shutil, "which", return_value="pwsh"), patch.object(
            dev, "run_captured", side_effect=[RuntimeError("generated output is stale"), "", RuntimeError("generated output is stale")],
        ):
            with self.assertRaisesRegex(RuntimeError, "generated output is stale"):
                dev.ensure_registry_alignment()

    def test_generator_failure_preserves_diagnostics(self):
        with patch.object(dev.shutil, "which", return_value="pwsh"), patch.object(
            dev, "run_captured", side_effect=RuntimeError("codegen failed: invalid artifact")
        ):
            with self.assertRaisesRegex(RuntimeError, "invalid artifact"):
                dev.ensure_registry_alignment()

    def test_missing_spec_does_not_invoke_generator(self):
        self.registry.unlink()
        with patch.object(dev, "run_captured") as run:
            with self.assertRaises(FileNotFoundError):
                dev.ensure_registry_alignment()
        run.assert_not_called()



class GitSourceInventoryTests(unittest.TestCase):
    def test_git_enumeration_preserves_normative_ignored_artifacts_and_new_assets(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name).resolve();cache=root/'odd-output';cache.mkdir()
            names=['src/lib.rs','theme.css','host.js','styles.list','new module.rs','spec/artifacts/registry.json','odd-output/nested/generated.rs']
            for rel in names:
                p=root/rel;p.parent.mkdir(parents=True,exist_ok=True);p.write_text('source')
            # An ignored proof artifact is absent from Git's combined inventory.
            ignored=root/'artifacts/proof.json';ignored.parent.mkdir();ignored.write_text('{}')
            payload=('\0'.join(names)+'\0').encode()
            with patch.object(dev,'SPEC_REGISTRY',root/'missing.json'),patch.object(dev.subprocess,'run',return_value=Mock(stdout=payload)) as run:
                before=dev.watched_files([root],{cache})
                self.assertEqual(set(before),{root/rel for rel in names if not rel.startswith('odd-output/')})
                ignored.write_text('{"changed":true}');self.assertEqual(dev.watched_files([root],{cache}),before)
                (root/'new module.rs').unlink();self.assertNotIn(root/'new module.rs',dev.watched_files([root],{cache}))
            self.assertEqual(run.call_args.args[0],['git','-C',str(root),'ls-files','-z','--cached','--others','--exclude-standard'])
            self.assertEqual(run.call_args.kwargs['timeout'],2)

    def test_git_errors_and_two_second_timeout_are_not_hidden(self):
        for error in (subprocess.CalledProcessError(128,['git']),subprocess.TimeoutExpired('git',2)):
            with patch.object(dev.subprocess,'run',side_effect=error) as run:
                with self.assertRaises(type(error)):dev.watched_files([Path('D:/owned-source')],set())
            self.assertEqual(run.call_args.kwargs['timeout'],2)

    def test_stopped_scan_does_not_start_git(self):
        stop=threading.Event();stop.set()
        with tempfile.TemporaryDirectory() as name,patch.object(dev.subprocess,'run') as run,patch.object(dev,'SPEC_REGISTRY',Path(name)/'missing'):
            self.assertEqual(dev.watched_files([Path(name)],set(),stop),{})
        run.assert_not_called()

    def test_non_utf8_unrelated_filename_does_not_break_source_inventory(self):
        with tempfile.TemporaryDirectory() as name:
            root=Path(name);source=root/'source.rs';source.write_text('source')
            with patch.object(dev,'SPEC_REGISTRY',root/'missing'),patch.object(dev.subprocess,'run',return_value=Mock(stdout=b'non-utf8-\xff.tmp\0source.rs\0')):
                self.assertEqual(set(dev.watched_files([root],set())),{source})

if __name__ == "__main__":
    unittest.main()
