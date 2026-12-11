import copy
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import ui_dependencies


class UiDependencyTests(unittest.TestCase):
    def test_cargo_metadata_decodes_utf8_on_every_platform(self):
        with patch.object(ui_dependencies.subprocess, "check_output", return_value='{"packages":[]}') as output:
            self.assertEqual(ui_dependencies.cargo_metadata(Path("inkson"), {}), {"packages": []})
        self.assertEqual(output.call_args.kwargs["encoding"], "utf-8")

    def test_locked_registry_graph_and_transitive_source_alignment(self):
        with tempfile.TemporaryDirectory() as directory:
            manifest = Path(directory) / "Cargo.toml"
            manifest.touch()
            packages = [
                {"name": name, "version": version, "source": ui_dependencies.REGISTRY,
                 "manifest_path": str(manifest)}
                for name, version in ui_dependencies.EXPECTED.items()
            ]
            packages.append({**packages[0], "name": "glory-ui"})
            graph = {"packages": packages}
            self.assertEqual(set(ui_dependencies.ui_packages(graph)), {"glory", "sapid"})
            for index, package in enumerate(packages):
                for field, wrong in [("version", "0.10.0"), ("source", None),
                                     ("source", "git+https://github.com/glory-rs/glory#" + "a" * 40)]:
                    altered = copy.deepcopy(graph)
                    altered["packages"][index][field] = wrong
                    with self.subTest(package=package["name"], field=field, wrong=wrong):
                        with self.assertRaises(RuntimeError):
                            ui_dependencies.ui_packages(altered)
            altered = copy.deepcopy(graph)
            altered["packages"].append(packages[0])
            with self.assertRaises(RuntimeError):
                ui_dependencies.ui_packages(altered)


if __name__ == "__main__":
    unittest.main()
