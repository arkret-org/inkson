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

    def test_immutable_git_graph_and_transitive_source_alignment(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            declarations = "[workspace.dependencies]\n"
            packages = []
            for name, version in ui_dependencies.EXPECTED.items():
                repository = ui_dependencies.REPOSITORIES[name]
                declarations += f'{name} = {{ version = "={version}", git = "{repository}", rev = "{"a" * 40}" }}\n'
                packages.append({"name": name, "version": version,
                                 "source": f"git+{repository}?rev={'a' * 40}#{'a' * 40}",
                                 "manifest_path": str(root / "Cargo.toml")})
            manifest = root / "Cargo.toml"
            manifest.write_text(declarations, encoding="utf-8")
            graph = {"workspace_root": directory, "packages": packages}
            self.assertEqual(set(ui_dependencies.ui_packages(graph)), {"glory", "sapid"})
            for field, wrong in [("version", "0.6.1"), ("source", "registry+https://github.com/rust-lang/crates.io-index"),
                                 ("source", packages[0]["source"].replace("a" * 40, "b" * 40))]:
                altered = copy.deepcopy(graph)
                altered["packages"][0][field] = wrong
                with self.subTest(field=field, wrong=wrong), self.assertRaises(RuntimeError):
                    ui_dependencies.ui_packages(altered)
            altered = copy.deepcopy(graph)
            altered["packages"].append(packages[0])
            with self.assertRaises(RuntimeError):
                ui_dependencies.ui_packages(altered)
            altered = copy.deepcopy(graph)
            altered["packages"].append({"name": "glory-ui", "source": "registry+https://github.com/rust-lang/crates.io-index"})
            with self.assertRaises(RuntimeError):
                ui_dependencies.ui_packages(altered)
            for declaration in [declarations.replace('rev = "' + "a" * 40 + '"', 'branch = "main"'),
                                declarations.replace("a" * 40, "a" * 7)]:
                manifest.write_text(declaration, encoding="utf-8")
                with self.assertRaises(RuntimeError):
                    ui_dependencies.ui_packages(graph)


if __name__ == "__main__":
    unittest.main()
