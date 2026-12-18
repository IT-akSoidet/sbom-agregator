import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path

from sbom_builder.cli import main
from sbom_builder.importing.reconcile import verify_persisted
from sbom_builder.importing.workflow import import_files


class ImportWorkflowTests(unittest.TestCase):
    def test_cli_writes_new_runs_snapshots_and_validates_recovered_values(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            project = root / "project"
            project.mkdir()
            source = root / "sample.cdx.json"
            raw = b'{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[{"type":"library","name":"x","version":"1"}]}'
            source.write_bytes(raw)
            arguments = ["import-files", "--project", str(project), "--output", str(root / "runs"),
                         "--input-root", str(root), "--sbom", source.name, "--environment-id", "local"]
            runs = []
            for _ in range(2):
                stdout, stderr = io.StringIO(), io.StringIO()
                with redirect_stdout(stdout), redirect_stderr(stderr):
                    self.assertEqual(main(arguments), 0, stderr.getvalue())
                result = json.loads(stdout.getvalue())
                directory = Path(result["directory"])
                runs.append(directory)
                self.assertTrue(verify_persisted(directory)["ok"])
                snapshots = json.loads((directory / "raw-snapshots.json").read_text())["inputs"]
                self.assertEqual((directory / snapshots[0]["snapshot"]).read_bytes(), raw)
            self.assertNotEqual(*runs)
            self.assertEqual(source.read_bytes(), raw)

    def test_invalid_json_keeps_raw_snapshot_and_failed_status(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "broken.json").write_bytes(b'{"broken":')
            result = import_files(root, root / "runs", input_root=root, sboms=["broken.json"])
            self.assertEqual(result["status"], "failed")
            self.assertEqual(result["inputs"][0]["status"], "failed")
            self.assertTrue(verify_persisted(Path(result["directory"]))["ok"])

    def test_unknown_version_is_preserved_and_marked_unsupported(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "future.json").write_text('{"bomFormat":"CycloneDX","specVersion":"99.0"}')
            report = import_files(root, root / "runs", input_root=root, sboms=["future.json"])
            self.assertEqual(report["status"], "unsupported")
            self.assertTrue(verify_persisted(Path(report["directory"]))["ok"])


if __name__ == "__main__":
    unittest.main()
