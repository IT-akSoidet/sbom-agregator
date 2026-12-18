import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from sbom_builder.cli import main
from sbom_builder.model import BuildContext


class CLITests(unittest.TestCase):
    def invoke(self, argv):
        output, error = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            code = main(argv)
        return code, output.getvalue(), error.getvalue()

    def test_create_inspect_verify_and_finalize_without_analyzers(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            project = root / "source"
            project.mkdir()
            (project / "input.json").write_text("{}")
            a, b = root / "a.json", root / "b.json"
            a.write_text(json.dumps(BuildContext("a", "one", "local").to_dict()))
            b.write_text(json.dumps(BuildContext("b", "two", "local").to_dict()))
            code, out, err = self.invoke(["init", "--project", str(project), "--output", str(root / "runs"),
                                          "--input", "input.json", "--no-git", "--environment-id", "local",
                                          "--build-context", str(a), "--build-context", str(b)])
            self.assertEqual((code, err), (0, ""))
            metadata = json.loads(out)
            self.assertEqual(metadata["build_contexts"], 2)
            directory = metadata["directory"]
            code, out, err = self.invoke(["inspect", "--run", directory])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["ledger"]["entries"], 0)
            self.assertFalse((Path(directory) / "commands").exists())
            self.assertEqual(self.invoke(["verify", "--run", directory, "--inputs"])[0], 1)
            code, _, err = self.invoke(["verify", "--run", directory, "--inputs", "--environment-id", "local"])
            self.assertEqual(code, 0, err)
            (project / "input.json").write_text("changed")
            code, out, _ = self.invoke(["verify", "--run", directory, "--inputs", "--environment-id", "local"])
            self.assertEqual(code, 2)
            self.assertFalse(json.loads(out)["input_integrity"]["ok"])
            code, out, err = self.invoke(["finalize", "--run", directory, "--status", "partial"])
            self.assertEqual(code, 0, err)
            self.assertEqual(json.loads(out)["status"], "partial")

    def test_missing_project_and_collision_report_errors_without_overwrite(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            code, _, err = self.invoke(["init", "--project", str(root / "missing"), "--output", str(root / "runs")])
            self.assertEqual(code, 1)
            self.assertIn("error", json.loads(err))
            argv = ["init", "--project", str(root), "--output", str(root / "runs"), "--no-git", "--run-id", "same"]
            self.assertEqual(self.invoke(argv)[0], 0)
            original = (root / "runs/same/run.json").read_bytes()
            self.assertEqual(self.invoke(argv)[0], 1)
            self.assertEqual((root / "runs/same/run.json").read_bytes(), original)


if __name__ == "__main__":
    unittest.main()
