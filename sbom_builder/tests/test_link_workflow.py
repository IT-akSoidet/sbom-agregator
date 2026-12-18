import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr
from pathlib import Path
from unittest.mock import patch

from sbom_builder.cli import main
from sbom_builder.link.workflow import analyze_link_maps
from sbom_builder.model import Artifact, Assertion, Evidence
from sbom_builder.runner import RunSession

MAP = """Archive member included to satisfy reference by file (symbol)

lib.a(used.o)                   main.o (needed)
Discarded input sections
 .text.dead 0x0 0x10 lib.a(used.o)
Linker script and memory map
LOAD main.o
LOAD lib.a
 .text.needed 0x1000 0x10 lib.a(used.o)
OUTPUT(out.elf elf64-x86-64)
Cross Reference Table

Symbol                                            File
needed                                            lib.a(used.o)
                                                  main.o
"""


class LinkWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.project = self.base / "project"; self.project.mkdir()
        self.map = self.base / "input.map"; self.map.write_text(MAP)
        self.scope = {"map": str(self.map), "link_cwd": "/old/source/build", "source_root": "/old/source", "source_environment_id": "old"}

    def test_map_only_preserves_unresolved_paths_phases_and_provenance(self):
        report = analyze_link_maps(self.project, self.base / "results", scopes=[self.scope])
        self.assertEqual(report["status"], "partial")
        scope = report["scopes"][0]
        self.assertEqual(scope["binding"]["status"], "unverified")
        self.assertEqual(scope["counts"]["archive-selected"], 1)
        run = RunSession.load(Path(report["directory"]))
        records = run.ledger.read()
        artifacts = [r for r in records if isinstance(r, Artifact)]
        self.assertTrue(any(r.path.raw_path == "/old/source/build/main.o" for r in artifacts))
        claims = [r for r in records if isinstance(r, Assertion)]
        self.assertTrue(any(r.predicate == "link:link-input" and r.value["phase"] == "presented-to-linker" for r in claims))
        self.assertTrue(any(r.predicate == "link:archive-selected" and r.value["phase"] == "extracted-from-archive" for r in claims))
        self.assertTrue(any(r.predicate == "link:input-sections" for r in claims))
        evidence = [r for r in records if isinstance(r, Evidence) and r.path.raw_path == self.map.name]
        self.assertTrue(evidence)
        self.assertTrue(all(r.input_sha256 == scope["map_sha256"] for r in evidence))
        self.assertTrue(all(r.build_context_id == scope["build_context_id"] for r in evidence))
        self.assertTrue(any(r.locator.line_start == 3 for r in evidence))

    def test_missing_map_and_unsupported_dialect_are_distinct(self):
        missing = analyze_link_maps(self.project, self.base / "results", scopes=[{**self.scope, "map": self.base / "missing"}])
        self.assertEqual(missing["status"], "unavailable")
        self.map.write_text("VMA LMA Size Align Out In Symbol\n")
        unsupported = analyze_link_maps(self.project, self.base / "results", scopes=[self.scope])
        self.assertEqual(unsupported["status"], "unsupported")
        self.assertNotEqual(missing["run_id"], unsupported["run_id"])

    def test_metadata_only_analysis_probes_do_not_execute_commands(self):
        with patch("sbom_builder.runner.RunSession.execute", side_effect=AssertionError("Offline parser cannot execute")):
            result = analyze_link_maps(self.project, self.base / "results", scopes=[self.scope])
        self.assertEqual(result["scopes"][0]["counts"]["link-input"], 2)

    def test_source_race_is_detected_before_manifest(self):
        from sbom_builder.link import workflow
        original = workflow.create_run
        def change_before_run(*args, **kwargs):
            self.map.write_text(MAP + "\n")
            return original(*args, **kwargs)
        with patch("sbom_builder.link.workflow.create_run", side_effect=change_before_run):
            report = analyze_link_maps(self.project, self.base / "results", scopes=[self.scope])
        self.assertFalse(report["input_hashes_unchanged"])

    def test_cli_with_context_file_and_bad_scope(self):
        config = self.base / "scope.json"
        config.write_text(json.dumps(self.scope))
        output, error = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            code = main(["analyze-link-map", "--project-root", str(self.project), "--scope", str(config), "--output", str(self.base / "results")])
        self.assertEqual((code, error.getvalue()), (0, ""))
        self.assertTrue(Path(json.loads(output.getvalue())["report"]).is_file())
        with self.assertRaises(ValueError):
            analyze_link_maps(self.project, self.base / "results", scopes=[{**self.scope, "guess_package": True}])

    def test_map_report_schema_and_snapshot_tampering(self):
        from sbom_builder.link.reconcile import verify_link_run
        from sbom_builder.link.validation import validate_link_report
        from sbom_builder.validation import ValidationError
        result = analyze_link_maps(self.project, self.base / "results", scopes=[self.scope])
        validate_link_report(result)
        with self.assertRaises(ValidationError): validate_link_report({**result, "status": "success"})
        with self.assertRaises(ValidationError): validate_link_report({**result, "unexpected": True})
        self.assertTrue(verify_link_run(result["directory"])["ok"])
        raw_file = next((Path(result["directory"]) / "raw").glob("*.data"))
        raw_file.write_bytes(b"corrupt")
        with self.assertRaises(ValueError): verify_link_run(result["directory"])


if __name__ == "__main__": unittest.main()
