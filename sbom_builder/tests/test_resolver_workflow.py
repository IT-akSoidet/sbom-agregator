"""Resolver Protocol, immutable input/run boundaries and portable replay."""
import csv
import json
import shutil
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sbom_builder.cli import main
from sbom_builder.importing.workflow import import_files
from sbom_builder.ledger import canonical_bytes, read_json
from sbom_builder.paths import sha256_file
from sbom_builder.resolver.reconcile import verify_resolver_run
from sbom_builder.resolver.sources import normalize_supplement
from sbom_builder.resolver.storage import read_jsonl
from sbom_builder.resolver.workflow import resolve_components


class ResolverWorkflowTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="sbom-resolver-test-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.project = self.root / "project"
        self.project.mkdir()
        self.inputs = self.root / "inputs"
        self.inputs.mkdir()

    def source(self):
        for n in ("one", "two"):
            data = {"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                    "components": [{"type": "library", "bom-ref": "widget", "name": "widget", "version": "1",
                                    "purl": "pkg:github/org/widget@1", "properties": [{"name": "original", "value": n}]}]}
            (self.inputs / (n + ".json")).write_text(json.dumps(data))
        report = import_files(self.project, self.root / "imports", input_root=self.inputs,
                              sboms=["one.json", "two.json"], local_environment_id="capture")
        return Path(report["directory"])

    def run_resolution(self, sources, supplements=()):
        return resolve_components(self.project, self.root / "resolution", source_runs=sources,
                                  input_root=self.root, project_label="arbitrary", supplements=supplements)

    def test_roundtrip_ledger_decisions_and_original_input_hashes(self):
        source = self.source()
        before = {p: sha256_file(p) for p in source.rglob("*") if p.is_file()}
        report = self.run_resolution([source])
        self.assertEqual(report["counts"]["software_merged_occurrences"], 1)
        verified = verify_resolver_run(Path(report["directory"]))
        self.assertTrue(verified["ok"])
        self.assertEqual(verified["source_runs_checked"], 1)
        self.assertEqual({p: sha256_file(p) for p in before}, before)
        self.assertEqual(set(before), {p for p in source.rglob("*") if p.is_file()})
        decisions = list(read_jsonl(Path(report["directory"]) / "raw/decisions.jsonl"))
        proof = next(d for d in decisions if d["outcome"] == "merge")
        old = [e for r in proof["references"] for e in r.get("original_evidence", [])]
        self.assertTrue(old)
        self.assertTrue(all(e["input_sha256"] and e["locator"]["json_pointer"] is not None for e in old))

    def test_repeat_runs_and_duplicate_sources_never_overwrite_or_add_votes(self):
        source = self.source()
        first = self.run_resolution([source])
        original_hash = sha256_file(Path(first["directory"]) / "ledger.jsonl")
        second = self.run_resolution([source, source])
        self.assertNotEqual(first["run_id"], second["run_id"])
        self.assertEqual(second["duplicate_sources_ignored"], 1)
        self.assertEqual(first["counts"], second["counts"])
        self.assertEqual(sha256_file(Path(first["directory"]) / "ledger.jsonl"), original_hash)
        a = Path(first["directory"]) / "raw/components.jsonl"
        b = Path(second["directory"]) / "raw/components.jsonl"
        self.assertEqual(a.read_bytes(), b.read_bytes())

    def test_restore_after_old_runs_and_capture_tree_deleted(self):
        source = self.source()
        report = self.run_resolution([source])
        shutil.rmtree(source.parent)
        shutil.rmtree(self.root / "resolution/captures")
        shutil.rmtree(self.inputs)
        self.assertTrue(verify_resolver_run(Path(report["directory"]))["ok"])

    def test_missing_and_corrupt_sources_are_diagnostics_not_silent_skips(self):
        source = self.source()
        with (source / "ledger.jsonl").open("ab") as stream:
            stream.write(b"truncated")
        report = self.run_resolution([source, self.root / "missing"])
        self.assertEqual(report["status"], "failed")
        self.assertEqual(len(report["source_errors"]), 2)
        self.assertEqual(report["counts"]["source_occurrences"], 0)
        self.assertTrue(verify_resolver_run(Path(report["directory"]))["ok"])

    def test_tampered_projection_or_source_snapshot_is_rejected(self):
        report = self.run_resolution([self.source()])
        raw = Path(report["directory"]) / "raw/components.jsonl"
        raw.write_bytes(raw.read_bytes().replace(b'"version":"1"', b'"version":"2"'))
        with self.assertRaises(ValueError):
            verify_resolver_run(Path(report["directory"]))

    def test_historical_compilation_is_lexical_and_two_builds_remain_separate(self):
        db = self.inputs / "compile_commands.json"
        db.write_text(json.dumps([{"directory": "/old/debian/build", "file": "src/unit.c", "command": "cc -c src/unit.c", "output": "out/unit.o"}]))
        specs = [{"path": str(db), "profile": "compilation-database", "environment_id": "historical-debian", "build_context_id": build}
                 for build in ("build-release", "build-debug")]
        with mock.patch("sbom_builder.paths._walk", side_effect=AssertionError("Historical paths must not be inspected")):
            rows, _, _ = normalize_supplement(db, {"project": "arbitrary", **specs[0]}, sha256_file(db))
        paths = rows[0].claims[0].value["paths"]
        self.assertIsNone(paths["source"]["resolved_path"])
        self.assertEqual(paths["source"]["environment_id"], "historical-debian")
        report = self.run_resolution([], specs)
        self.assertEqual(report["counts"]["compilation_units"], 2)
        self.assertEqual(len(report["build_contexts"]), 2)
        self.assertTrue(verify_resolver_run(Path(report["directory"]))["ok"])

    def test_header_rows_and_package_versions_preserve_csv_provenance(self):
        path = self.inputs / "headers.csv"
        with path.open("w", newline="") as stream:
            writer = csv.DictWriter(stream, fieldnames=["dependency", "object_target", "package_owner", "package_version", "package_architecture"])
            writer.writeheader()
            writer.writerows([{"dependency": "/usr/include/widget.h", "object_target": "a.o", "package_owner": "libwidget-dev", "package_version": "1:2-3.debian4", "package_architecture": "amd64"},
                             {"dependency": "/usr/include/other.h", "object_target": "b.o", "package_owner": "libwidget-dev", "package_version": "1:2-3.debian4", "package_architecture": "amd64"}])
        spec = {"path": str(path), "profile": "header-dependencies", "environment_id": "target", "build_context_id": "compile"}
        report = self.run_resolution([], [spec])
        self.assertEqual(report["counts"]["source_occurrences"], 1)
        rows = list(read_jsonl(Path(report["directory"]) / "raw/occurrences.jsonl"))
        value = rows[0]["claims"][0]["value"]
        self.assertEqual(value["csv_rows"], [2, 3])
        self.assertFalse(value["ownership_content_verified"])
        self.assertTrue(verify_resolver_run(Path(report["directory"]))["ok"])

    def test_windows_compilation_paths_require_explicit_foreign_style(self):
        path = self.inputs / "windows.json"
        path.write_text(json.dumps([{"directory": "C:\\recorded\\build", "file": "src\\unit.cpp", "arguments": ["cl", "/c", "src\\unit.cpp"]}]))
        spec = {"project": "arbitrary", "path": str(path), "profile": "compilation-database", "environment_id": "recorded-windows",
                "build_context_id": "debug", "path_style": "windows"}
        rows, _, _ = normalize_supplement(path, spec, sha256_file(path))
        reference = rows[0].claims[0].value["paths"]["source"]
        self.assertEqual(reference["relative_path"], "src/unit.cpp")
        self.assertIsNone(reference["resolved_path"])

    def test_unsupported_source_is_distinct_from_an_empty_successful_input(self):
        file = self.inputs / "unsupported.json"
        file.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "9.9", "components": []}))
        source = import_files(self.project, self.root / "imports", input_root=self.inputs,
                              sboms=[file.name], local_environment_id="capture")
        report = self.run_resolution([source["directory"]])
        self.assertEqual(report["status"], "unsupported")
        self.assertGreater(report["counts"]["unsupported_source_diagnostics"], 0)
        self.assertTrue(verify_resolver_run(Path(report["directory"]))["ok"])

    def test_cli_catalog_and_portable_verification(self):
        source = self.source()
        catalog = self.root / "catalog.json"
        catalog.write_text(json.dumps({"schema_version": 1, "projects": [{"label": "sample", "project": "project",
                                      "source_runs": [str(source)], "supplements": []}]}))
        with mock.patch("sys.stdout"):
            code = main(["resolve-components", "--catalog", str(catalog), "--input-root", str(self.root),
                         "--output", str(self.root / "cli"), "--verify"])
        self.assertEqual(code, 0)
        run = next((self.root / "cli/sample/runs").iterdir())
        with mock.patch("sys.stdout"):
            self.assertEqual(main(["verify-resolution", "--run", str(run)]), 0)


if __name__ == "__main__":
    unittest.main()
