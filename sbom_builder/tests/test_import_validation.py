"""Negative/structural cases for import fidelity and graph validation."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sbom_builder.adapters.build.observer import ObserverImporter
from sbom_builder.adapters.source.cyclonedx import CycloneDXImporter
from sbom_builder.model import Assertion, Component, EnvironmentInfo, Evidence, PathRoot, Relationship, Status
from sbom_builder.runner import create_run


class ImportValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.project = self.root / "source"
        self.project.mkdir()

    def source(self, document, *, bytes=None):
        path = self.project / "input.json"
        path.write_bytes(bytes if bytes is not None else json.dumps(document).encode())
        return create_run(self.project, self.root / "runs", inputs=["input.json"],
                          environment=EnvironmentInfo("local"), roots=(PathRoot("captured", "other", "/"),),
                          capture_git=False)

    def bom(self, **fields):
        return {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1, **fields}

    def analyze(self, run):
        importer = CycloneDXImporter(run.context.inputs[0], local_environment_id="local")
        result = importer.analyze(run.context)
        run.ledger.append_many((*result.records, *result.diagnostics, *result.coverage))
        return importer, result

    def test_nested_inventory_root_and_missing_refs_are_preserved_by_pointer(self):
        run = self.source(self.bom(components=[{"type": "library", "name": "x", "bom-ref": "x", "components": [
            {"type": "file", "name": "file"}]}], metadata={"component": {"name": "root", "type": "application", "bom-ref": "root",
                "components": [{"type": "library", "name": "x", "bom-ref": "different"}]}},
                dependencies=[{"ref": "root", "dependsOn": ["x", "different"]}]))
        importer, result = self.analyze(run)
        self.assertTrue(importer.report["schema_valid"])
        self.assertEqual(importer.report["counts"]["inventory_components"], 3)
        self.assertEqual(importer.report["counts"]["root_components"], 1)
        self.assertEqual(importer.report["counts"]["missing_bom_refs"], 1)
        self.assertEqual(importer.report["counts"]["imported_dependency_edges"], 2)
        names = [r for r in result.records if isinstance(r, Component) and r.name == "x"]
        self.assertEqual(len({r.id for r in names}), 2)

    def test_duplicates_and_dangling_refs_do_not_choose_a_candidate(self):
        run = self.source(self.bom(components=[{"name": "x", "type": "library", "bom-ref": "same", "version": v} for v in ["1", "2"]],
            metadata={"component": {"name": "root", "type": "application", "bom-ref": "root"}},
            dependencies=[{"ref": "root", "dependsOn": ["same", "absent"]}]))
        importer, result = self.analyze(run)
        self.assertEqual(importer.report["counts"]["duplicate_bom_ref_keys"], 1)
        self.assertEqual(importer.report["counts"]["skipped_dependency_edges"], 2)
        self.assertEqual(importer.report["counts"]["imported_dependency_edges"], 0)
        self.assertEqual(importer.report["graph"]["dangling_refs"], ["absent"])
        self.assertEqual({r.value for r in result.records if isinstance(r, Assertion) and r.predicate == "cdx:version"}, {"1", "2"})

    def test_cycles_and_duplicate_edge_occurrences_are_kept(self):
        run = self.source(self.bom(components=[{"name": n, "type": "library", "bom-ref": n} for n in ["a", "b"]],
            dependencies=[{"ref": "a", "dependsOn": ["b", "b"]}, {"ref": "b", "dependsOn": ["a"]}]))
        importer, _ = self.analyze(run)
        self.assertEqual(importer.report["graph"]["cycles"], [["a", "b"]])
        self.assertEqual(importer.report["counts"]["unique_dependsOn_edges"], 2)
        self.assertEqual(importer.report["counts"]["imported_dependency_edges"], 3)

    def test_unknown_version_is_opaque_and_unsupported(self):
        document = self.bom(components=[{"name": "x"}]); document["specVersion"] = "99.0"
        importer, result = self.analyze(self.source(document))
        self.assertEqual(result.status, Status.UNSUPPORTED)
        self.assertTrue(any(isinstance(r, Assertion) and r.predicate == "import:opaque-document"
                            and r.value["specVersion"] == "99.0" for r in result.records))

    def test_schema_invalid_component_salvaged_without_guessing_name(self):
        importer, result = self.analyze(self.source(self.bom(components=[{"type": "library", "version": 42}, "broken"])))
        self.assertFalse(importer.report["schema_valid"])
        self.assertEqual(importer.report["counts"]["skipped_components"], 1)
        self.assertTrue(any(isinstance(r, Assertion) and r.predicate == "cdx:version" and r.value == 42 for r in result.records))

    def test_duplicate_json_keys_and_nonfinite_numbers_fail_closed(self):
        for raw in [b'{"bomFormat":"CycloneDX","bomFormat":"other"}', b'{"value":NaN}']:
            with self.subTest(raw=raw):
                _, result = self.analyze(self.source(None, bytes=raw))
                self.assertEqual(result.status, Status.FAILED)

    def test_input_changed_after_capture_cannot_support_claims(self):
        run = self.source(self.bom())
        (self.project / "input.json").write_bytes(b"{}")
        importer, result = self.analyze(run)
        self.assertEqual(result.status, Status.FAILED)
        self.assertFalse(result.records)

    def test_external_bom_links_are_not_invented_as_local_components(self):
        remote = "urn:cdx:123e4567-e89b-12d3-a456-426614174000/1#other"
        run = self.source(self.bom(components=[{"name": "x", "type": "library", "bom-ref": "x"}],
                                   dependencies=[{"ref": "x", "dependsOn": [remote]}]))
        importer, result = self.analyze(run)
        self.assertEqual(importer.report["graph"]["dangling_refs"], [])
        self.assertEqual(importer.report["graph"]["external_refs"], [remote])
        self.assertEqual(importer.report["counts"]["skipped_dependency_edges"], 1)
        self.assertFalse(any(isinstance(r, Component) and r.name == remote for r in result.records))

    def test_properties_and_json_pointer_escaping_are_lossless(self):
        properties = [{"name": "same", "value": "one"}, {"name": "same", "value": "two"}]
        run = self.source(self.bom(components=[{"name": "x", "type": "library", "properties": properties,
                                                "a/b~c": {"nested": [1, 2]}}]))
        _, result = self.analyze(run)
        claims = [r for r in result.records if isinstance(r, Assertion)]
        self.assertEqual(next(r for r in claims if r.predicate == "cdx:properties").to_dict()["value"], properties)
        evidence = {r.id: r for r in result.records if isinstance(r, Evidence)}
        escaped = next(r for r in claims if r.predicate == "cdx:a/b~c")
        self.assertEqual(evidence[escaped.evidence_ids[0]].locator.json_pointer, "/components/0/a~1b~0c")

    def test_input_declared_schema_url_never_loads_from_network(self):
        run = self.source(self.bom(**{"$schema": "https://unavailable.invalid/untrusted.json"}))
        with patch("urllib.request.urlopen", side_effect=AssertionError("offline only")):
            importer, _ = self.analyze(run)
        self.assertTrue(importer.report["schema_valid"])

    def test_observer_invalid_paths_and_timestamps_are_diagnosed_and_retained(self):
        document = {"start": "bad", "stop": "also-bad", "workingDirectory": "/old",
                    "opened": [42, "/old/a"], "executed": []}
        run = self.source(document)
        importer = ObserverImporter(run.context.inputs[0], local_environment_id="local", observation_root_id="captured")
        result = importer.analyze(run.context)
        self.assertFalse(importer.report["schema_valid"])
        self.assertEqual(importer.report["counts"]["opened"], 1)
        self.assertEqual(importer.report["counts"]["skipped_paths"], 1)
        self.assertTrue(any(isinstance(r, Assertion) and r.predicate == "observer:invalid-path" and r.value == 42 for r in result.records))

    def test_observer_duplicates_relative_paths_and_unknown_fields_remain_explicit(self):
        document = {"start": "2026-01-01T00:00:00Z", "stop": "2026-01-01T00:00:01Z",
                    "workingDirectory": "/old", "opened": ["/old/a", "/old/a", "relative.h"],
                    "executed": [], "unknown": {"x": 1}}
        run = self.source(document)
        importer = ObserverImporter(run.context.inputs[0], local_environment_id="local", observation_root_id="captured")
        with patch("sbom_builder.paths.Path.lstat", side_effect=AssertionError("no observed-path filesystem lookup")):
            # Use already verified bytes so input loading itself needs no lookup.
            importer.raw = json.dumps(document).encode()
            result = importer.analyze(run.context)
        self.assertEqual(importer.report["counts"]["opened"], 3)
        self.assertEqual(importer.report["opened_unique"], 2)
        self.assertEqual(importer.report["counts"]["unsupported_constructs"], 1)
        paths = [r for r in result.records if isinstance(r, Assertion) and r.predicate == "observer:opened-path"]
        self.assertEqual(len(paths), 3)
        self.assertIsNone(paths[-1].value["relative_path"])


if __name__ == "__main__":
    unittest.main()
