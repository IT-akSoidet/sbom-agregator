"""End-to-end tests with small sealed imports and no project commands."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from sbom_builder.cli import main
from sbom_builder.exporting.reader import digest, inventory
from sbom_builder.exporting.workflow import export_run
from sbom_builder.exporting.reconcile import verify_export
from sbom_builder.importing.workflow import import_files
from sbom_builder.ledger import read_json, write_json_exclusive
from sbom_builder.resolver.storage import read_jsonl
from sbom_builder.resolver.workflow import resolve_components


def library(ref, purl, version=None):
    item = {"type": "library", "name": "same", "bom-ref": ref, "purl": purl}
    if version is not None:
        item["version"] = version
    return item


class ExportWorkflowTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.output = self.root / "output"
        self.catalog = self.root / "pins.json"
        doc = {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
               "metadata": {"tools": {"components": [{"name": "observer", "type": "application",
                            "purl": "pkg:pypi/observer@1"}]}, "lifecycles": [{"phase": "build"}],
                            "component": {"type": "application", "name": "root", "bom-ref": "root",
                                          "purl": "pkg:github/example/root@v1"}},
               "components": [library("a", "pkg:pypi/same@1", "1"), library("a2", "pkg:pypi/same@1", "1"),
                              library("b", "pkg:pypi/same@2"), library("c", "pkg:pypi/same"),
                              library("d", "pkg:deb/debian/same@2.3-4?arch=amd64&epoch=1", "1:2.3-4"),
                              library("e", "pkg:pypi/contradiction@1", "2"),
                              library("f", "pkg:generic/file@1"),
                              {"type": "file", "name": "same", "purl": "pkg:pypi/same@1"}],
               "dependencies": [{"ref": "root", "dependsOn": ["a", "f"]},
                                {"ref": "a", "dependsOn": ["b", "a2"], "provides": ["d"]},
                                {"ref": "a2", "dependsOn": ["b"]}, {"ref": "b", "dependsOn": ["a"]}]}
        write_json_exclusive(self.root / "one.json", doc)
        doc["components"][0]["scope"] = "excluded"
        doc["components"].pop(1)
        doc["dependencies"] = []
        write_json_exclusive(self.root / "two.json", doc)
        source = import_files(self.root, self.root / "imports", input_root=self.root, sboms=["one.json", "two.json"])
        report = resolve_components(self.root, self.root / "resolver", source_runs=[source["directory"]],
                                    input_root=self.root, project_label="demo")
        self.path = Path(report["directory"])
        self.ctx = next(c["id"] for c in report["build_contexts"] if c["label"] == "one.json")
        self.other = next(c["id"] for c in report["build_contexts"] if c["label"] == "two.json")
        self.before = inventory(self.path)
        self.entry = dict(project="demo", run_id=self.path.name, tree_sha256=digest(self.before),
                          build_inventories={self.ctx: {"producer": "observer"}})
        self.pin()

    def pin(self):
        self.catalog.write_text(json.dumps({"schema_version": 1, "accepted": [self.entry]}))

    def export(self, **kw):
        report = export_run(self.path, "demo", self.output, catalog=self.catalog, **kw)
        return Path(report["directory"])

    def test_roundtrip_unknown_conflict_versions_and_edges(self):
        out = self.export()
        self.assertTrue(verify_export(out)["ok"])
        self.assertEqual(self.before, inventory(self.path))
        folder = out / "contexts" / self.ctx
        bom = read_json(folder / "bom.json")
        self.assertNotIn("component", bom["metadata"])
        self.assertEqual(len(bom["components"]), 4)
        self.assertCountEqual([c.get("version") for c in bom["components"]], ["1", "2", None, "1:2.3-4"])
        deb, = [c for c in bom["components"] if c.get("version") == "1:2.3-4"]
        self.assertEqual(deb["purl"], "pkg:deb/debian/same@1%3A2.3-4?arch=amd64")
        self.assertEqual(len({n["bom-ref"] for n in bom["components"]}), 4)
        self.assertEqual(bom["compositions"][0]["aggregate"], "incomplete")
        counts = read_json(folder / "summary.json")["counts"]
        self.assertEqual((counts["dependencies"], counts["provides"], counts["duplicate_edges"]), (2, 1, 1))
        self.assertEqual(counts["conflicts"], 1)
        conflicts = [x for x in read_jsonl(folder / "unresolved.jsonl") if x["outcome"] == "conflict"]
        self.assertEqual({v["value"] for v in conflicts[0]["details"]["version_claims"]}, {"1", "2"})
        self.assertFalse((out / "contexts" / self.other / "bom.json").exists())
        self.assertEqual(read_json(out / "result.json")["status"], "partial")

    def test_explicit_root_needs_identity_and_reviewed_binding(self):
        root = next(r for r in read_jsonl(self.path / "raw/occurrences.jsonl")
                    if r["build_context_id"] == self.ctx and r["role"] == "root")
        self.entry["build_inventories"][self.ctx]["root_occurrence_id"] = root["id"]
        self.pin()
        folder = self.export(build_context=self.ctx) / "contexts" / self.ctx
        bom = read_json(folder / "bom.json")
        ref = bom["metadata"]["component"]["bom-ref"]
        self.assertEqual(len(next(r for r in bom["dependencies"] if r["ref"] == ref)["dependsOn"]), 1)

    def test_two_configs_no_cross_context_claims_or_refs(self):
        self.entry["build_inventories"][self.other] = {"producer": "observer"}
        self.pin()
        out = self.export()
        refs = []
        for ctx in (self.ctx, self.other):
            folder = out / "contexts" / ctx
            nodes = read_json(folder / "bom.json")["components"]
            item = next(n for n in nodes if n["purl"] == "pkg:pypi/same@1")
            self.assertEqual(item.get("scope"), "excluded" if ctx == self.other else None)
            refs.append({n["bom-ref"] for n in nodes})
            for proof in read_jsonl(folder / "provenance.jsonl"):
                self.assertEqual(proof["build_context_id"], ctx)
        self.assertFalse(refs[0] & refs[1])

    def test_stable_replay_without_overwrite(self):
        one, two = self.export(), self.export()
        self.assertNotEqual(one, two)
        self.assertEqual(inventory(one / "contexts"), inventory(two / "contexts"))

    def test_input_tampering_and_unapproved_run(self):
        self.entry["run_id"] = "not-accepted"
        self.pin()
        with self.assertRaises(ValueError):
            self.export()
        self.entry["run_id"] = self.path.name
        self.pin()
        (self.path / "ledger-seal.json").write_text("{}")
        with self.assertRaises(ValueError):
            self.export()
        self.entry["tree_sha256"] = digest(inventory(self.path))
        self.pin()
        with self.assertRaises(ValueError):
            self.export()

    def test_wrong_project_context_spec_or_output(self):
        for opts in ({"build_context": "missing"}, {"spec_version": "1.6"}):
            with self.assertRaises(ValueError):
                self.export(**opts)
        for label, output in (("elsewhere", self.output), ("demo", self.path)):
            with self.assertRaises(ValueError):
                export_run(self.path, label, output, catalog=self.catalog)

    def test_portable_and_provenance_tampering(self):
        out = self.export()
        self.path.rename(self.root / "gone")
        self.assertTrue(verify_export(out)["ok"])
        (out / "contexts" / self.ctx / "provenance.jsonl").write_text("")
        with self.assertRaises(ValueError):
            verify_export(out)

    def test_cli_selected_skipped_and_verification(self):
        args = ["export-cyclonedx", "--resolver-run", str(self.path), "--catalog", str(self.catalog),
                "--project", "demo", "--output", str(self.output), "--build-context", self.other, "--verify"]
        with contextlib.redirect_stdout(io.StringIO()) as buf:
            self.assertEqual(main(args), 0)
            result = json.loads(buf.getvalue())
            self.assertEqual(result["status"], "skipped")
            self.assertEqual(main(["verify-export", "--run", result["directory"]]), 0)
