"""Small end-to-end checks for the normal Resolver → CycloneDX path."""
import json
from pathlib import Path
import tempfile
import unittest

from sbom_builder.binary.workflow import analyze_binaries
from sbom_builder.exporting.reader import inventory, digest
from sbom_builder.exporting.reconcile import verify_export
from sbom_builder.exporting.workflow import export_run
from sbom_builder.importing.workflow import import_files
from sbom_builder.ledger import read_json
from sbom_builder.resolver.workflow import resolve_components
from sbom_builder.tests.test_binary_formats import elf_fixture


class AggregateExportTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.tree = self.root/"tree"
        (self.tree/"lib").mkdir(parents=True)
        (self.tree/"a").write_bytes(elf_fixture())
        (self.tree/"lib/real.so").write_bytes(elf_fixture().replace(b"libexample.so.7",b"libmissing.so.2"))
        (self.tree/"lib/libexample.so.7").symlink_to("real.so")
        binary = analyze_binaries(self.tree, self.root/"elf", scopes=[
            {"path":self.tree, "label":"test", "environment_id":"offline-fixture"}])
        for producer in ("syft", "trivy"):
            data = {"bomFormat":"CycloneDX","specVersion":"1.7","version":1,
                    "metadata":{"tools":{"components":[{"name":producer,"type":"application"}]}},
                    "components":[{"type":"library","name":"example","version":"1",
                                   "purl":"pkg:deb/debian/example@1","bom-ref":"test"}]}
            (self.root/(producer+".json")).write_text(json.dumps(data))
        source = import_files(self.root, self.root/"import", input_root=self.root, sboms=["syft.json","trivy.json"])
        report = resolve_components(self.tree, self.root/"resolved", project_label="p",input_root=self.root,
                                    source_runs=[source["directory"],binary["directory"]])
        self.run_dir = Path(report["directory"])
        self.pins = self.root/"pins.json"
        self.pins.write_text(json.dumps({"schema_version":1,"accepted":[{"project":"p",
            "run_id":self.run_dir.name,"tree_sha256":digest(inventory(self.run_dir))}]}))
        self.config = self.root/"profile.json"
        self.config.write_text(json.dumps({"offline-fixture":{"root":"tree"}}))

    def export(self):
        result = export_run(self.run_dir,"p",self.root/"exports",catalog=self.pins,binary_profile=self.config)
        return Path(result["directory"])

    def test_graph_uses_resolver_and_replay_is_portable(self):
        out = self.export()
        groups = [json.loads(l) for l in (out/"inventory-groups.jsonl").read_text().splitlines()]
        self.assertEqual(len(groups),1)
        self.assertEqual({s["analyzer"] for s in groups[0]["sources"]},{"syft","trivy"})
        bom, = (out/"contexts").glob("*/bom.json")
        doc = read_json(bom)
        self.assertEqual(len(doc["components"]),3)
        self.assertEqual(len(doc["dependencies"]),1)
        manifest = read_json(bom.parent/"manifest.json")
        row, = [r for r in manifest["requirements"] if r["source"]=="/a"]
        self.assertEqual(row["target"],"/lib/real.so")
        uses = [json.loads(l) for l in (self.run_dir/"raw/usages.jsonl").read_text().splitlines()]
        self.assertIn(row["resolver_usage_id"],{u["id"] for u in uses if u["category"]=="dynamic-requirement"})
        self.assertEqual(read_json(bom.parent/"summary.json")["counts"]["included_occurrences"],3)
        (self.tree/"a").unlink()
        self.assertTrue(verify_export(out)["ok"])
        evidence = bom.parent/"binary-input.json"
        data = read_json(evidence)
        data["library_dirs"] = ["/other"]
        evidence.write_text(json.dumps(data))
        with self.assertRaisesRegex(ValueError,"observation digest"):
            verify_export(out)

    def test_changed_binary_does_not_get_accepted(self):
        (self.tree/"a").write_bytes(elf_fixture(bits=32))
        with self.assertRaisesRegex(ValueError,"differs"):
            self.export()
