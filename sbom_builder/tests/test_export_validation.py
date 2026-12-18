import unittest
from sbom_builder.exporting.reader import digest
from sbom_builder.exporting.validation import validate_bom
from sbom_builder.exporting.components import properties
from sbom_builder.importing.schema import errors


class SemanticValidationTests(unittest.TestCase):
    def setUp(self):
        self.identity = dict(project="demo", build_context_id="ctx", resolver_run_id="run", environment_id="env")
        self.ref = "sbom-builder:" + digest(["demo", "ctx", "release"])
        self.node = {"type": "library", "name": "same", "bom-ref": self.ref, "purl": "pkg:pypi/same@1", "version": "1"}
        self.bom = {"$schema": "https://cyclonedx.org/schema/bom-1.7.schema.json", "bomFormat": "CycloneDX",
                    "specVersion": "1.7", "version": 1, "components": [self.node],
                    "metadata": {"lifecycles": [{"phase": "build"}],
                                 "properties": properties(**self.identity, product_presence="unknown", coverage="partial")},
                    "compositions": [{"aggregate": "incomplete", "assemblies": [self.ref], "dependencies": [self.ref]}]}
        self.proof = dict(self.identity, kind="component", bom_ref=self.ref, resolver_component_id="release",
                          rule="admit", explanation="Context-bound", decision={"rule": "r", "explanation": "exact"},
                          sources=[{"claims": [{"reference": {"profile": "sample", "input_sha256": "a" * 64, "locator": 0}}]}])

    def check(self):
        self.proof["component_sha256"] = digest(self.node)
        return validate_bom(self.bom, [self.proof], self.identity)

    def test_valid_document(self):
        self.assertEqual(self.check()["status"], "ok")

    def test_schema_invalid_type(self):
        self.node["type"] = "object"
        with self.assertRaisesRegex(ValueError, "schema"):
            self.check()

    def test_dangling_graph_despite_valid_schema(self):
        self.bom["dependencies"] = [{"ref": self.ref, "dependsOn": ["missing"]}]
        self.assertEqual(errors(self.bom, "bom-1.7.schema.json"), [])
        with self.assertRaisesRegex(ValueError, "endpoint"):
            self.check()

    def test_wrong_version_and_unknown(self):
        for v in ("unknown", "2"):
            self.node["version"] = v
            with self.assertRaises(ValueError):
                self.check()

    def test_cross_context_proof(self):
        self.proof["build_context_id"] = "other"
        with self.assertRaisesRegex(ValueError, "provenance"):
            self.check()

    def test_duplicate_ref(self):
        self.bom["components"].append(dict(self.node, name="different"))
        with self.assertRaisesRegex(ValueError, "bom-ref"):
            self.check()

    def test_cannot_promote_completeness(self):
        self.bom["compositions"][0]["aggregate"] = "complete"
        with self.assertRaises(ValueError):
            self.check()

    def test_schema_version_is_checked_independently(self):
        self.bom["specVersion"] = "1.6"
        with self.assertRaises(ValueError):
            self.check()
