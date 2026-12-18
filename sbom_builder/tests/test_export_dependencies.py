import unittest
from sbom_builder.exporting.dependencies import graph


class EdgeTests(unittest.TestCase):
    def setUp(self):
        self.source = {"reference": {"source_run_id": "run", "original_evidence": [{"id": "proof"}]},
                       "id": "u", "status": "declared", "category": "declared-dependency",
                       "details": {"edge": {"subject": "a", "object": "b", "kind": "cdx:dependsOn"},
                                   "rule": "r", "explanation": "original", "subject_component": "x", "object_component": "y"}}
        self.occurrences = {k: {"source_run_id": "run"} for k in "ab"}
        self.refs = {"a": ("A", "x"), "b": ("B", "y")}

    def edges(self):
        return graph([self.source], self.refs, self.occurrences, {"a": "da", "b": "db"})

    def test_no_invented_edges_from_events(self):
        for category in ("dynamic-requirement", "link-input", "archive-extracted", "archive-membership",
                         "map-section-retained", "static-contribution", "build-dependency", "source-relationship"):
            self.source["category"] = category
            self.assertEqual(self.edges(), ([], [], []))

    def test_reject_cross_source_or_missing_endpoint(self):
        self.occurrences["b"]["source_run_id"] = "other"
        self.assertEqual(self.edges()[2][0]["reason"], "endpoint-origin-mismatch")
        del self.refs["a"]
        self.assertEqual(self.edges()[2][0]["reason"], "endpoint-not-exported")

    def test_unverified_relationship_or_missing_proof(self):
        self.source["status"] = "unverified"
        self.assertFalse(self.edges()[0])
        self.source["status"] = "declared"
        self.source["reference"]["original_evidence"] = []
        self.assertFalse(self.edges()[0])

    def test_provides_does_not_become_depends_on(self):
        self.source["details"]["edge"]["kind"] = "cdx:provides"
        self.assertEqual(self.edges()[0], [{"ref": "A", "provides": ["B"]}])
