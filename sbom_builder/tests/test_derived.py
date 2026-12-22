import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from sbom_builder.derived import export_origins
from sbom_builder.derived_vdr import collect, observations
from sbom_builder.project_identity import reviewed_ancestor


class DerivedTests(unittest.TestCase):
    def test_revision(self):
        uid = "a" * 40
        rule = dict(name="original", version=uid, basis="import",
                    purl="pkg:github/example/original@" + uid)
        node = reviewed_ancestor(rule)
        self.assertNotIn("version", node)
        self.assertEqual(node["pedigree"]["commits"], [{"uid": uid}])
        with self.assertRaises(ValueError):
            reviewed_ancestor(dict(rule, cpe="invalid"))
        with self.assertRaises(ValueError):
            reviewed_ancestor(dict(rule, version="unknown"))

    def test_changed_elf(self):
        item = dict(name="fork", eligible=True, files=["elf"],
                    fragment=dict(status="candidate", family="base"),
                    proof=[dict(binary="elf", delivery_sha256="b"*64)])
        with TemporaryDirectory() as tmp, self.assertRaises(ValueError):
            export_origins(Path(tmp), dict(components=[]), dict(components=[item]),
                           {"elf": dict(sha256="a"*64)}, {}, True)

    def setUp(self):
        self.base = dict(name="lib", version="1", purl="pkg:generic/lib@1")
        self.sent = self.doc("before")
        self.dt = self.doc("after")
        self.vdr = dict(self.dt, vulnerabilities=[dict(id="CVE-test", affects=[dict(ref="after")])])

    def doc(self, ref):
        return dict(metadata=dict(component=dict(name="project")),
                    components=[{**self.base, "bom-ref": ref}])

    def test_forks_and_repeated_observations(self):
        rows = [dict(local_ref=fork, build="build", search_ref="before", upstream="lib",
                     release="1", revision="", cpe="", purl=self.base["purl"],
                     elf=elf, elf_sha256="a"*64, evidence="link")
                for fork in ("one", "two") for elf in ("a", "b")]
        groups = {}
        for source in ("A", "A", "B"):
            collect(groups, rows, self.sent, self.dt, self.vdr, source)
        self.assertEqual(len(groups), 2)
        for group in groups.values():
            self.assertEqual(len(group["links"]), 2)
            self.assertEqual(len(group["sources"]), 2)

    def test_ambiguous_ancestors_and_wrong_export(self):
        for bad in (self.doc("unrelated"), dict(self.dt, metadata=dict(component=dict(name="other")))):
            with self.assertRaises(ValueError):
                list(observations(self.sent, bad, self.vdr))
        self.sent["components"].extend(self.doc("other")["components"])
        with self.assertRaises(ValueError):
            list(observations(self.sent, self.dt, self.vdr))

    def test_returned_project_ref_mismatch(self):
        wrong = dict(self.vdr, metadata=dict(component={"name": "project", "bom-ref": "other"}))
        with self.assertRaises(ValueError):
            list(observations(self.sent, self.dt, wrong))

    def test_release_and_versionless_candidate(self):
        from sbom_builder.derived import diagnostic
        from sbom_builder.importing.schema import errors
        node = reviewed_ancestor(dict(name="lib", version="1", basis="import",
                                      purl=self.base["purl"].replace("generic/", "github/org/")))
        for spec in ("1.6", "1.7"):
            doc = diagnostic("a"*64, spec, {"id": {**node, "bom-ref": "id"}})
            self.assertFalse(errors(doc, "bom-" + spec + ".schema.json"))
        with self.assertRaises(ValueError):
            reviewed_ancestor(dict(name="lib", basis="similarity", cpe="invalid"))
