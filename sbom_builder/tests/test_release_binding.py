import unittest

from sbom_builder.artifacts.workflow import digest
from sbom_builder.exporting.components import properties
from sbom_builder.project_identity import apply_releases


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.links = []
        self.nodes = []
        self.rule = dict(name="leaf", version="1", basis="reviewed release",
                         release="https://github.com/acme/leaf/releases/tag/v1",
                         purl="pkg:github/acme/leaf@v1", source_sha256="a"*64,
                         header_sha256="b"*64, object_sha256="c"*64)
        self.add_copy("d")

    def add_copy(self, binary, source="a"):
        common = dict(name="leaf", version="1", delivery_sha256=binary*64, object_sha256="c"*64)
        claims = [dict(common, sha256="b"*64)]
        proof = dict(common, header_sha256="b"*64, source_sha256=source*64)
        self.links.append(dict(binding="gcc-recorded", version_headers=claims, header_sources=[proof]))
        self.nodes.append(dict(type="library", name="leaf", version="1", purl="pkg:generic/leaf@1",
                               properties=properties(binary_sha256=binary*64,
                                                     version_evidence_sha256=digest(claims))))
        return proof

    def check_rules(self, *rules):
        apply_releases(self.nodes, dict(links=self.links), rules)
        return [n["purl"] for n in self.nodes]

    def test_confirmed_and_multiple_instances(self):
        self.add_copy("e")
        self.add_copy("f", "9")
        other = dict(self.rule, source_sha256="9"*64, purl="pkg:github/other/leaf@v1",
                     release="https://github.com/other/leaf/releases/tag/v1")
        self.assertEqual(self.check_rules(self.rule, other), [self.rule["purl"]]*2 + [other["purl"]])

    def test_name_only(self):
        self.links.clear()
        self.assertEqual(self.check_rules(self.rule), ["pkg:generic/leaf@1"])

    def test_changed_code(self):
        self.links[0]["header_sources"][0]["source_sha256"] = "0"*64
        self.assertEqual(self.check_rules(self.rule), ["pkg:generic/leaf@1"])

    def test_conflict_or_missing_evidence(self):
        for change in (dict(version="2"), dict(release=""), dict(purl="pkg:github/leaf@1"),
                       dict(purl="pkg:github/other/leaf@v1"), dict(header_sha256="0"*64),
                       dict(object_sha256="0"*64), dict(basis="")):
            with self.subTest(change=change):
                self.assertEqual(self.check_rules(dict(self.rule, **change)), ["pkg:generic/leaf@1"])

    def test_ambiguous(self):
        self.assertEqual(self.check_rules(self.rule, self.rule), ["pkg:generic/leaf@1"])

    def test_legacy_cpe_requires_selected_instances(self):
        from sbom_builder.project_identity import apply
        self.add_copy("e", "9")
        for i, node in enumerate(self.nodes):
            node["bom-ref"] = str(i)
        rule = dict(name="leaf", version="1", basis="reviewed instance", refs=["0"],
                    cpe="cpe:2.3:a:acme:leaf:1:*:*:*:*:*:*:*")
        root = dict(name="app", properties=[])
        pack = dict(name="app", deb_sha256="1"*64, libraries=[rule])
        apply(pack, pack, root, self.nodes, {}, {}, {}, {})
        self.assertEqual(self.nodes[0]["cpe"], rule["cpe"])
        self.assertNotIn("cpe", self.nodes[1])
