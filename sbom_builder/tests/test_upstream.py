import json
from pathlib import Path
import tempfile
import unittest

from sbom_builder import project_identity, upstream
from sbom_builder.artifacts.workflow import digest
from sbom_builder.exporting.components import properties
from sbom_builder.project_review import summarize
from sbom_builder.project_scan import deb_purl


class CatalogTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "rules"
        self.catalog = json.loads((Path(__file__).parents[2] / "examples/upstream.json").read_bytes())
        self.rule = self.catalog["rules"][0]
        self.common = dict(name="leaf", version="1.0", delivery_sha256="d"*64, object_sha256="c"*64)
        self.proof = dict(self.common, source_sha256="a"*64, header_sha256="b"*64)
        self.claim = dict(self.common, sha256="b"*64)

    def evaluate(self, deb="e", arch="amd64", version="1.0", conflicts=(), **props):
        self.path.write_text(json.dumps(self.catalog))
        root = dict(name="pkg", type="application", **{"bom-ref": "root"})
        node = dict(name="leaf", type="library", version=version, **{"bom-ref": "unit"},
                    properties=properties(binary_sha256="d"*64,
                                          version_evidence_sha256=digest([self.claim]), **props))
        doc = dict(metadata=dict(component=root), components=[node])
        link = dict(binding="gcc-recorded", delivery=["bin"], version_headers=[self.claim],
                    header_sources=[self.proof, self.proof])
        result = upstream.apply(self.path, doc, dict(deb_sha256=deb*64), dict(links=[link]),
                                {"bin": dict(sha256="d"*64)}, arch, conflicts)
        summarize(doc, [])
        return result["decisions"][-1]

    def test_build_rebinding(self):
        first = self.evaluate()
        self.assertEqual(self.evaluate(), first)
        self.assertEqual(first["coordinates"]["purl"], self.rule["purl"])
        self.assertEqual(first["cpe_status"], "exact")
        self.assertEqual(len(first["proofs"]), 1)
        self.proof["object_sha256"] = self.claim["object_sha256"] = "9"*64
        self.assertEqual(first["coordinates"], self.evaluate("f")["coordinates"])
        with self.assertRaises(ValueError):
            project_identity.apply(dict(deb_sha256="e"*64), dict(deb_sha256="f"*64),
                                   {}, [], {}, {}, {}, {})

    def test_reject_weak_evidence(self):
        for args in (dict(version=None), dict(version="2"), dict(arch="arm64"),
                     dict(fork_base="fork"), dict(scope="derived"),
                     dict(conflicts=[dict(name="leaf", versions=["1", "2"])])):
            self.assertFalse(self.evaluate(**args)["coordinates"])
        for field, value in (("repository", "other/leaf"), ("source_sha256", "0"*64),
                             ("object_sha256", "1"*64), ("delivery_sha256", "f"*64)):
            old = self.proof
            self.proof = dict(old, **{field: value})
            self.assertFalse(self.evaluate()["coordinates"])
            self.proof = old

    def test_catalog_validation(self):
        for change in (dict(repository="other/leaf"), dict(cpe=self.rule["cpe"].replace(":a:", ":o:")),
                       dict(purl="pkg:github/example/lea%66@v1.0"), dict(purl="pkg:github/example/%ff"),
                       dict(entry=self.rule["entry"].replace("example", "other")), dict(unknown=1)):
            self.catalog["rules"] = [dict(self.rule, **change)]
            with self.assertRaises(ValueError):
                self.evaluate()
        self.catalog["rules"] = [self.rule, dict(self.rule, id="other")]
        with self.assertRaises(ValueError):
            self.evaluate()

    def test_independent_coordinates(self):
        self.rule["entry"] = self.rule["entry"].replace("1.0", "1.1")
        self.assertEqual(self.evaluate()["cpe_status"], "family")
        decision = self.evaluate(scanner_cpe_candidate="different")
        self.assertEqual(decision["conflicts"], ["cpe"])
        self.assertEqual(decision["coordinates"], {"purl": self.rule["purl"]})

    def test_reviewed_alias(self):
        self.rule.update(repository="example/other", purl="pkg:github/example/other@v1.0",
                         release="https://github.com/example/other/releases/tag/v1.0")
        with self.assertRaises(ValueError):
            self.evaluate()
        self.rule["alias_basis"] = "Documented monorepo"
        self.assertEqual(self.evaluate()["coordinates"]["purl"], self.rule["purl"])

    def test_epoch(self):
        version = "2:1.0+build-3~test"
        raw = deb_purl("sample", "libc++", version, "amd64")
        parsed = upstream.checked_purl(raw)
        self.assertEqual((parsed.version, parsed.canonical), (version, raw))

    def test_owner_from_checkout(self):
        import subprocess
        from sbom_builder.link.driver import github_origin
        folder = self.path.parent
        subprocess.run(["git", "init", "-q", str(folder)], check=True)
        for owner in ("example", "fork"):
            subprocess.run(["git", "-C", str(folder), "config", "remote.origin.url",
                            f"git@github.com:{owner}/leaf.git"], check=True)
            self.proof["repository"] = github_origin(folder)
            self.assertEqual(bool(self.evaluate()["coordinates"]), owner == "example")
