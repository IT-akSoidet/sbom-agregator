import unittest

from sbom_builder.exporting.components import checked_purl, local_fields
from sbom_builder.exporting.policy import admission
from sbom_builder.resolver.coordinates import parse_purl


class ComponentTests(unittest.TestCase):
    def setUp(self):
        self.purl = "pkg:deb/debian/name@2:1.0-3?distro=x&arch=arm64#src/inc"
        self.o = {"id": "o", "name": "name", "domain": "software", "role": "inventory",
                  "source_status": "partial", "sha256": None, "claims": []}
        self.r = {"id": "r", "domain": "software", "identity_id": "id", "conflict_ids": [],
                  "version": "2:1.0-3", "version_status": "declared", "version_kind": "distro-binary",
                  "coordinate": {"kind": "purl", "canonical": parse_purl(self.purl).canonical}}
        self.add("cdx:purl", self.purl)
        self.add("cdx:type", "library")

    def add(self, name, value, status="declared"):
        self.o["claims"].append({"predicate": name, "value": value, "status": status})

    def test_epoch_qualifiers_and_subpath(self):
        item, arch = local_fields(self.o, self.r)
        self.assertEqual(arch, "arm64")
        self.assertEqual(item["purl"], "pkg:deb/debian/name@2%3A1.0-3?arch=arm64&distro=x#src/inc")
        self.assertEqual(item["version"], "2:1.0-3")

    def test_bad_purls(self):
        for value in ("pkg:generic/foo@1", "pkg:pypi/no space", "pkg:deb/foo@1", "pkg:pypi/bad%zz",
                      "pkg:npm/x?v=1&v=2", "pkg:pypi/x#../y", "pkg:pypi/x@a@b", "pkg:pypi/x@"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                checked_purl(value)

    def test_constraints_and_unknown_do_not_leak_into_purl_or_version(self):
        for value, kind in (("unknown", "git-reference"), ("latest", "tool-reported"),
                            (">=2", "constraint"), ("3", "abi-api"), ("25.0", "build-context")):
            purl = "pkg:github/example/name@" + value
            self.o["claims"][0]["value"] = parse_purl(purl).canonical
            self.r["coordinate"]["canonical"] = parse_purl(purl).canonical
            row, _ = local_fields(self.o, dict(self.r, version=value, version_kind=kind))
            self.assertNotIn("version", row)
            self.assertNotIn("purl", row)

    def test_purl_mismatch_rejected(self):
        with self.assertRaises(ValueError):
            local_fields(self.o, dict(self.r, version="1"))

    def test_hash_not_transferred_from_source_or_candidate(self):
        self.add("cdx:hashes", [{"alg": "SHA-256", "content": "a" * 64}])
        self.o["sha256"] = "b" * 64
        self.assertNotIn("hashes", local_fields(self.o, self.r)[0])
        self.add("artifact:verified-content", "b" * 64, "resolved")
        self.assertEqual(local_fields(self.o, self.r)[0]["hashes"][0]["content"], "b" * 64)

    def test_exact_cpe_needs_resolution(self):
        cpe = "cpe:2.3:a:vendor:name:1:*:*:*:*:*:*:*"
        self.add("cdx:cpe", cpe)
        release = dict(self.r, version="1", coordinate={"kind": "cpe", "raw": cpe})
        with self.assertRaises(ValueError):
            local_fields(self.o, release)
        self.add("identity:cpe", cpe, "resolved")
        self.assertEqual(local_fields(self.o, release)[0]["cpe"], cpe)

    def test_untyped_software_not_guessed(self):
        self.o["claims"].pop()
        with self.assertRaises(ValueError):
            local_fields(self.o, self.r)

    def admit(self, **kw):
        return admission(self.o, {"category": "source-declared", "status": "declared"}, self.r,
                         "reviewed-build-inventory", kw, set())[0]

    def test_explicit_build_tool_separate_from_generator(self):
        self.assertEqual(self.admit(build_tool_occurrence_ids=["o"]), "build-tool")
        self.o["role"] = "tool"
        self.assertIsNone(self.admit(build_tool_occurrence_ids=["o"]))

    def test_runtime_requires_source_claim(self):
        self.assertEqual(self.admit(), "build-inventory-declaration")
        self.add("cdx:scope", "required")
        self.assertEqual(self.admit(), "runtime-declaration")

    def test_file_name_and_conflict_do_not_form_software(self):
        for domain in ("artifact", "archive-member", "compilation-unit"):
            self.o["domain"] = domain
            self.assertIsNone(self.admit())
        self.o["domain"] = "software"
        self.r["conflict_ids"] = ["conflict"]
        self.assertIsNone(self.admit())
