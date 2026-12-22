import tempfile
import unittest
from pathlib import Path
from sbom_builder.link.provenance import source_fact, source_annotations, attach_facts
from sbom_builder.project_review import classify, summarize


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)

    def source(self, path, text):
        p = self.root / path
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
        return p

    def test_release(self):
        src = self.source("lwrb/lwrb.c", "/*\n * Version: v2.0.3\n */")
        fact = source_fact(src, [], self.root)
        self.assertEqual(fact["version"], "2.0.3")
        signal = dict(name="lwrb", version=None)
        link = dict(source_facts=[dict(fact, delivery_sha256="a")])
        attach_facts(signal, link, dict(sha256="b"))
        self.assertIsNone(signal["version"])
        attach_facts(signal, link, dict(sha256="a"))
        self.assertEqual(signal["version"], "2.0.3")

    def test_conflicting_comments(self):
        src = self.source("lwrb/lwrb.c", "* Version: v2.0.3\n* Version: v3.0.0")
        self.assertNotIn("version", source_fact(src, [], self.root))

    def test_conflicting_code(self):
        signal = dict(name="x", version="1")
        fact = dict(name="x", version="2", path="a.c", delivery_sha256="a")
        attach_facts(signal, dict(source_facts=[fact]), dict(sha256="a"))
        self.assertIsNone(signal["version"])
        self.assertEqual(signal["version_conflict"], ["1", "2"])

    def test_revision(self):
        src = self.source("vendor/jsmn/jsmn.c", "")
        v = self.source("vendor/jsmn/VERSION", "commit " + "a" * 40)
        other = self.source("VERSION", "commit " + "b" * 40)
        fact = source_fact(src, [v, other], self.root)
        self.assertEqual(fact["revision"], "a" * 40)
        self.assertNotIn("version", fact)
        v.write_text(v.read_text() + "\ncommit " + "b" * 40)
        self.assertNotIn("revision", source_fact(src, [v], self.root))

    def test_directory_is_only_hint(self):
        src = self.source("snappy-abcdef0/snappy.c", "")
        fact = source_fact(src, [], self.root)
        self.assertEqual(fact["basis"], "directory-hint")
        self.assertNotIn("version", fact)

    def test_fork(self):
        src = self.source("flb_libco/libco.c", "")
        h = self.source("flb_libco/libco.h", "libco v18 (date)\nco_create(unsigned int, void (*)(void), size_t *);")
        fact = source_fact(src, [h], self.root)
        self.assertEqual(fact["fork_base"], "18")
        self.assertNotIn("version", fact)

    def test_generated(self):
        src = self.source("a.c", "* Generated on today\n * by pycrc v0.9.2,")
        self.assertEqual(source_annotations(src, [], self.root), {"generator": "pycrc 0.9.2"})

    def test_review(self):
        libs = [dict(name="foo", version="1")] * 2
        for v, matches, expected in [(None, [], "missing-observation-version"),
                                     ("1", libs, "multiple-instances"),
                                     ("2", [], "version-mismatch"),
                                     ("1", [], "coordinate-mismatch")]:
            event = dict(name="foo", version=v)
            classify(event, libs, matches)
            self.assertEqual(event["review"]["category"], expected)
            self.assertNotIn("ref", event)

    def test_inconsistent_purl(self):
        doc = dict(metadata=dict(component=dict(type="application", name="a",
                                                version="2", purl="pkg:generic/a@1")),
                   components=[])
        with self.assertRaises(ValueError):
            summarize(doc, [])

    def test_same_object_and_delivery_required(self):
        from sbom_builder.link.provenance import covered_by_signals
        fact = dict(name="co", fork_base="18", path="src.c", sha256="src",
                    object_sha256="obj", delivery_sha256="binary")
        proof = dict(source_fact=fact, binary="/bin", binding="gcc-recorded",
                     source="src.c", source_sha256="src", object_sha256="obj",
                     delivery_sha256="binary")
        item = dict(eligible=True, files=["/bin"], versions=[], proof=[proof])
        signal = dict(name="co", fork_base="18", source_facts=[fact])
        rows = {"/bin": dict(sha256="binary", embedded=[signal])}
        self.assertTrue(covered_by_signals(item, rows))
        proof["object_sha256"] = "other"
        self.assertFalse(covered_by_signals(item, rows))

    def test_same_section_name(self):
        import shutil
        import subprocess
        from sbom_builder.link.retained import sections, code
        if not shutil.which("as") or not shutil.which("objcopy"):
            self.skipTest("binutils required")
        for size in (2, 1):
            obj = self.root / "sample.o"
            subprocess.run(["as", "-o", str(obj)], check=True,
                           input=f'.text\n.byte 1\n.section .other,"a"\n.space {size}\n'.encode())
            subprocess.run(["objcopy", "--rename-section", ".other=.text", str(obj)], check=True)
            data = obj.read_bytes()
            self.assertIsNone(sections(data)[".text"])
            by_size = sections(data, by_size=True)
            self.assertEqual(bool(code(by_size[".text", 1])), size == 2)
