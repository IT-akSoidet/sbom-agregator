import hashlib
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from sbom_builder.link.source_match import SourceCatalog, fragment, windows


class TestCatalog(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = self.root / "test.c"
        self.code = b"".join(
            b"int function_%d(int n){return n + %d;}\n" % (i, i) for i in range(60)
        )
        self.raw = b"/* Example Developer */\n" + self.code
        self.src.write_bytes(self.raw)
        self.entry = dict(
            project="Example",
            path="impl.c",
            kind="tag",
            ref="v1",
            credit="Example Developer",
            sha256=hashlib.sha256(self.raw).hexdigest(),
            windows=sorted(windows(self.raw)),
        )

    def catalog(self, *items):
        path = self.root / "catalog.json"
        path.write_text(json.dumps(list(items)))
        return SourceCatalog(path)

    def test_credit_is_not_version(self):
        self.src.write_bytes(self.raw + b"int custom;")
        c = self.catalog(self.entry, dict(self.entry, ref="v2"))
        hits = c.evidence(self.src, [], self.root)
        self.assertEqual(hits[0]["matching_references"], 2)
        self.assertFalse(hits[0]["exact_file"])
        item = dict(
            name="wrap",
            eligible=True,
            identified=False,
            files=["/bin/x"],
            proof=[dict(source_matches=hits)],
        )
        self.assertEqual(fragment(item)["status"], "corroborated")
        self.assertNotIn("version", fragment(item))
        self.assertIsNone(fragment(dict(item, eligible=False)))
        hits[0]["direct"] = False
        self.assertIsNone(fragment(item))
        self.src.write_bytes(self.code)
        item["proof"][0]["source_matches"] = c.evidence(self.src, [], self.root)
        self.assertEqual(fragment(item)["status"], "candidate")

    def test_multiple_families_or_no_code(self):
        self.assertIsNone(
            self.catalog(self.entry, dict(self.entry, project="Other")).match(self.src)
        )
        self.src.write_bytes(b"/* Example Developer */ int x;")
        self.assertIsNone(self.catalog(self.entry).match(self.src))
        with self.assertRaises(ValueError):
            self.catalog(dict(self.entry, sha256="?"))
