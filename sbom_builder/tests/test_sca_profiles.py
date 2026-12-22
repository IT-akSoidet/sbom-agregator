from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from sbom_builder.link.inline import candidates, retained, signatures
from sbom_builder.project_identity import apply, coordinates


class ProfileTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.src = self.root / "main.c"
        self.header = self.root / "uthash.h"
        self.header.write_text("""#define UTHASH_VERSION 2.3.0
#define HASH_ADD(x) 0xa0111fe1u
#define HASH_FIND(x) 0xfeedbeefu
""")
        self.src.write_text("HASH_ADD(x); HASH_FIND(x);")

    def test_require_active_macro(self):
        args = (self.src, [self.header], self.root)
        self.assertIsNone(next(signatures(*args, []))["version"])
        self.assertEqual(next(signatures(*args, ["#define UTHASH_VERSION 2.3.0"]))["version"], "2.3.0")

    def test_include_or_comment_insufficient(self):
        self.src.write_text('#include "uthash.h"\n/* HASH_ADD(x); HASH_FIND(x); */')
        self.assertEqual(list(signatures(self.src, [self.header], self.root, [])), [])

    def test_both_markers_same_offset(self):
        hint = next(signatures(self.src, [self.header], self.root, []))
        data = bytes.fromhex("e11f11a0efbeedfe")
        section = dict(offset=6, size=8)
        obj = bytes(5) + b"\x01" + data
        self.assertTrue(retained(hint, obj, section, data))
        self.assertFalse(retained(hint, obj, section, data[:4]))
        self.assertFalse(retained(hint, obj, section, data[::-1]))

    def test_unknown_vendor_header_is_review_only(self):
        h = self.root / "vendor/other.h"
        h.parent.mkdir()
        h.write_text("static inline int leaf(int x){return x;}")
        self.src.write_text("int main(){return leaf(42);}")
        self.assertEqual(next(candidates(self.src, [h], self.root, {}))["calls"], ["leaf"])
        self.assertFalse(list(signatures(self.src, [h], self.root, [])))

    def test_coordinates_require_exact_version(self):
        for value in [dict(purl="pkg:github/owner/foo@2"), dict(purl="pkg:github/owner/bar@1"),
                      dict(cpe="cpe:2.3:a:vendor:foo:*:*:*:*:*:*:*:*")]:
            with self.assertRaises(ValueError):
                coordinates(dict(name="foo", version="1"), dict(version="1", basis="review", **value))

    def test_wrong_deb(self):
        with self.assertRaises(ValueError):
            apply(dict(name="n", deb_sha256="b"*64), dict(deb_sha256="a"*64), dict(name="n"),
                  [], defaultdict(set), {}, {}, {})

    def test_changed_source_refuses_ancestor(self):
        manifest = dict(deb_sha256="a"*64)
        pack = dict(**manifest, name="n", origins=[dict(unit="test", sources=["a"*64])])
        item = dict(name="test", eligible=True, proof=[dict(source_sha256="b"*64)])
        with self.assertRaises(ValueError):
            apply(pack, manifest, dict(name="n", properties=[]), [], defaultdict(set), {}, {},
                  dict(components=[item]))
