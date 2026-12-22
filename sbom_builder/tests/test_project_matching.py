import unittest

from sbom_builder.link.retained import attribution
from sbom_builder.project_scan import deb_purl, same_coordinate


class PackageMatch(unittest.TestCase):
    def setUp(self):
        self.node = dict(
            name="liba",
            version="2:1.0+1",
            purl=deb_purl("astra", "liba", "2:1.0+1", "amd64"),
        )
        self.purl = "pkg:deb/debian/liba@2:1.0+1?distro=astra-1.8_x86-64&arch=amd64"

    def test_equivalent(self):
        for p in (
            self.purl,
            self.node["purl"],
            self.purl.replace("+", "%2B"),
            self.node["purl"].replace("%3A", ":"),
        ):
            self.assertTrue(same_coordinate(self.node, dict(self.node, purl=p)))

    def test_incompatible(self):
        for a, b in (
            ("2:", ""),
            ("+", "%20"),
            ("amd64", "arm64"),
            ("x86-64", "arm64"),
            ("debian", "ubuntu"),
            ("astra", "astraother"),
            ("astra", "debian"),
            ("liba", "libb"),
            ("1.0", "1%GG"),
            ("&arch=amd64", ""),
            ("distro=astra-1.8_x86-64&", ""),
        ):
            with self.subTest(a=a, b=b):
                self.assertFalse(
                    same_coordinate(
                        self.node, dict(self.node, purl=self.purl.replace(a, b))
                    )
                )
        for suffix in ("&ARCH=amd64", "&repository_url=other", "#file"):
            self.assertFalse(
                same_coordinate(self.node, dict(self.node, purl=self.purl + suffix))
            )
        self.assertFalse(same_coordinate(self.node, dict(self.node, version=None)))

    def test_credit(self):
        for line, name in (
            ("https://github.com/team/libA/tree/main", "libA"),
            ("This file is part of libA.", "libA"),
            ("Unit was written by Jane Doe, public domain", "Unit"),
            ("Code taken from https://github.com/team/libA/blob/main/a.c", "libA"),
        ):
            self.assertEqual(attribution("unit", "/* " + line + " */")[0], name)

    def test_unrelated(self):
        for line in (
            "See https://github.com/team/libA",
            "https://github.com/team/libA/blob/main/COPYRIGHT",
            "This file is part of libA.\nThis file is part of libB.",
            "https://github.com/a/lib\nCode taken from https://github.com/b/lib",
        ):
            self.assertEqual(attribution("unit", "/* " + line + " */"), (None, None))
