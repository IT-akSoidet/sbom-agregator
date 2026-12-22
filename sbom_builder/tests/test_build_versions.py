import unittest

from sbom_builder.link.headers import enrich, read_version


class Versions(unittest.TestCase):
    def test_components(self):
        text = "#define MY_VERSION_MAJOR 1\n#define MY_VERSION_MINOR 2\n#define MY_VERSION_PATCH 0\n"
        self.assertEqual(read_version(text, "MY", "PATCH"), "1.2.0")
        self.assertIsNone(
            read_version(text + "#define MY_VERSION_MAJOR 3\n", "MY", "PATCH")
        )
        self.assertIsNone(read_version(text, "OTHER", "PATCH"))

    def test_only_unique_recorded_target(self):
        files = {
            p: dict(embedded=[dict(name="foo", version=None)]) for p in ("/x", "/y")
        }
        claim = dict(name="foo", version="1.0")
        link = dict(binding="reconstructed", delivery=["/x"], version_headers=[claim])

        def run():
            enrich(dict(files=files), dict(links=[link]))
            return files["/x"]["embedded"][0]["version"]

        self.assertIsNone(run())
        link["binding"] = "gcc-recorded"
        link["version_headers"].append(dict(name="foo", version="2.0"))
        self.assertIsNone(run())
        link["version_headers"].pop()
        self.assertEqual(run(), "1.0")
        self.assertIsNone(files["/y"]["embedded"][0]["version"])

    def test_project_shared_symbols(self):
        import subprocess
        import tempfile
        from pathlib import Path
        from sbom_builder.artifacts.inventory import scan

        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp)
            subprocess.run(
                [
                    "gcc",
                    "-fPIC",
                    "-shared",
                    "-x",
                    "c",
                    "-",
                    "-o",
                    str(path / "libexample.so"),
                ],
                input=b"int luaJIT_setmode(){return 0;}int luaL_newstate(){return 0;}void lua_close(){}",
                check=True,
            )
            self.assertFalse(scan(path)[0]["/libexample.so"]["embedded"])
            self.assertEqual(
                scan(path, shared=True)[0]["/libexample.so"]["embedded"][0]["name"],
                "luajit",
            )
