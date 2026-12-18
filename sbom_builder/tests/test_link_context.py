import hashlib
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sbom_builder.link.command import inspect_command
from sbom_builder.link.paths import LinkPaths
from sbom_builder.model import PathRoot


class LinkContextTests(unittest.TestCase):
    def test_driver_forwarding_response_expansion_and_flag_state(self):
        files = {"outer.rsp": b"--gc-sections @nested.rsp --push-state --whole-archive liball.a --pop-state",
                 "nested.rsp": b"--as-needed -Map 'maps/with space.map' -o 'out/with space'"}
        result = inspect_command(["cc", "-Wl,@outer.rsp", "-Xlinker", "--no-as-needed"], lambda n: (files[n], {"name": n}))
        self.assertEqual(result["map_arguments"], ["maps/with space.map"])
        self.assertEqual(result["output_arguments"], ["out/with space"])
        self.assertEqual(result["final_flag_state"], {"whole_archive": None, "as_needed": False, "gc_sections": True})
        self.assertEqual(result["response_files"][1]["sha256"], hashlib.sha256(files["nested.rsp"]).hexdigest())
        self.assertEqual(result["errors"], [])

    def test_missing_cyclic_and_malformed_response_files(self):
        def reader(name):
            if name == "loop": return b"@loop", {}
            if name == "bad": return b"'unterminated", {}
            raise FileNotFoundError(name)
        result = inspect_command(["ld", "@loop", "@missing", "@bad"], reader)
        self.assertEqual(len(result["errors"]), 3)
        self.assertEqual(result["argv"], ["ld", "@loop", "@missing", "@bad"])

    def test_gc_sections_is_global_across_push_pop_and_defaults_unknown(self):
        result = inspect_command(["ld", "--push-state", "--gc-sections", "--whole-archive", "--pop-state", "-Mapx.map", "-oapp"], lambda n: None)
        self.assertTrue(result["final_flag_state"]["gc_sections"])
        self.assertIsNone(result["final_flag_state"]["whole_archive"])
        self.assertIsNone(result["final_flag_state"]["as_needed"])
        self.assertEqual(result["map_arguments"], ["x.map"])
        self.assertEqual(result["output_arguments"], ["app"])

    def test_relative_paths_use_link_cwd_and_explicit_foreign_mapping(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); (root / "build").mkdir(); (root / "objects").mkdir()
            (root / "objects/unit.o").write_bytes(b"object")
            roots = [PathRoot("project-copy", "old", "/old/source", str(root)), PathRoot("foreign-fs", "old", "/")]
            resolver = LinkPaths(roots, "local", "old", "/old/source/build")
            result = resolver.describe("../objects/unit.o")
            self.assertEqual(result["raw_path"], "../objects/unit.o")
            self.assertEqual(result["path_ref"]["resolved_path"], str(root / "objects/unit.o"))
            self.assertEqual(result["path_ref"]["environment_id"], "old")
            self.assertEqual(result["path_ref"]["resolution_environment_id"], "local")
            self.assertTrue(result["path_ref"]["exists"])

    def test_old_absolute_paths_never_fall_back_to_host(self):
        paths = LinkPaths([PathRoot("foreign", "old", "/")], "local", "old", "/old/build")
        with patch("sbom_builder.paths.Path.lstat", side_effect=AssertionError("No host lookup")):
            result = paths.resolve("/usr/lib/libsame.a")
        self.assertEqual(result.resolution_method, "foreign-environment")
        self.assertIsNone(result.resolved_path)

    def test_windows_lexical_paths_unregistered_drive_and_drive_relative(self):
        roots = [PathRoot("project", "win", "C:\\work\\project", path_style="windows"),
                 PathRoot("drive", "win", "C:\\", path_style="windows")]
        paths = LinkPaths(roots, "linux", "win", "C:\\work\\project\\build")
        self.assertEqual(paths.resolve("..\\obj\\file.o").relative_path, "obj/file.o")
        self.assertIsNone(paths.resolve("D:\\lib\\archive.a").resolved_path)
        self.assertIn("ambiguous-windows-path", paths.resolve("C:object.o").error)


if __name__ == "__main__": unittest.main()
