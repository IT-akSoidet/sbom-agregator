import hashlib
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from sbom_builder.model import PathRoot
from sbom_builder.paths import PathResolver, sha256_file


class PathTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.local = PathRoot(id="source", environment_id="local", original_path=str(self.root))
        self.resolver = PathResolver([self.local], local_environment_id="local")

    def test_relative_path_and_normalization(self):
        (self.root / "include dir").mkdir()
        header = self.root / "include dir" / "file.h"
        header.write_text("abc")
        ref = self.resolver.resolve("./include dir/../include dir/file.h", "source")
        self.assertEqual(ref.raw_path, "./include dir/../include dir/file.h")
        self.assertEqual(ref.relative_path, "include dir/file.h")
        self.assertEqual(ref.resolved_path, str(header))
        self.assertEqual(ref.environment_id, "local")
        self.assertEqual(ref.resolution_environment_id, "local")
        self.assertEqual(ref.resolution_method, "relative")
        self.assertTrue(ref.exists)
        self.assertIsNone(ref.error)

    def test_root_relative_dot(self):
        ref = self.resolver.resolve(".", "source")
        self.assertEqual(ref.relative_path, ".")
        self.assertEqual(ref.resolved_path, str(self.root))
        self.assertTrue(ref.exists)

    def test_local_absolute_root_containment(self):
        local_file = self.root / "input.txt"
        local_file.write_text("inside")
        ref = self.resolver.resolve(str(local_file), "source")
        self.assertEqual(ref.relative_path, "input.txt")
        self.assertEqual(ref.resolution_method, "local-absolute")
        self.assertTrue(ref.exists)
        rejected = self.resolver.resolve(str(self.root.parent / "outside.txt"), "source")
        self.assertIsNone(rejected.resolved_path)
        self.assertIsNone(rejected.exists)
        self.assertIn("outside-root", rejected.error)

    def test_parent_escape_is_rejected_without_stat(self):
        with mock.patch("sbom_builder.paths.os.lstat", side_effect=AssertionError("must not inspect")):
            ref = self.resolver.resolve("../../elsewhere", "source")
        self.assertIsNone(ref.resolved_path)
        self.assertIn("outside-root", ref.error)

    def test_foreign_absolute_is_not_resolved_by_current_host(self):
        file = self.root / "exists-on-this-host.txt"
        file.write_text("same path is not same environment")
        resolver = PathResolver([PathRoot(id="foreign", environment_id="historical",
                                         original_path=str(self.root))], "local")
        with mock.patch("sbom_builder.paths.os.lstat", side_effect=AssertionError("foreign lookup forbidden")):
            ref = resolver.resolve(str(file), "foreign")
        self.assertEqual(ref.environment_id, "historical")
        self.assertEqual(ref.relative_path, file.name)
        self.assertEqual(ref.resolution_method, "foreign-environment")
        self.assertIsNone(ref.resolution_environment_id)
        self.assertIsNone(ref.resolved_path)
        self.assertIsNone(ref.exists)

    def test_explicit_foreign_mapping(self):
        file = self.root / "input.txt"
        file.write_text("input")
        resolver = PathResolver([PathRoot(id="copy", environment_id="historical",
                                         original_path="/original/project", local_path=str(self.root))], "local")
        ref = resolver.resolve("/original/project/input.txt", "copy")
        self.assertEqual(ref.raw_path, "/original/project/input.txt")
        self.assertEqual(ref.environment_id, "historical")
        self.assertEqual(ref.resolution_environment_id, "local")
        self.assertEqual(ref.resolved_path, str(file))
        self.assertEqual(ref.resolution_method, "mapped-absolute")
        self.assertTrue(ref.exists)
        relative = resolver.resolve("input.txt", "copy")
        self.assertEqual(relative.resolution_method, "mapped-relative")
        self.assertEqual(relative.resolved_path, ref.resolved_path)
        outside = resolver.resolve("/original/another/input.txt", "copy")
        self.assertIn("outside-root", outside.error)

    def test_windows_foreign_mapping_and_case(self):
        (self.root / "include").mkdir()
        file = self.root / "include" / "version.h"
        file.write_text("version")
        resolver = PathResolver([PathRoot(id="windows-copy", environment_id="windows-build",
                                         original_path=r"R:\src\project", path_style="windows",
                                         local_path=str(self.root))], "local")
        ref = resolver.resolve(r"r:\SRC\PROJECT\include\version.h", "windows-copy")
        self.assertEqual(ref.relative_path, "include/version.h")
        self.assertEqual(ref.resolved_path, str(file))
        self.assertTrue(ref.exists)
        drive_relative = resolver.resolve(r"R:include\version.h", "windows-copy")
        self.assertIsNone(drive_relative.resolved_path)
        self.assertIn("ambiguous-windows-path", drive_relative.error)

    def test_windows_foreign_without_mapping_does_not_inspect(self):
        resolver = PathResolver([PathRoot(id="win", environment_id="other",
                                         original_path=r"C:\build", path_style="windows")], "local")
        with mock.patch("sbom_builder.paths.os.lstat", side_effect=AssertionError("foreign lookup forbidden")):
            ref = resolver.resolve(r"C:\build\obj\file.o", "win")
        self.assertEqual(ref.relative_path, "obj/file.o")
        self.assertEqual(ref.resolution_method, "foreign-environment")

    def test_missing_path_keeps_candidate_and_failure(self):
        ref = self.resolver.resolve("missing/child.txt", "source")
        self.assertFalse(ref.exists)
        self.assertEqual(ref.resolved_path, str(self.root / "missing" / "child.txt"))
        self.assertIn("missing-path", ref.error)

    def test_regular_file_as_directory(self):
        (self.root / "file").write_text("x")
        ref = self.resolver.resolve("file/child", "source")
        self.assertFalse(ref.exists)
        self.assertIn("not-a-directory", ref.error)

    def test_trailing_directory_syntax_on_regular_file(self):
        (self.root / "file").write_text("x")
        for raw in ["file/", "file/.", "file/./"]:
            with self.subTest(raw=raw):
                ref = self.resolver.resolve(raw, "source")
                self.assertFalse(ref.exists)
                self.assertIn("not-a-directory", ref.error)
        (self.root / "existing").write_text("existing")
        ref = self.resolver.resolve("file/../existing", "source")
        self.assertFalse(ref.exists)
        self.assertIn("not-a-directory", ref.error)

    @unittest.skipUnless(hasattr(os, "symlink"), "native symlinks unavailable")
    def test_intermediate_symlink_chain(self):
        folder = self.root / "real"
        folder.mkdir()
        file = folder / "header.h"
        file.write_text("content")
        (self.root / "alias").symlink_to("real", target_is_directory=True)
        (self.root / "second").symlink_to("alias", target_is_directory=True)
        ref = self.resolver.resolve("second/header.h", "source")
        self.assertEqual(ref.relative_path, "second/header.h")
        self.assertEqual(ref.resolved_path, str(file))
        self.assertEqual([(x.path, x.target) for x in ref.symlink_chain],
                         [(str(self.root / "second"), "alias"), (str(self.root / "alias"), "real")])
        self.assertTrue(ref.exists)

    @unittest.skipUnless(hasattr(os, "symlink"), "native symlinks unavailable")
    def test_parent_after_symlink_uses_native_meaning(self):
        (self.root / "nested" / "deeper").mkdir(parents=True)
        (self.root / "nested" / "header.h").write_text("correct")
        (self.root / "header.h").write_text("wrong")
        (self.root / "alias").symlink_to("nested/deeper", target_is_directory=True)
        ref = self.resolver.resolve("alias/../header.h", "source")
        self.assertEqual(ref.relative_path, "header.h")
        self.assertEqual(ref.resolved_path, str(self.root / "nested" / "header.h"))
        self.assertTrue(ref.exists)

    @unittest.skipUnless(hasattr(os, "symlink"), "native symlinks unavailable")
    def test_declared_root_symlink_is_preserved(self):
        (self.root / "source").mkdir()
        (self.root / "source" / "file").write_text("x")
        (self.root / "linked-root").symlink_to("source", target_is_directory=True)
        resolver = PathResolver([PathRoot(id="alias-root", environment_id="local",
                                         original_path=str(self.root / "linked-root"))], "local")
        ref = resolver.resolve("file", "alias-root")
        self.assertTrue(ref.exists)
        self.assertEqual(ref.resolved_path, str(self.root / "source" / "file"))
        self.assertEqual([(x.path, x.target) for x in ref.symlink_chain],
                         [(str(self.root / "linked-root"), "source")])

    @unittest.skipUnless(hasattr(os, "symlink"), "native symlinks unavailable")
    def test_broken_symlink_and_loop(self):
        (self.root / "broken").symlink_to("absent")
        ref = self.resolver.resolve("broken", "source")
        self.assertFalse(ref.exists)
        self.assertIn("broken-symlink", ref.error)
        self.assertEqual(len(ref.symlink_chain), 1)
        (self.root / "a").symlink_to("b")
        (self.root / "b").symlink_to("a")
        loop = self.resolver.resolve("a", "source")
        self.assertIsNone(loop.resolved_path)
        self.assertIn("symlink-loop", loop.error)
        self.assertEqual(len(loop.symlink_chain), 2)

    @unittest.skipUnless(hasattr(os, "symlink"), "native symlinks unavailable")
    def test_symlink_escape_is_rejected_before_target_stat(self):
        with tempfile.TemporaryDirectory() as external:
            target = Path(external) / "private.txt"
            target.write_text("outside")
            (self.root / "escape").symlink_to(target)
            real_lstat = os.lstat

            def guarded_lstat(path, *args, **kwargs):
                if str(path).startswith(str(Path(external))):
                    raise AssertionError("must not inspect symlink target outside root")
                return real_lstat(path, *args, **kwargs)

            with mock.patch("sbom_builder.paths.os.lstat", side_effect=guarded_lstat):
                ref = self.resolver.resolve("escape", "source")
            self.assertIsNone(ref.resolved_path)
            self.assertIsNone(ref.exists)
            self.assertIn("outside-root", ref.error)
            self.assertEqual(len(ref.symlink_chain), 1)

    @unittest.skipUnless(hasattr(os, "symlink"), "native symlinks unavailable")
    def test_relative_symlink_escape(self):
        (self.root / "escape").symlink_to("../other")
        ref = self.resolver.resolve("escape", "source")
        self.assertIn("outside-root", ref.error)
        self.assertIsNone(ref.resolved_path)

    def test_invalid_roots_and_unknown_root(self):
        with self.assertRaises(ValueError):
            PathResolver([self.local, self.local], "local")
        with self.assertRaises(ValueError):
            PathResolver([PathRoot(id="bad", environment_id="local", original_path="relative")], "local")
        with self.assertRaises(ValueError):
            PathResolver([PathRoot(id="bad", environment_id="old", original_path="/source",
                                  local_path="relative")], "local")
        with self.assertRaises(ValueError):
            self.resolver.resolve("file", "unknown")
        for raw in ["", "contains\0nul"]:
            with self.assertRaises(ValueError):
                self.resolver.resolve(raw, "source")

    def test_hash_known_vector_and_large_content(self):
        file = self.root / "input.bin"
        file.write_bytes(b"abc")
        self.assertEqual(sha256_file(file), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        payload = b"chunk" * 500000
        file.write_bytes(payload)
        self.assertEqual(sha256_file(file), hashlib.sha256(payload).hexdigest())
        with self.assertRaises(FileNotFoundError):
            sha256_file(self.root / "missing")
        with self.assertRaises(ValueError):
            sha256_file(self.root)


if __name__ == "__main__":
    unittest.main()
