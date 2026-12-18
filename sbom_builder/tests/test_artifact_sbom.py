import json
from pathlib import Path
import tempfile
import unittest

from sbom_builder.artifacts.workflow import build, export, validate
from sbom_builder.artifacts.inventory import dereference
from sbom_builder.artifacts.relationships import resolve_files
from sbom_builder.tests.test_binary_formats import elf_fixture


class ArtifactTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.base = Path(temp.name)
        self.root = self.base/"root"
        (self.root/"bin/lib").mkdir(parents=True)
        (self.root/"bin/a").write_bytes(elf_fixture())
        (self.root/"bin/lib/libexample.so.7").symlink_to("/usr/lib/real.so")
        (self.root/"usr/lib").mkdir(parents=True)
        (self.root/"usr/lib/real.so").write_bytes(elf_fixture().replace(b"libexample.so.7",b"libmissing.so.2"))

    def test_virtual_absolute_link_and_transitive_gap(self):
        out = build(self.root,"test")
        rows = out["manifest.json"]["requirements"]
        self.assertEqual([(r["source"],r["target"]) for r in rows],
                         [("/bin/a","/usr/lib/real.so"),("/usr/lib/real.so",None)])
        self.assertEqual(len(out["bom.json"]["dependencies"]),1)
        self.assertEqual(out["coverage.json"]["needed_status"],{"modelled":1,"not-found":1})
        self.assertFalse(any("version" in c for c in out["bom.json"]["components"]))
        out["bom.json"]["dependencies"].clear()
        with self.assertRaises(ValueError):
            validate(out["bom.json"],out["manifest.json"])

    def test_dpkg_versions_require_exact_installed_owner(self):
        db = self.root/"var/lib/dpkg"
        (db/"info").mkdir(parents=True)
        (db/"info/libdemo:amd64.list").write_text("/usr/lib/real.so\n")
        (db/"status").write_text("Package: libdemo\nArchitecture: amd64\nVersion: 1:1.0-2\nStatus: install ok installed\n")
        result = build(self.root,"test")
        self.assertEqual(result["coverage.json"]["needed_with_declared_package_version"],1)
        self.assertEqual(result["manifest.json"]["requirements"][0]["declared_owner"]["version"],"1:1.0-2")
        from hashlib import md5
        checksum = md5((self.root/"usr/lib/real.so").read_bytes(), usedforsecurity=False).hexdigest()
        sums = db/"info/libdemo:amd64.md5sums"
        sums.write_text(checksum+"  usr/lib/real.so\n")
        self.assertEqual(build(self.root,"test")["coverage.json"]["provides"],1)
        sums.write_text("0"*32+"  usr/lib/real.so\n")
        self.assertEqual(build(self.root,"test")["coverage.json"]["provides"],0)
        (db/"status").write_text((db/"status").read_text().replace("1:1.0-2","unknown"))
        self.assertEqual(build(self.root,"test")["coverage.json"]["needed_with_declared_package_version"],0)
        (db/"status").write_text((db/"status").read_text().replace("install ok installed","deinstall ok config-files"))
        self.assertFalse(build(self.root,"test")["manifest.json"]["packages"])

    def test_missing_abi_and_wrong_arch_never_resolve_by_name(self):
        (self.root/"usr/lib/real.so").write_bytes(elf_fixture(bits=32))
        result = build(self.root,"test")
        self.assertEqual(result["manifest.json"]["requirements"][0]["status"],"incompatible-provider")
        (self.root/"usr/lib/real.so").unlink()
        (self.root/"libexample.so.7").write_bytes(elf_fixture())
        result = build(self.root,"test")
        row = result["manifest.json"]["requirements"][0]
        self.assertIsNone(row["target"])
        self.assertEqual(row["candidates"],["/libexample.so.7"])
        self.assertEqual(resolve_files(result["manifest.json"]["files"],["/"])[0]["target"],"/libexample.so.7")
        with self.assertRaises(ValueError):
            build(self.root,"test",directories=["../lib"])

    def test_special_files_scripts_broken_links_and_replay(self):
        (self.root/"empty").touch()
        (self.root/"run").write_text("#!/bin/a -x\n")
        (self.root/"loop").symlink_to("loop")
        (self.root/"unsafe").symlink_to("../../bin/a")
        (self.root/"broken").write_bytes(b"\x7fELF")
        self.assertIsNone(dereference("/a/b", {"/a":{"kind":"symlink","target":"/a"}}))
        output = self.base/"out"
        summary = export(self.root,"test",output,verify=True)
        self.assertEqual(summary["analysis_errors"],1)
        self.assertEqual(summary["unresolved_links"],2)
        self.assertEqual(summary["interpreters"],{"modelled":1})
        self.assertIn("/empty",json.loads((output/"manifest.json").read_text())["files"])
        with self.assertRaises(FileExistsError):
            export(self.root,"test",output)
        with self.assertRaises(ValueError):
            export(self.root,"test",self.root/"output")
        with self.assertRaises(ValueError):
            build(self.root,"test",environment="missing-run")

    def test_inputs_pinned_per_binary_context(self):
        from hashlib import sha256
        run = self.base/"run"
        (run/"raw").mkdir(parents=True)
        occurrence = {"id":"a","domain":"artifact","environment_id":"test","build_context_id":"one",
                      "sha256":sha256(elf_fixture()).hexdigest(),"path":{"relative_path":"bin/a","symlink_chain":[]},
                      "claims":[{"predicate":"binary:metadata","value":{"kind":"elf-shared-object",
                                                                       "needed_names":["libexample.so.7"]}}]}
        raw = json.dumps(occurrence).encode()
        (run/"raw/occurrences.jsonl").write_bytes(raw)
        (run/"run.json").write_text(json.dumps({"run_id":"fixture","inputs":[{"path":{"relative_path":"occurrences.jsonl"},
                                               "sha256":sha256(raw).hexdigest()}]}))
        (run/"resolver-report.json").write_text(json.dumps({"run_id":"fixture","status":"partial",
                                                            "project":"test","policy_version":"component-resolution-2"}))
        def check():
            return build(self.root,"test",run=run,environment="test")
        self.assertEqual(check()["coverage.json"]["entries"],{"file":1})
        (self.root/"bin/a").write_bytes(elf_fixture(bits=32))
        with self.assertRaisesRegex(ValueError,"differs"):
            check()
        (run/"raw/occurrences.jsonl").write_bytes(raw+b" ")
        with self.assertRaisesRegex(ValueError,"altered"):
            check()
