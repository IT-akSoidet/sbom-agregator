"""Small real gcc, strip and DEB integration cases. No external build inputs."""

import json
import shutil
import tempfile
import unittest
from pathlib import Path

from sbom_builder.cli import parser
from sbom_builder.link.retained import version_info
from sbom_builder.project_scan import inventory, scan_project


@unittest.skipUnless(
    all(shutil.which(x) for x in ("gcc", "ar", "strip", "dpkg-deb")),
    "native GNU tools required",
)
class ProjectTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name).resolve()
        src = self.root / "src"
        self.src = src
        vendor = src / "vendor/leaf"
        vendor.mkdir(parents=True)
        (vendor / "leaf.h").write_text(
            '#ifdef NEW\n#define LEAF_VERSION "1.2-patched"\n#else\n#define LEAF_VERSION "0.9"\n#endif\n'
        )
        (vendor / "leaf.c").write_text(
            '#include "leaf.h"\nint leaf(void){return 123;}\n'
        )
        (vendor / "unused.c").write_text("int unused(void){return 456;}")
        (src / "main.c").write_text(
            "extern int leaf(void); int main(void){return leaf();}"
        )
        (src / "stage/DEBIAN").mkdir(parents=True)
        (src / "stage/DEBIAN").chmod(0o755)
        (src / "stage/DEBIAN/control").write_text(
            "Package: sample\nVersion: 1:2.1-1\nArchitecture: amd64\nMaintainer: Test <a@example.org>\nDescription: example\n"
        )
        self.cmd = [
            "scan-project",
            "--project",
            str(src),
            "--package",
            str(self.root / "sample.deb"),
            "--trace",
            str(self.root / "trace"),
            "--output",
            str(self.root / "out"),
            "--distro",
            "debian",
        ]
        self.build = [
            "--build",
            "sh",
            "-ec",
            """
mkdir -p stage/usr/bin stage/usr/lib
gcc -g -DNEW -fPIC -ffunction-sections -c vendor/leaf/leaf.c -o leaf.o
gcc -c vendor/leaf/unused.c -o unused.o
gcc -c main.c -o main.o
ar rcs libleaf.a leaf.o unused.o
gcc main.o libleaf.a -o stage/usr/bin/sample
gcc -shared leaf.o -o stage/usr/lib/libleaf.so
strip stage/usr/bin/sample stage/usr/lib/libleaf.so
dpkg-deb --root-owner-group -b stage ../sample.deb >/dev/null
""",
        ]

    def invoke(self, build=True):
        return scan_project(
            parser().parse_args(self.cmd + (self.build if build else []))
        )


    def test_profiles(self):
        self.cmd.extend(["--profile", "both", "--spec-version", "1.6"])
        self.invoke()
        out = self.root / "out"
        before = (out / "sample.cdx.json").read_bytes()
        compact = (out / "sca/sample.cdx.json").read_bytes()
        self.assertTrue(any(c["type"] == "file" for c in json.loads(before)["components"]))
        self.assertFalse(any(c["type"] == "file" for c in json.loads(compact)["components"]))
        with self.assertRaises(FileExistsError):
            self.invoke(False)
        self.assertEqual(before, (out / "sample.cdx.json").read_bytes())
        for profile, expected in (("inventory", before), ("sca", compact)):
            self.cmd[self.cmd.index("--profile") + 1] = profile
            self.cmd[self.cmd.index("--output") + 1] = str(self.root / profile)
            self.invoke(False)
            self.assertEqual(expected, (self.root / profile / "sample.cdx.json").read_bytes())

    def test_driver_archive_direct_and_strip(self):
        q = self.invoke()
        self.assertEqual(q["binding"], "recorded")
        self.assertEqual(
            q["embedded"],
            [
                dict(
                    name="leaf",
                    version="1.2-patched",
                    files=["/usr/bin/sample", "/usr/lib/libleaf.so"],
                )
            ],
        )
        self.assertEqual(q["direct_resolved"], 0)
        self.assertEqual(q["scanners"]["syft"], "missing")
        doc = json.loads((self.root / "out/sample.cdx.json").read_text())
        self.assertIn("1%3A2.1-1", doc["metadata"]["component"]["purl"])
        libs = [c for c in doc["components"] if c["type"] == "library"]
        self.assertEqual(len(libs), 1)
        self.assertEqual(
            sum(libs[0]["bom-ref"] in d["dependsOn"] for d in doc["dependencies"]), 2
        )
        evidence = (self.root / "out/evidence/link.json").read_text()
        self.assertNotIn('"object": "unused.o"', evidence)
        self.assertIn("SHF_ALLOC", evidence)
        with self.assertRaises(FileExistsError):
            self.invoke(False)

    def test_unshipped_output(self):
        self.build[-1] += (
            "gcc -Wl,--build-id=none main.o libleaf.a -o separate_test_tool\n"
        )
        q = self.invoke()
        self.assertEqual(
            q["exclusions"]["non_delivery_outputs"], ["separate_test_tool"]
        )
        self.assertEqual(q["review"]["unverified_links"], 0)
        self.assertEqual(q["review"]["uncovered_elfs"], [])
        self.assertEqual(q["errors"]["scanner_failures"], {})

    def test_modified_map(self):
        self.invoke()
        next((self.root / "trace/maps").glob("*.map")).write_text("changed")
        self.cmd[-3] = str(self.root / "second")
        with self.assertRaisesRegex(ValueError, "evidence changed"):
            self.invoke(False)

    def test_modified_header(self):
        self.invoke()
        (self.src / "vendor/leaf/leaf.h").write_text('#define LEAF_VERSION "0"')
        self.cmd[-3] = str(self.root / "second")
        with self.assertRaisesRegex(ValueError, "Changed compilation"):
            self.invoke(False)

    def test_unknown_version(self):
        (self.src / "vendor/leaf/leaf.h").write_text("")
        self.assertIsNone(self.invoke()["embedded"][0]["version"])

    def test_conditional_and_conflict(self):
        src = self.src / "vendor/leaf/leaf.c"
        header = src.with_suffix(".h")
        info = version_info(src, [src, header], None, self.src)
        self.assertEqual({x["version"] for x in info["claims"]}, {"0.9", "1.2-patched"})

    def test_confined_runtime(self):
        files = self.root / "runtime"
        files.mkdir()
        (files / "lib").symlink_to("/lib")
        delivery, selected, reqs, _ = inventory(self.src / "stage", files, [])
        self.assertFalse(reqs)
        self.assertNotIn("/lib", selected)

    def test_conflicting_release_evidence(self):
        (self.src / "vendor/leaf/VERSION").write_text("3.0")
        q = self.invoke()
        self.assertEqual(q["conflicts"], 1)
        self.assertIsNone(q["embedded"][0]["version"])

    def test_metadata_version(self):
        (self.src / "vendor/leaf/leaf.h").write_text("")
        (self.src / "vendor/leaf/CMakeLists.txt").write_text(
            "project(leaf VERSION 1.10.2 LANGUAGES C)"
        )
        self.assertEqual(self.invoke()["embedded"][0]["version"], "1.10.2")

    def test_unrelated_observations(self):
        reports = self.root / "reports"
        reports.mkdir()
        (reports / "cdxgen.cdx.json").write_text(
            json.dumps(
                dict(
                    bomFormat="CycloneDX",
                    specVersion="1.6",
                    version=1,
                    components=[
                        dict(
                            type="library",
                            name="leaf",
                            version="0.9",
                            purl="pkg:generic/leaf@0.9",
                        )
                    ],
                )
            )
        )
        (reports / "syft.cdx.json").write_text("bad")
        self.cmd += ["--reports", str(reports)]
        q = self.invoke()
        self.assertEqual(q["scanners"]["syft"], "invalid")
        self.assertEqual(q["status"], "error")
        self.assertEqual(q["errors"]["scanner_failures"], {"syft": "invalid"})
        self.assertEqual(q["review"]["unconfirmed_coordinates"], 1)
        self.assertEqual(q["exclusions"]["unsupported_observations"], 0)
        self.assertEqual(q["excluded_observations"], 1)
        self.assertNotIn("leaf@0.9", (self.root / "out/sample.cdx.json").read_text())

    def test_runpath_transitive_symlink_and_metadata(self):
        import hashlib
        import subprocess

        stage = self.src / "stage"
        root = self.root / "target"
        libs = root / "opt/lib"
        libs.mkdir(parents=True)
        (stage / "opt/bin").mkdir(parents=True)

        def compile(source, out, *flags):
            subprocess.run(
                [
                    "gcc",
                    "-fPIC",
                    "-shared",
                    "-nostdlib",
                    "-x",
                    "c",
                    "-",
                    "-x",
                    "none",
                    "-o",
                    str(out),
                    *flags,
                ],
                input=source,
                text=True,
                check=True,
            )

        compile(
            "int bar(void){return 1;}", libs / "libbar.so.2", "-Wl,-soname,libbar.so"
        )
        (libs / "libbar.so").symlink_to("libbar.so.2")
        compile(
            "extern int bar(void); int foo(void){return bar();}",
            libs / "libfoo.so",
            "-L" + str(libs),
            "-lbar",
            "-Wl,-rpath,$ORIGIN",
        )
        compile(
            "extern int foo(void); int run(void){return foo();}",
            stage / "opt/bin/run.so",
            "-L" + str(libs),
            "-lfoo",
            "-Wl,-rpath,$ORIGIN/../lib",
        )
        db = root / "var/lib/dpkg"
        (db / "info").mkdir(parents=True)
        (db / "status").write_text(
            "Package: sample\nArchitecture: amd64\nVersion: 1:2.0-1\nStatus: install ok installed\n"
        )
        (db / "info/sample:amd64.list").write_text("/opt/lib/libbar.so.2\n")
        sums = db / "info/sample:amd64.md5sums"
        checksum = hashlib.md5(
            (libs / "libbar.so.2").read_bytes(), usedforsecurity=False
        ).hexdigest()
        sums.write_text(checksum + "  opt/lib/libbar.so.2\n")
        _, rows, edges, _ = inventory(stage, root, [])
        self.assertEqual(len(edges), 2)
        self.assertNotIn("/var/lib/dpkg/status", rows)
        self.assertEqual(
            {e["target"] for e in edges}, {"/opt/lib/libfoo.so", "/opt/lib/libbar.so.2"}
        )
        self.assertIn("1:2.0-1", [e.get("package_version") for e in edges])
        sums.write_text("0" * 32 + "  opt/lib/libbar.so.2\n")
        self.assertFalse(
            any("package_version" in e for e in inventory(stage, root, [])[2])
        )

    def test_merged_lib_systemd_and_interpreter(self):
        import hashlib
        import subprocess

        stage = self.src / "stage"
        (stage / "lib/systemd/system").mkdir(parents=True)
        (stage / "lib/systemd/system/demo.service").write_text("unit")
        root = self.root / "target"
        libs = root / "usr/lib"
        libs.mkdir(parents=True)
        (root / "lib").symlink_to("usr/lib")
        (root / "lib64").symlink_to("usr/lib64")
        (root / "usr/lib64").mkdir()
        (root / "usr/lib64/loader").symlink_to("/lib/provider.so")
        so = libs / "provider.so"
        subprocess.run(
            ["gcc", "-shared", "-nostdlib", "-x", "c", "-", "-o", str(so)],
            input=b"int foo(){return 1;}",
            check=True,
        )
        subprocess.run(
            [
                "gcc",
                "-x",
                "c",
                "-",
                "-Wl,--dynamic-linker=/lib64/loader",
                "-o",
                str(stage / "demo"),
            ],
            input=b"int main(){return 0;}",
            check=True,
        )
        db = root / "var/lib/dpkg"
        (db / "info").mkdir(parents=True)
        (db / "status").write_text(
            "Package: testlib\nVersion: 1:2.3\nArchitecture: amd64\nStatus: install ok installed\n"
        )
        (db / "info/testlib.list").write_text("/lib/provider.so\n")
        h = hashlib.md5(so.read_bytes(), usedforsecurity=False).hexdigest()
        (db / "info/testlib.md5sums").write_text(h + "  lib/provider.so\n")
        _, files, reqs, _ = inventory(stage, root, [])
        (entry,) = [r for r in reqs if r["relation"] == "PT_INTERP"]
        self.assertEqual(entry["target"], "/usr/lib/provider.so")
        self.assertEqual(entry["package_version"], "1:2.3")
        self.assertEqual(files["/lib"]["kind"], "directory")

    def test_archive_alone_no_edge(self):
        q = self.invoke()
        evidence = json.loads((self.root / "out/evidence/link.json").read_text())
        self.assertEqual(len(q["embedded"]), 1)
        self.assertEqual(
            {g["object"] for i in evidence["components"] for g in i["proof"]},
            {"leaf.o"},
        )
        self.assertTrue(
            all(c["inputs"] and c["outputs"] for c in evidence["transformations"])
        )

    def test_upstream_rebuild(self):
        from sbom_builder.link.driver import digest
        folder = self.src / "vendor/leaf"
        rule = dict(id="leaf", name="leaf", repository="example/leaf",
                    version="1.2-patched", architecture="amd64",
                    header=digest(folder / "leaf.h"), sources=[digest(folder / "leaf.c")],
                    basis="Synthetic fixture", purl="pkg:github/example/leaf@v1.2-patched",
                    release="https://github.com/example/leaf/releases/tag/v1.2-patched")
        path = self.root / "catalog.json"
        path.write_text(json.dumps(dict(format=1, version="1", rules=[rule])))
        self.cmd.extend(["--upstream-catalog", str(path)])
        hashes = set()
        for i in range(3):
            out = self.root / f"result-{i}"
            self.cmd[self.cmd.index("--output") + 1] = str(out)
            self.cmd[self.cmd.index("--trace") + 1] = str(self.root / f"trace-{i}")
            self.cmd[self.cmd.index("--package") + 1] = str(self.root / f"build-{i}.deb")
            self.build[-1] = self.build[-1].split("dpkg-deb")[0] + (
                f"dpkg-deb --root-owner-group -b stage ../build-{i}.deb >/dev/null")
            (self.src / "stage/build").write_text(str(i))
            if i == 2:
                with (folder / "leaf.c").open("a") as source:
                    source.write("/* local change */")
            self.invoke()
            report = json.loads((out / "identifiers.json").read_bytes())
            hashes.add(report["deb_sha256"])
            row, = [r for r in report["decisions"] if r["name"] == "leaf"]
            self.assertEqual(row["coordinates"]["purl"] == rule["purl"], i < 2)
        self.assertEqual(len(hashes), 3)
