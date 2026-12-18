import shutil
import tempfile
import unittest
from pathlib import Path

from sbom_builder.adapters.package.dpkg import DpkgProvider, database_files
from sbom_builder.model import Assertion, EnvironmentInfo, PathRef, PathRoot, Status
from sbom_builder.paths import PathResolver
from sbom_builder.runner import create_run


@unittest.skipUnless(shutil.which("dpkg-query"), "dpkg-query is unavailable")
class DpkgProviderTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.db = self.root / "database"
        (self.db / "info").mkdir(parents=True)
        (self.db / "info/format").write_text("1\n")
        self.logical = "/usr/lib/libfixture[1].so"
        self.package("fixture-lib", "1:2.3-4+vendor1", "amd64", self.logical)

    def package(self, name, version, arch, path):
        with (self.db / "status").open("a") as stream:
            stream.write(f"Package: {name}\nStatus: install ok installed\nMaintainer: fixture\nArchitecture: {arch}\nMulti-Arch: same\nVersion: {version}\nDescription: test fixture\n\n")
        (self.db / "info" / (name + ":" + arch + ".list")).write_text(path + "\n")

    def run_context(self):
        db_root = PathRoot("db", "target", "/var/lib/dpkg", str(self.db))
        resolver = PathResolver((db_root,), "local")
        refs = [resolver.resolve(p.relative_to(self.db).as_posix(), "db") for p in database_files(self.db)]
        return create_run(self.root, self.root / "runs", environment=EnvironmentInfo("local"),
                          roots=(db_root, PathRoot("target-files", "target", "/")), inputs=refs, capture_git=False)

    def test_explicit_foreign_database_version_epoch_exact_path_and_ledger(self):
        run = self.run_context()
        path = PathRef(self.logical, "target-files", "target")
        provider = DpkgProvider(run, database_root_id="db", target_environment_id="target", requests=[{"path": path}])
        result = provider.analyze(run.context)
        self.assertEqual(provider.report["counts"]["owners"], 1, provider.report)
        claim = next(r for r in result.records if isinstance(r, Assertion))
        self.assertEqual(claim.value["version"]["text"], "1:2.3-4+vendor1")
        self.assertEqual(claim.value["version"]["kind"], "distro-binary")
        self.assertFalse(claim.value["content_verified_against_package"])
        run.ledger.append_many((*result.records, *result.diagnostics, *result.coverage))
        self.assertTrue(provider.report["tool_version"])
        run.finalize()

    def test_multiple_owners_are_not_collapsed_by_name(self):
        self.package("second-lib", "9.0-1", "amd64", self.logical)
        run = self.run_context()
        provider = DpkgProvider(run, database_root_id="db", target_environment_id="target",
                                requests=[{"path": PathRef(self.logical, "target-files", "target")}])
        result = provider.analyze(run.context)
        self.assertEqual(provider.report["counts"]["owners"], 2)
        self.assertEqual(len({r.id for r in result.records}), len(result.records))

    def test_unowned_unavailable_and_environment_mismatch(self):
        run = self.run_context()
        provider = DpkgProvider(run, database_root_id="db", target_environment_id="target",
                                requests=[{"path": PathRef("/absent", "target-files", "target")},
                                          {"path": PathRef(self.logical, "project", "local")}])
        provider.analyze(run.context)
        self.assertEqual(provider.report["counts"]["unowned"], 1)
        self.assertEqual(provider.report["counts"]["environment_mismatch"], 1)
        provider = DpkgProvider(run, database_root_id="db", target_environment_id="target", requests=[], dpkg_query="missing-fixture-dpkg-query")
        self.assertEqual(provider.analyze(run.context).status, Status.UNAVAILABLE)
        provider = DpkgProvider(run, database_root_id="not-registered", target_environment_id="target", requests=[])
        self.assertEqual(provider.probe(run.context).status, Status.UNAVAILABLE)

    def test_legacy_database_layout_and_changed_database(self):
        (self.db / "info/format").unlink()
        (self.db / "info/fixture-lib:amd64.list").rename(self.db / "info/fixture-lib.list")
        run = self.run_context()
        provider = DpkgProvider(run, database_root_id="db", target_environment_id="target",
                                requests=[{"path": PathRef(self.logical, "target-files", "target")}])
        provider.analyze(run.context)
        self.assertEqual(provider.report["counts"]["owners"], 1, provider.report)
        run = self.run_context()
        (self.db / "status").write_text("changed")
        provider = DpkgProvider(run, database_root_id="db", target_environment_id="target",
                                requests=[{"path": PathRef(self.logical, "target-files", "target")}])
        self.assertEqual(provider.analyze(run.context).status, Status.FAILED)
        self.assertEqual(provider.report["counts"]["unresolved"], 1)

    def test_corrupt_database_distinguished_from_unowned(self):
        (self.db / "info/format").write_text("broken\n")
        run = self.run_context()
        provider = DpkgProvider(run, database_root_id="db", target_environment_id="target",
                                requests=[{"path": PathRef(self.logical, "target-files", "target")}])
        result = provider.analyze(run.context)
        self.assertEqual(provider.report["counts"]["owners"], 0)
        self.assertEqual(provider.report["counts"]["unowned"], 0)
        self.assertTrue(any(d.code == "package-query-failed" for d in result.diagnostics))

    def test_metadata_only_reload_cannot_read_the_database(self):
        from unittest.mock import patch
        from sbom_builder.runner import RunSession
        run = RunSession.load(self.run_context().directory)
        provider = DpkgProvider(run, database_root_id="db", target_environment_id="target",
                                requests=[{"path": PathRef(self.logical, "target-files", "target")}])
        with patch("sbom_builder.adapters.package.dpkg.capture_input", side_effect=AssertionError("No source reads")):
            result = provider.analyze(run.context)
        self.assertEqual(result.status, Status.UNAVAILABLE)

    def test_explicit_rootfs_workflow(self):
        from sbom_builder.binary.workflow import analyze_binaries
        from sbom_builder.runner import RunSession
        from test_binary_formats import elf_fixture
        rootfs = self.root / "rootfs"
        (rootfs / "usr/lib").mkdir(parents=True)
        (rootfs / "var/lib").mkdir(parents=True)
        shutil.copytree(self.db, rootfs / "var/lib/dpkg")
        (rootfs / self.logical.lstrip("/")).write_bytes(elf_fixture())
        report = analyze_binaries(self.root, self.root / "binary-runs",
                                  scopes=[{"path": rootfs / "usr/lib", "logical_root": "/usr/lib", "environment_id": "target"}],
                                  target_root=rootfs, package_environment_id="target", local_environment_id="local")
        self.assertEqual(report["packages"][0]["counts"]["owners"], 1)
        run = RunSession.load(Path(report["directory"]))
        claims = [r for r in run.ledger.read() if isinstance(r, Assertion) and r.predicate == "package:ownership"]
        self.assertEqual(claims[0].value["environment_id"], "target")
        self.assertTrue(report["input_hashes_unchanged"])


if __name__ == "__main__": unittest.main()
