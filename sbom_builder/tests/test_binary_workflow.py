import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from sbom_builder.adapters.binary.elf import BinaryAnalyzer
from sbom_builder.binary.discovery import discover
from sbom_builder.binary.workflow import analyze_binaries
from sbom_builder.model import Artifact, Assertion, EnvironmentInfo, PathRoot, Status
from sbom_builder.runner import RunSession, create_run
from test_binary_formats import elf_fixture, ar_member


class BinaryWorkflowTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.project = self.root / "project"
        self.project.mkdir()

    def test_discovery_magic_symlinks_extensions_and_exclusions(self):
        (self.project / "no-extension").write_bytes(elf_fixture(dynamic=False))
        (self.project / "libempty.a").write_bytes(b"!<arch>\n")
        (self.project / "libscript.so").write_text("GROUP ( /target/lib.so )\n")
        (self.project / "source.c").write_text("not a binary")
        (self.project / "source-link.c").symlink_to("source.c")
        (self.project / "alias.so").symlink_to("no-extension")
        (self.project / "broken.so").symlink_to("absent")
        (self.project / "outside.so").symlink_to(self.root / "outside")
        (self.root / "outside").write_bytes(elf_fixture())
        hidden = self.project / "exclude"; hidden.mkdir(); (hidden / "x.o").write_bytes(elf_fixture())
        result = discover(PathRoot("files", "local", str(self.project)), "local", exclude=["exclude"])
        entries = {e["path"]["raw_path"]: e for e in result["entries"]}
        self.assertEqual(len(entries), 6)
        self.assertEqual(len(result["skipped_links"]), 1)
        self.assertEqual(entries["libempty.a"]["kind"], "static-archive")
        self.assertEqual(entries["libscript.so"]["kind"], "linker-script")
        self.assertIsNone(entries["outside.so"]["sha256"])
        self.assertEqual(entries["alias.so"]["sha256"], entries["no-extension"]["sha256"])
        self.assertTrue(entries["alias.so"]["path"]["symlink_chain"])

    def test_foreign_discovery_never_touches_host(self):
        root = PathRoot("foreign", "other", str(self.project))
        with patch("sbom_builder.paths.Path.lstat", side_effect=AssertionError("no host lookup")):
            result = discover(root, "local")
        self.assertEqual(result["status"], "unavailable")
        self.assertEqual(result["entries"], [])

    def test_zero_dependencies_two_configurations_ledger_and_archive_members(self):
        first, second = self.project / "one", self.project / "two"
        first.mkdir(); second.mkdir()
        (first / "executable").write_bytes(elf_fixture(dynamic=False))
        (second / "executable").write_bytes(elf_fixture())
        (first / "library.a").write_bytes(b"!<arch>\n" + ar_member("obj.o/", b"abc"))
        result = analyze_binaries(self.project, self.root / "outputs", scopes=[{"label": "one", "path": first}, {"label": "two", "path": second}])
        self.assertEqual([s["counts"]["elf_parsed"] for s in result["scopes"]], [1, 1])
        self.assertEqual(result["scopes"][0]["counts"]["linked_elf_zero_needed"], 1)
        self.assertEqual(result["scopes"][0]["counts"]["archive_members"], 1)
        self.assertEqual(result["package_origin_status"], "unavailable-no-target-database")
        session = RunSession.load(Path(result["directory"]))
        records = session.ledger.read()
        artifacts = [r for r in records if isinstance(r, Artifact)]
        self.assertEqual(len(artifacts), 3)
        self.assertEqual(len({r.build_context_id for r in artifacts}), 2)
        member_claim = next(r for r in records if isinstance(r, Assertion) and r.predicate == "binary:metadata" and r.value["format"] == "ar")
        self.assertFalse(member_claim.value["membership_is_link_inclusion"])
        self.assertEqual(member_claim.value["members"][0]["inclusion_in_final_binary"], "unverified")
        self.assertTrue(result["input_hashes_unchanged"])

    def test_failed_unsupported_unavailable_and_empty_needed_are_distinct(self):
        paths = {"good": elf_fixture(dynamic=False), "broken": b"\x7fELF", "notelf.o": b"not ELF",
                 "partial.a": b"!<arch>\n" + ar_member("bad.o/", b"\x7fELF")}
        for name, content in paths.items(): (self.project / name).write_bytes(content)
        run = create_run(self.project, self.root / "runs", environment=EnvironmentInfo("local"),
                         inputs=list(paths), capture_git=False)
        statuses = []
        for item in run.context.inputs:
            adapter = BinaryAnalyzer(item, local_environment_id="local")
            result = adapter.analyze(run.context)
            run.ledger.append_many((*result.records, *result.diagnostics, *result.coverage))
            statuses.append(result.status)
        self.assertEqual(statuses, [Status.OK, Status.FAILED, Status.UNSUPPORTED, Status.PARTIAL])
        unavailable = BinaryAnalyzer(run.context.inputs[0], local_environment_id="foreign")
        self.assertEqual(unavailable.probe(run.context).status, Status.UNAVAILABLE)

    def test_changed_input_is_not_parsed_as_captured_bytes(self):
        (self.project / "x").write_bytes(elf_fixture())
        run = create_run(self.project, self.root / "runs", inputs=["x"], capture_git=False)
        (self.project / "x").write_bytes(elf_fixture(dynamic=False))
        result = BinaryAnalyzer(run.context.inputs[0], local_environment_id=run.context.environment.id).analyze(run.context)
        self.assertEqual(result.status, Status.FAILED)
        self.assertFalse(any(isinstance(r, Assertion) and r.predicate == "binary:metadata" for r in result.records))

    def test_repeat_runs_and_missing_root_preserve_previous_results(self):
        output = self.root / "outputs"
        (self.project / "x.o").write_bytes(elf_fixture(dynamic=False))
        first = analyze_binaries(self.project, output, scopes=[{"path": self.project}])
        before = (Path(first["directory"]) / "ledger.jsonl").read_bytes()
        second = analyze_binaries(self.project, output, scopes=[{"path": self.root / "missing"}])
        self.assertNotEqual(first["run_id"], second["run_id"])
        self.assertEqual(second["scopes"][0]["discovery_status"], "unavailable")
        self.assertEqual((Path(first["directory"]) / "ledger.jsonl").read_bytes(), before)
        with self.assertRaises(ValueError):
            analyze_binaries(self.project, self.project / "outputs", scopes=[{"path": self.project}])

    def test_discovery_manifest_race_is_reported(self):
        path = self.project / "x.o"; path.write_bytes(elf_fixture())
        def capture_then_change(*args, **kwargs):
            result = discover(*args, **kwargs)
            path.write_bytes(elf_fixture(dynamic=False))
            return result
        with patch("sbom_builder.binary.workflow.discover", side_effect=capture_then_change):
            report = analyze_binaries(self.project, self.root / "outputs", scopes=[{"path": self.project}])
        self.assertFalse(report["input_hashes_unchanged"])

    def test_binary_cli(self):
        import io
        from contextlib import redirect_stdout, redirect_stderr
        from sbom_builder.cli import main
        (self.project / "empty.a").write_bytes(b"!<arch>\n")
        output, error = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            code = main(["analyze-binaries", "--project", str(self.project), "--output", str(self.root / "outputs"),
                         "--artifact-root", str(self.project)])
        self.assertEqual((code, error.getvalue()), (0, ""))
        self.assertTrue(Path(json.loads(output.getvalue())["report"]).is_file())


if __name__ == "__main__": unittest.main()
