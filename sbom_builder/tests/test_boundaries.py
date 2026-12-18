"""Regression checks for context/environment boundaries found in core review."""
import json
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest import mock

from sbom_builder.ledger import LedgerError
from sbom_builder.model import (
    Assertion, BuildContext, Component, EnvironmentInfo, Evidence, PathRef, PathRoot, Status,
)
from sbom_builder.paths import PathResolver
from sbom_builder.runner import RunSession, create_run
from sbom_builder.validation import ValidationError, validate_model


class ContextBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="sbom-boundary-tests-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.project = self.root / "project"
        self.project.mkdir()
        self.environment = EnvironmentInfo("local")

    def create(self, **kwargs):
        return create_run(self.project, self.root / "runs", environment=self.environment,
                          capture_git=False, **kwargs)

    def test_empty_sealed_ledger_remains_bound_to_original_run_metadata(self):
        run = self.create()
        self.assertEqual(run.ledger.verify()["entries"], 0)
        run.finalize()
        path = run.directory / "run.json"
        data = json.loads(path.read_text(encoding="utf-8"))
        data["policy_version"] = "accidentally-edited-after-finalization"
        path.write_text(json.dumps(data), encoding="utf-8")
        with self.assertRaises(ValueError):
            RunSession.load(run.directory)

    def test_restore_does_not_replace_a_missing_unsealed_ledger(self):
        run = self.create()
        run.ledger.append(Component("recorded", "Recorded component"))
        path = run.directory / "ledger.jsonl"
        path.unlink()
        with self.assertRaises((ValueError, OSError)):
            RunSession.load(run.directory)
        self.assertFalse(path.exists(), "Restoring must not silently recreate lost evidence")

    def test_build_context_as_subject_cannot_borrow_another_context(self):
        (self.project / "metadata.txt").write_text("version claim", encoding="utf-8")
        run = self.create(
            inputs=("metadata.txt",),
            build_contexts=(BuildContext("build-a", "First configuration", "local"),
                            BuildContext("build-b", "Second configuration", "local")),
        )
        source = run.context.inputs[0]
        run.ledger.append(Evidence(
            "evidence-b", "source-discovery", "test", source.id, source.path,
            source.sha256, build_context_id="build-b"))
        before = (run.directory / "ledger.jsonl").read_bytes()
        with self.assertRaises(LedgerError):
            run.ledger.append(Assertion(
                "wrong-context", "build-a", "version", "1", ("evidence-b",),
                build_context_id="build-b"))
        self.assertEqual((run.directory / "ledger.jsonl").read_bytes(), before)
        run.ledger.append(Assertion(
            "own-context", "build-b", "version", "1", ("evidence-b",),
            build_context_id="build-b"))
        self.assertEqual(run.ledger.get("own-context").subject_id, "build-b")

    def test_original_build_environment_must_match_its_roots(self):
        run = self.create()
        bad = BuildContext("old-build", "Historical configuration", "historical",
                           build_roots=(run.context.project_root,))
        with self.assertRaises(ValidationError):
            validate_model(replace(run.context, build_contexts=(bad,)))
        bad_artifacts = replace(bad, build_roots=(), artifact_roots=(run.context.project_root,))
        with self.assertRaises(ValidationError):
            validate_model(replace(run.context, build_contexts=(bad_artifacts,)))

    def test_explicit_mapping_preserves_original_build_environment(self):
        root = PathRoot("copied-build", "historical", "/recorded/build", str(self.project))
        reference = PathResolver((root,), "local").resolve(".", "copied-build")
        build = BuildContext("old-build", "Historical configuration", "historical",
                             build_roots=(reference,), artifact_roots=(reference,))
        run = self.create(roots=(root,), build_contexts=(build,))
        restored = RunSession.load(run.directory)
        reference = restored.context.build_contexts[0].build_roots[0]
        self.assertEqual(reference.environment_id, "historical")
        self.assertEqual(reference.resolution_environment_id, "local")
        self.assertEqual(reference.resolved_path, str(self.project))
        self.assertTrue(reference.exists)

    def test_input_pathref_cannot_supply_a_forged_host_resolution(self):
        local_file = self.project / "metadata.txt"
        local_file.write_text("current host file", encoding="utf-8")
        root = PathRoot("recorded", "historical", "/recorded/project")
        forged = PathRef(
            "/recorded/project/metadata.txt", "recorded", "historical",
            relative_path="metadata.txt", resolved_path=str(local_file),
            resolution_environment_id="local", resolution_method="claimed", exists=True,
        )
        with mock.patch("sbom_builder.runner.sha256_file", side_effect=AssertionError("host lookup forbidden")):
            run = self.create(roots=(root,), inputs=(forged,))
        captured = run.context.inputs[0]
        self.assertEqual(captured.status, Status.FAILED)
        self.assertIsNone(captured.sha256)
        self.assertIsNone(captured.path.resolved_path)
        self.assertEqual(captured.path.resolution_method, "foreign-environment")


if __name__ == "__main__":
    unittest.main()
