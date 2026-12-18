import hashlib
import json
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path

from sbom_builder.ledger import (
    EvidenceLedger, LedgerBusyError, LedgerCorruptionError, LedgerError,
    LedgerSealedError,
)
from sbom_builder.model import (
    Artifact, Assertion, AssertionStatus, BuildContext, Component, EnvironmentInfo,
    Evidence, InputFile, PathRef, PathRoot, Relationship, RunContext, SourceLocator, Status,
)


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.project = self.root / "project"
        self.project.mkdir()
        self.directory = self.root / "run"
        self.directory.mkdir()
        source = self.project / "metadata.json"
        source.write_text('{"version":"1"}\n', encoding="utf-8")
        self.digest = hashlib.sha256(source.read_bytes()).hexdigest()
        self.path = PathRef("metadata.json", "project", "local", relative_path="metadata.json",
                            resolved_path=str(source), resolution_environment_id="local",
                            resolution_method="relative", exists=True)
        root_ref = replace(self.path, raw_path=".", relative_path=".", resolved_path=str(self.project))
        self.context = RunContext(
            "run-test", "2026-12-13T00:00:00+00:00", root_ref, EnvironmentInfo("local"),
            roots=(PathRoot("project", "local", str(self.project)),),
            build_contexts=(BuildContext("debug", "Debug", "local"),
                            BuildContext("release", "Release", "local")),
            inputs=(InputFile("input", self.path, self.digest, source.stat().st_size, Status.OK),))
        self.ledger = EvidenceLedger(self.directory, self.context)

    def evidence(self, identifier="e1", context="debug"):
        return Evidence(identifier, "source-discovery", "test", "input", self.path, self.digest,
                        SourceLocator(json_pointer="/version"), context, AssertionStatus.DECLARED)

    def test_roundtrip_preserves_conflicts_occurrences_and_immutable_values(self):
        a = Assertion("a1", "c1", "version", {"kind": "upstream-release", "text": "1"},
                      ("e1",), "debug", AssertionStatus.CONFLICTING)
        b = replace(a, id="a2", value={"kind": "upstream-release", "text": "2"})
        self.ledger.append_many((Component("c1", "same-name"), Component("c2", "same-name"),
                                 self.evidence(), a, b))
        reopened = EvidenceLedger(self.directory, self.context)
        self.assertEqual(len(reopened.read()), 5)
        self.assertEqual(reopened.get("a1"), a)
        self.assertEqual(reopened.get("a2"), b)
        self.assertNotEqual(reopened.get("c1").id, reopened.get("c2").id)
        with self.assertRaises(TypeError):
            reopened.get("a1").value["text"] = "changed"
        serialized = reopened.get("a1").to_dict()
        serialized["value"]["text"] = "detached"
        self.assertEqual(reopened.get("a1").value["text"], "1")

    def test_duplicate_ids_cannot_replace_existing_evidence(self):
        self.ledger.append(self.evidence())
        before = self.ledger.path.read_bytes()
        with self.assertRaises(LedgerError):
            self.ledger.append(replace(self.evidence(), source="changed"))
        self.assertEqual(self.ledger.path.read_bytes(), before)

    def test_invalid_batch_leaves_file_untouched(self):
        with self.assertRaises(LedgerError):
            self.ledger.append_many((Component("c1", "x"),
                                    Assertion("a", "missing", "version", "1", ("no-evidence",))))
        self.assertEqual(self.ledger.read(), ())

    def test_wrong_input_hash_and_path_rejected(self):
        for invalid in [replace(self.evidence(), input_sha256="0" * 64),
                        replace(self.evidence(), input_id="missing"),
                        replace(self.evidence(), path=replace(self.path, environment_id="foreign"))]:
            with self.subTest(invalid=invalid), self.assertRaises(LedgerError):
                self.ledger.append(invalid)

    def test_build_contexts_are_never_silently_combined(self):
        self.ledger.append_many((Component("c", "library"), self.evidence()))
        self.ledger.append(Assertion("debug-version", "c", "version", "1", ("e1",), "debug"))
        with self.assertRaises(LedgerError):
            self.ledger.append(Assertion("release-version", "c", "version", "2", ("e1",), "release"))
        self.ledger.append(self.evidence("e2", "release"))
        self.ledger.append(Assertion("release-version", "c", "version", "2", ("e2",), "release"))
        self.assertEqual(self.ledger.get("debug-version").value, "1")
        self.assertEqual(self.ledger.get("release-version").value, "2")

    def test_build_specific_artifact_cannot_gain_another_builds_assertion(self):
        self.ledger.append_many((Artifact("artifact", self.path, build_context_id="debug"),
                                 self.evidence("e2", "release")))
        with self.assertRaises(LedgerError):
            self.ledger.append(Assertion("a", "artifact", "version", "1", ("e2",), "release"))

    def test_relationship_references_and_context_checked(self):
        self.ledger.append_many((Component("c1", "a"), Component("c2", "b"), self.evidence()))
        relationship = Relationship("r1", "c1", "c2", "depends-on", ("e1",), "debug")
        self.ledger.append(relationship)
        self.assertEqual(self.ledger.get("r1"), relationship)
        with self.assertRaises(LedgerError):
            self.ledger.append(replace(relationship, id="r2", object_id="missing"))

    def test_foreign_paths_cannot_gain_local_resolution_without_mapping(self):
        context = replace(self.context, roots=self.context.roots + (PathRoot("old", "foreign", "/project"),))
        ledger = EvidenceLedger(self.directory, context)
        path = PathRef("/project/a", "old", "foreign", relative_path="a",
                       resolved_path=str(self.project / "a"), resolution_environment_id="local")
        with self.assertRaises(LedgerError):
            ledger.append(Artifact("artifact", path))

    def test_context_metadata_changes_detected(self):
        self.ledger.append(Component("c", "x"))
        changed = replace(self.context, policy_version="different")
        with self.assertRaises(LedgerCorruptionError):
            EvidenceLedger(self.directory, changed)

    def test_tampering_and_truncation_detected(self):
        self.ledger.append(Component("c", "x"))
        before = self.ledger.path.read_bytes()
        payload = json.loads(before)
        payload["record"]["name"] = "tampered"
        self.ledger.path.write_text(json.dumps(payload) + "\n")
        with self.assertRaises(LedgerCorruptionError):
            self.ledger.read()
        self.ledger.path.write_bytes(before[:-1])
        with self.assertRaises(LedgerCorruptionError):
            self.ledger.read()

    def test_seal_rejects_append_and_detects_whole_entry_truncation(self):
        self.ledger.append(Component("c1", "x"))
        self.ledger.append(Component("c2", "y"))
        seal = self.ledger.seal()
        self.assertEqual(seal["entries"], 2)
        with self.assertRaises(LedgerSealedError):
            self.ledger.append(Component("c3", "z"))
        lines = self.ledger.path.read_bytes().splitlines(keepends=True)
        self.ledger.path.write_bytes(lines[0])
        with self.assertRaises(LedgerCorruptionError):
            self.ledger.verify()

    def test_lock_never_removes_someone_elses_lock(self):
        self.ledger.lock_timeout = 0
        self.ledger.lock_path.write_text("other-writer")
        with self.assertRaises(LedgerBusyError):
            self.ledger.append(Component("c", "x"))
        self.assertEqual(self.ledger.lock_path.read_text(), "other-writer")

    def test_duplicate_content_inputs_keep_path_occurrences(self):
        second = replace(self.context.inputs[0], path=replace(self.path, raw_path="copy.json", relative_path="copy.json"))
        context = replace(self.context, inputs=self.context.inputs + (second,))
        ledger = EvidenceLedger(self.directory, context)
        ledger.append(replace(self.evidence(), path=second.path))
        self.assertEqual(ledger.get("e1").path.raw_path, "copy.json")

    def test_metadata_ids_must_not_ambiguously_name_multiple_kinds(self):
        context = replace(self.context, build_contexts=(BuildContext(self.context.run_id, "ambiguous", "local"),))
        with self.assertRaises(LedgerError):
            EvidenceLedger(self.directory, context)

    def test_concurrent_append_keeps_every_record_and_a_valid_hash_chain(self):
        with ThreadPoolExecutor(max_workers=4) as executor:
            digests = tuple(executor.map(lambda i: self.ledger.append(Component(f"c-{i}", "same-name")), range(12)))
        self.assertEqual(len(set(digests)), 12)
        self.assertEqual(self.ledger.verify()["entries"], 12)
        self.assertEqual({record.id for record in self.ledger.read()}, {f"c-{i}" for i in range(12)})


if __name__ == "__main__":
    unittest.main()
