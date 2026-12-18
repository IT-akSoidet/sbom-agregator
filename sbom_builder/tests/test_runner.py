import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from sbom_builder.model import (
    AnalyzerInfo, BuildContext, CommandExecution, Coverage, EnvironmentInfo, PathRoot, Status,
)
from sbom_builder.paths import PathResolver
from sbom_builder.runner import RunSession, create_run, new_run_id


class RunTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="sbom-run-tests-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.project = self.root / "arbitrary project"
        self.project.mkdir()
        self.output = self.root / "runs"
        self.env = EnvironmentInfo("test-local", "test-os", "test-arch")

    def create(self, **kwargs):
        return create_run(self.project, self.output, environment=self.env,
                          capture_git=False, **kwargs)

    def test_context_manifest_and_recovery(self):
        (self.project / "input.txt").write_bytes(b"abc")
        session = self.create(inputs=["input.txt"])
        digest = hashlib.sha256(b"abc").hexdigest()
        self.assertEqual(session.context.inputs[0].sha256, digest)
        self.assertEqual(session.context.inputs[0].id, "sha256:" + digest)
        self.assertEqual(session.context.inputs[0].size, 3)
        self.assertEqual(RunSession.load(session.directory).context, session.context)
        manifest = json.loads((session.directory / "input-manifest.json").read_text())
        self.assertEqual(manifest["inputs"], [session.context.inputs[0].to_dict()])
        self.assertEqual(session.context.source.status, Status.SKIPPED)

    def test_restored_run_does_not_infer_current_execution_environment(self):
        session = self.create()
        restored = RunSession.load(session.directory)
        self.assertIsNone(restored.local_environment_id)
        with patch("sbom_builder.runner.PathResolver.resolve", side_effect=AssertionError("no source lookup")), \
                patch("sbom_builder.runner.subprocess.Popen", side_effect=AssertionError("no process")):
            with self.assertRaises(ValueError):
                restored.execute([sys.executable, "-c", "raise SystemExit(99)"])
        self.assertFalse((session.directory / "commands").exists())
        self.assertEqual(restored.ledger.verify()["entries"], 0)

    def test_restored_run_can_execute_with_explicit_matching_binding(self):
        session = self.create()
        metadata = (session.directory / "run.json").read_bytes()
        restored = RunSession.load(session.directory, local_environment_id=self.env.id)
        command = restored.execute([sys.executable, "-c", "print('explicit binding')"])
        self.assertEqual(command.status, Status.OK)
        self.assertEqual(restored.local_environment_id, self.env.id)
        self.assertEqual((session.directory / "run.json").read_bytes(), metadata)

    def test_restored_run_rejects_mismatched_environment_binding(self):
        session = self.create()
        with patch("sbom_builder.runner.PathResolver.resolve", side_effect=AssertionError("no source lookup")), \
                patch("sbom_builder.runner.subprocess.Popen", side_effect=AssertionError("no process")):
            with self.assertRaises(ValueError):
                RunSession.load(session.directory, local_environment_id="different-host")
        self.assertFalse((session.directory / "commands").exists())

    def test_multiple_independent_build_contexts(self):
        roots = (PathRoot("first", self.env.id, str(self.project / "one")),
                 PathRoot("second", self.env.id, str(self.project / "two")))
        for directory in [self.project / "one", self.project / "two"]:
            directory.mkdir()
        resolver = PathResolver(roots, self.env.id)
        builds = tuple(BuildContext(id=name, label="same display name", environment_id=self.env.id,
                                    build_system="custom", configuration={"flag": value},
                                    build_roots=(resolver.resolve(".", name),))
                       for name, value in [("first", True), ("second", False)])
        session = self.create(roots=roots, build_contexts=builds)
        self.assertEqual(len(session.context.build_contexts), 2)
        self.assertNotEqual(session.context.build_contexts[0], session.context.build_contexts[1])
        self.assertEqual(RunSession.load(session.directory).context.build_contexts, builds)

    def test_missing_and_directory_inputs_are_explicit_failures(self):
        session = self.create(inputs=["missing", "."])
        self.assertEqual([x.status for x in session.context.inputs], [Status.FAILED] * 2)
        self.assertTrue(all(x.sha256 is None and x.error for x in session.context.inputs))
        self.assertEqual(len(session.ledger.read()), 2)
        self.assertEqual(session.finalize()["status"], "partial")

    def test_same_content_keeps_both_paths(self):
        for name in ["one", "two"]:
            (self.project / name).write_bytes(b"same content")
        session = self.create(inputs=["one", "two"])
        one, two = session.context.inputs
        self.assertEqual(one.id, two.id)
        self.assertNotEqual(one.path.raw_path, two.path.raw_path)
        self.assertEqual(len(RunSession.load(session.directory).context.inputs), 2)

    def test_run_ids_and_explicit_collision_do_not_overwrite(self):
        self.assertNotEqual(new_run_id(), new_run_id())
        first, second = self.create(), self.create()
        self.assertNotEqual(first.directory, second.directory)
        before = (first.directory / "run.json").read_bytes()
        with self.assertRaises(FileExistsError):
            self.create(run_id=first.context.run_id)
        self.assertEqual((first.directory / "run.json").read_bytes(), before)
        with self.assertRaises(ValueError):
            self.create(run_id="../escape")

    def test_missing_project_and_duplicate_contexts(self):
        with self.assertRaises(FileNotFoundError):
            create_run(self.root / "missing", self.output, capture_git=False)
        b = BuildContext("same", "label", self.env.id)
        with self.assertRaises(ValueError):
            self.create(build_contexts=(b, b))
        for kwargs in [{"build_contexts": ["not-a-model"]}, {"roots": ["bad-root"]},
                       {"analyzers": ["bad-analyzer"]}, {"inputs": "single-string"},
                       {"inputs": [12]}, {"run_id": ""}]:
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                self.create(**kwargs)
        self.assertFalse(self.output.exists())

    def test_run_collision_never_executes_git(self):
        session = self.create(run_id="reserved")
        with patch("sbom_builder.runner._git_capture") as capture:
            with self.assertRaises(FileExistsError):
                create_run(self.project, self.output, run_id="reserved")
            capture.assert_not_called()
        self.assertEqual(RunSession.load(session.directory).context.run_id, "reserved")

    def test_recovery_rejects_mismatched_manifest(self):
        session = self.create()
        path = session.directory / "input-manifest.json"
        manifest = json.loads(path.read_text())
        manifest["run_id"] = "different"
        path.write_text(json.dumps(manifest))
        with self.assertRaises(ValueError):
            RunSession.load(session.directory)

    def test_recovery_rejects_duplicate_json_keys(self):
        session = self.create()
        path = session.directory / "input-manifest.json"
        raw = path.read_text().replace('"schema_version":1', '"schema_version":1,"schema_version":1')
        path.write_text(raw)
        with self.assertRaises(ValueError):
            RunSession.load(session.directory)

    def test_explicit_command_logs_and_failure_status(self):
        session = self.create(analyzers=(AnalyzerInfo("manual", "Python", sys.version, Status.OK),))
        command = session.execute([sys.executable, "-c", "import sys; print('out'); print('err', file=sys.stderr)"],
                                  analyzer_id="manual")
        self.assertEqual(command.status, Status.OK)
        self.assertEqual(command.exit_code, 0)
        self.assertEqual((session.directory / command.stdout_path).read_text().strip(), "out")
        self.assertEqual((session.directory / command.stderr_path).read_text().strip(), "err")
        self.assertEqual(command.stdout_sha256, hashlib.sha256(b"out\n").hexdigest())
        failure = session.execute([sys.executable, "-c", "raise SystemExit(7)"])
        self.assertEqual(failure.status, Status.FAILED)
        self.assertEqual(failure.exit_code, 7)
        missing = session.execute([str(self.root / "nonexistent-executable")])
        self.assertEqual(missing.status, Status.UNAVAILABLE)
        self.assertIsNone(missing.exit_code)
        records = RunSession.load(session.directory).ledger.read()
        self.assertEqual([x.id for x in records], [command.id, failure.id, missing.id])

    def test_timeout_and_bad_cwd_are_recorded(self):
        session = self.create()
        timeout = session.execute([sys.executable, "-c", "import time; time.sleep(20)"], timeout_seconds=0.05)
        self.assertEqual(timeout.status, Status.FAILED)
        self.assertIn("timed out", timeout.error)
        self.assertLess(timeout.duration_seconds, 5)
        cwd = PathResolver(session.context.roots, self.env.id).resolve("absent", "project")
        failed = session.execute([sys.executable, "-c", "raise SystemExit(99)"], cwd)
        self.assertEqual(failed.status, Status.FAILED)
        self.assertIsNone(failed.exit_code)

    @unittest.skipUnless(os.name == "posix", "POSIX process groups required")
    def test_timeout_stops_child_that_ignores_sigterm(self):
        session = self.create()
        ready, survived = self.root / "ready", self.root / "survived"
        child = ("import signal,time; from pathlib import Path; "
                 "signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                 f"Path({str(ready)!r}).write_text('ready'); "
                 f"time.sleep(0.5); Path({str(survived)!r}).write_text('alive'); time.sleep(20)")
        parent = ("import subprocess,sys,time; "
                  f"subprocess.Popen([sys.executable,'-c',{child!r}]); time.sleep(20)")
        command = session.execute([sys.executable, "-c", parent], timeout_seconds=0.3)
        self.assertEqual(command.status, Status.FAILED)
        self.assertTrue(ready.exists(), "Child did not reach its SIGTERM-ignoring state")
        time.sleep(0.4)
        self.assertFalse(survived.exists(), "A descendant survived command timeout cleanup")

    def test_foreign_cwd_is_not_executed_on_host(self):
        foreign = PathRoot("foreign", "another-environment", str(self.project))
        session = self.create(roots=(foreign,))
        cwd = PathResolver(session.context.roots, self.env.id).resolve(".", "foreign")
        command = session.execute([sys.executable, "-c", "raise SystemExit(99)"], cwd)
        self.assertEqual(command.status, Status.FAILED)
        self.assertIsNone(command.exit_code)
        self.assertIsNone(command.cwd.resolved_path)

    def test_shell_strings_and_unknown_contexts_rejected(self):
        session = self.create()
        for argv in ["echo shell", [], [sys.executable, "bad\0arg"]]:
            with self.assertRaises(ValueError):
                session.execute(argv)
        with self.assertRaises(ValueError):
            session.execute([sys.executable], analyzer_id="unknown")
        with self.assertRaises(ValueError):
            session.execute([sys.executable], build_context_id="unknown")

    def test_finalize_seals_and_is_write_once(self):
        session = self.create()
        result = session.finalize()
        self.assertEqual(result["status"], "ok")
        self.assertTrue(session.ledger.verify()["sealed"])
        self.assertEqual(RunSession.load(session.directory).context, session.context)
        before = (session.directory / "result.json").read_bytes()
        with self.assertRaises(FileExistsError):
            session.finalize(Status.FAILED)
        with self.assertRaises(ValueError):
            session.execute([sys.executable, "-c", "pass"])
        self.assertEqual((session.directory / "result.json").read_bytes(), before)

    def test_finalize_recovers_after_result_write_failure(self):
        session = self.create()
        with patch("sbom_builder.runner.write_json_exclusive", side_effect=OSError("write failed")):
            with self.assertRaises(OSError):
                session.finalize()
        self.assertTrue(session.ledger.verify()["sealed"])
        self.assertFalse((session.directory / "result.json").exists())
        seal = (session.directory / "ledger-seal.json").read_bytes()
        recovered = RunSession.load(session.directory)
        result = recovered.finalize()
        self.assertEqual(result["status"], "ok")
        self.assertEqual((session.directory / "ledger-seal.json").read_bytes(), seal)

    def test_partial_coverage_survives_finalization(self):
        session = self.create()
        session.ledger.append(Coverage("coverage", "input-analysis", Status.PARTIAL,
                                       counters={"available": 1, "unresolved": 1}))
        self.assertEqual(session.finalize()["status"], "partial")

    def test_finalization_waits_for_an_inflight_command(self):
        session = self.create()
        ready = self.root / "command-ready"
        script = (f"from pathlib import Path; import time; Path({str(ready)!r}).touch(); "
                  "time.sleep(0.2); print('completed')")
        with ThreadPoolExecutor(max_workers=1) as pool:
            future = pool.submit(session.execute, [sys.executable, "-c", script])
            deadline = time.monotonic() + 2
            while not ready.exists() and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(ready.exists())
            result = session.finalize()
            command = future.result(timeout=2)
        self.assertEqual(command.status, Status.OK)
        self.assertEqual(result["ledger_entries"], 1)
        self.assertEqual(session.ledger.get(command.id), command)

    def test_restore_rejects_missing_ledger_without_recreating_it(self):
        session = self.create()
        path = session.directory / "ledger.jsonl"
        path.unlink()
        with self.assertRaises((ValueError, OSError)):
            RunSession.load(session.directory)
        self.assertFalse(path.exists())

    def test_command_log_hashes_are_verified_on_recovery(self):
        for action in ("remove", "alter"):
            with self.subTest(action=action):
                session = self.create()
                command = session.execute([sys.executable, "-c", "print('original')"])
                self.assertEqual(session.verify_command_logs()["files"], 2)
                path = session.directory / command.stdout_path
                if action == "remove":
                    path.unlink()
                else:
                    path.write_bytes(b"changed")
                with self.assertRaises(ValueError):
                    RunSession.load(session.directory)

    def test_command_log_paths_cannot_escape_the_run(self):
        session = self.create()
        command = session.execute([sys.executable, "-c", "pass"])
        outside = self.output / "outside.log"
        outside.write_bytes(b"outside")
        unsafe = replace(command, id="unsafe-command", stdout_path="../outside.log",
                         stdout_sha256=hashlib.sha256(b"outside").hexdigest())
        session.ledger.append(unsafe)
        with self.assertRaises(ValueError):
            RunSession.load(session.directory)

    def test_interrupted_command_keeps_its_record(self):
        session = self.create()
        popen = subprocess.Popen

        def launch(*args, **kwargs):
            process = popen(*args, **kwargs)
            wait = process.wait
            first = True

            def interrupted_wait(*args, **kwargs):
                nonlocal first
                if first:
                    first = False
                    raise KeyboardInterrupt()
                return wait(*args, **kwargs)

            process.wait = interrupted_wait
            return process

        with patch("sbom_builder.runner.subprocess.Popen", side_effect=launch):
            with self.assertRaises(KeyboardInterrupt):
                session.execute([sys.executable, "-c", "import time; time.sleep(20)"])
        command, = session.ledger.read()
        self.assertEqual(command.status, Status.FAILED)
        self.assertIn("KeyboardInterrupt", command.error)

    @unittest.skipUnless(shutil.which("git"), "Git executable not available")
    def test_git_state_and_probe_commands_are_recorded(self):
        subprocess.run(["git", "init", "-q", str(self.project)], check=True)
        (self.project / "file").write_text("original")
        subprocess.run(["git", "add", "file"], cwd=self.project, check=True)
        subprocess.run(["git", "-c", "user.name=Unit Test", "-c", "user.email=test@example.invalid",
                        "commit", "-q", "-m", "initial"], cwd=self.project, check=True)
        (self.project / "file").write_text("changed")
        session = create_run(self.project, self.output, environment=self.env)
        self.assertEqual(session.context.source.status, Status.OK)
        self.assertTrue(session.context.source.dirty)
        self.assertRegex(session.context.source.commit, r"^[0-9a-f]{40,64}$")
        commands = [r for r in session.ledger.read() if isinstance(r, CommandExecution)]
        self.assertEqual(len(commands), 2)
        self.assertTrue(all(r.argv[0] == "git" for r in commands))

    def test_nongit_directory_is_a_valid_run(self):
        session = create_run(self.project, self.output, environment=self.env)
        self.assertEqual(session.context.source.status, Status.UNAVAILABLE)
        self.assertIsNone(session.context.source.commit)
        self.assertIsNotNone(session.context.source.error)
        self.assertEqual(RunSession.load(session.directory).context, session.context)


if __name__ == "__main__":
    unittest.main()
