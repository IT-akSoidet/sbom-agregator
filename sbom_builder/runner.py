"""Local run infrastructure; no build-system or scanner discovery is performed.

Run metadata is written once. Only explicit argv supplied to execute() is run;
optional Git metadata probes are read-only and recorded as commands as well.
"""
from __future__ import annotations

import hashlib
import os
import platform
import re
import signal
import subprocess
import time
from datetime import datetime, timezone
from dataclasses import replace
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Iterable, Sequence
from uuid import uuid4

from .ledger import (
    EvidenceLedger, LedgerCorruptionError, exclusive_lock, read_json,
    write_json_exclusive,
)
from .model import (
    AnalyzerInfo, BuildContext, CommandExecution, Coverage, Diagnostic, EnvironmentInfo,
    InputFile, PathRef, PathRoot, RunContext, SourceState, Status,
)
from .paths import PathResolver, sha256_file
from .validation import validate_document, validate_model


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def new_run_id() -> str:
    """UTC time is for humans; a UUID and exclusive mkdir provide uniqueness."""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S.%fZ")
    return f"{stamp}-{uuid4().hex}"


def _write_bytes_once(path: Path, raw: bytes) -> None:
    with path.open("xb") as stream:
        stream.write(raw)
        stream.flush()
        os.fsync(stream.fileno())


def _stop(process: subprocess.Popen) -> None:
    """Stop the explicit command and its POSIX process group on timeout."""
    if process.poll() is not None:
        if os.name == "posix":
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        return
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGTERM)
        else:
            process.terminate()
        process.wait(timeout=1)
        # The group leader may exit before a child that ignores SIGTERM. A
        # remaining group is still owned by this invocation, so stop it too.
        if os.name == "posix":
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
    except subprocess.TimeoutExpired:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL)
        else:
            process.kill()
        process.wait()
    except ProcessLookupError:
        process.wait()


def _git_capture(project: Path) -> tuple[SourceState, list[dict]]:
    """Collect only Git identity/status, never project commands or hooks."""
    captures = []
    for suffix in [("rev-parse", "HEAD"),
                   ("status", "--porcelain=v1", "--untracked-files=normal", "--", ".")]:
        argv = ("git", "--no-optional-locks", "-c", "core.fsmonitor=false", *suffix)
        started_at, started = _utc_now(), time.monotonic()
        try:
            process = subprocess.run(argv, cwd=project, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, timeout=10, check=False)
            code, out, err = process.returncode, process.stdout, process.stderr
            status = Status.OK if code == 0 else Status.FAILED
            error = None if code == 0 else f"Git metadata command exited with {code}"
        except FileNotFoundError as exception:
            code, out, err = None, b"", b""
            status, error = Status.UNAVAILABLE, str(exception)
        except subprocess.TimeoutExpired as exception:
            code, out, err = None, exception.stdout or b"", exception.stderr or b""
            status, error = Status.FAILED, "Git metadata command timed out"
        except OSError as exception:
            code, out, err = None, b"", b""
            status, error = Status.FAILED, str(exception)
        captures.append({"argv": argv, "started_at": started_at, "ended_at": _utc_now(),
                         "duration_seconds": time.monotonic() - started, "status": status,
                         "exit_code": code, "error": error, "stdout": out, "stderr": err})
        if status != Status.OK:
            message = err.decode("utf-8", errors="replace").strip() or error
            return SourceState(status=Status.UNAVAILABLE, error=message), captures
    commit = captures[0]["stdout"].decode("utf-8", errors="replace").strip()
    raw_status = captures[1]["stdout"]
    return SourceState(commit=commit, dirty=bool(raw_status),
                       status_text=raw_status.decode("utf-8", errors="replace"),
                       status_sha256=hashlib.sha256(raw_status).hexdigest(),
                       status=Status.OK), captures


def _unique(items: Iterable, label: str, expected_type: type) -> tuple:
    result = tuple(items)
    if any(not isinstance(item, expected_type) for item in result):
        raise ValueError(f"{label} values must be {expected_type.__name__} models")
    for item in result:
        validate_model(item)
    ids = [item.id for item in result]
    if len(set(ids)) != len(ids):
        raise ValueError(f"Duplicate {label} IDs")
    return result


class RunSession:
    """A run's immutable context and append-only evidence/command collection."""

    def __init__(self, directory: Path, context: RunContext, *, create_ledger: bool = True,
                 local_environment_id: str | None = None):
        if local_environment_id is not None and local_environment_id != context.environment.id:
            raise ValueError("Explicit local environment binding does not match the recorded run")
        self._directory = Path(directory)
        self._context = context
        self._local_environment_id = local_environment_id
        self._ledger = EvidenceLedger(self._directory, context, create=create_ledger)

    @property
    def directory(self) -> Path:
        return self._directory

    @property
    def context(self) -> RunContext:
        return self._context

    @property
    def local_environment_id(self) -> str | None:
        """Caller-confirmed execution binding; never inferred from old metadata."""
        return self._local_environment_id

    @property
    def ledger(self):
        return self._ledger

    @classmethod
    def load(cls, directory: Path, *, local_environment_id: str | None = None) -> "RunSession":
        """Restore metadata only unless the caller explicitly binds this host."""
        directory = Path(directory)
        with exclusive_lock(directory / ".run-operation.lock"):
            return cls._load_locked(directory, local_environment_id=local_environment_id)

    @classmethod
    def _load_locked(cls, directory: Path, *, local_environment_id: str | None = None) -> "RunSession":
        raw = read_json(directory / "run.json")
        manifest = read_json(directory / "input-manifest.json")
        validate_document(raw, "run")
        validate_document(manifest, "manifest")
        context = RunContext.from_dict(raw)
        validate_model(context)
        expected = {"schema_version": context.schema_version, "run_id": context.run_id,
                    "inputs": [item.to_dict() for item in context.inputs]}
        if manifest != expected:
            raise ValueError("Input manifest does not match immutable RunContext")
        session = cls(directory, context, create_ledger=False,
                      local_environment_id=local_environment_id)
        info = session.ledger.verify()
        session.verify_command_logs()
        result_path = directory / "result.json"
        if result_path.exists():
            result = read_json(result_path)
            validate_document(result, "result")
            if (not info["sealed"] or result["run_id"] != context.run_id or
                    result["ledger_entries"] != info["entries"] or
                    result["ledger_last_sha256"] != info["last_sha256"]):
                raise ValueError("Final result does not match the sealed ledger")
        return session

    def verify_command_logs(self) -> dict:
        """Verify files owned by the run, without re-reading external inputs."""
        count = 0
        root = self.directory.resolve(strict=True)
        for record in self.ledger.read():
            if not isinstance(record, CommandExecution):
                continue
            for name in ("stdout", "stderr"):
                raw, expected = getattr(record, name + "_path"), getattr(record, name + "_sha256")
                if raw is None and expected is None:
                    continue
                if raw is None or expected is None:
                    raise LedgerCorruptionError("Command log path and digest must both be present")
                path = PurePosixPath(raw.replace("\\", "/"))
                if (path.is_absolute() or PureWindowsPath(raw).drive or not path.parts or
                        ".." in path.parts):
                    raise LedgerCorruptionError("Command log path must stay inside the run directory")
                candidate = self.directory.joinpath(*path.parts)
                try:
                    candidate.resolve(strict=True).relative_to(root)
                    if candidate.is_symlink() or not candidate.is_file():
                        raise ValueError("Command log is not a regular file")
                    actual = sha256_file(candidate)
                except (OSError, ValueError) as error:
                    raise LedgerCorruptionError(f"Command log is unavailable: {raw}") from error
                if actual != expected:
                    raise LedgerCorruptionError(f"Command log hash mismatch: {raw}")
                count += 1
        return {"files": count, "status": Status.OK.value}

    def _active(self) -> None:
        if (self.directory / "result.json").exists() or self.ledger.verify()["sealed"]:
            raise ValueError("Run is finalized or sealed")

    def _persist_capture(self, capture: dict, cwd: PathRef, *, analyzer_id=None,
                         build_context_id=None) -> CommandExecution:
        identifier = "command-" + uuid4().hex
        command_dir = self.directory / "commands" / identifier
        command_dir.mkdir(parents=True, exist_ok=False)
        stdout, stderr = command_dir / "stdout.log", command_dir / "stderr.log"
        _write_bytes_once(stdout, capture["stdout"])
        _write_bytes_once(stderr, capture["stderr"])
        record = CommandExecution(
            id=identifier, argv=tuple(capture["argv"]), cwd=cwd,
            environment_id=self.context.environment.id,
            started_at=capture["started_at"], ended_at=capture["ended_at"],
            duration_seconds=capture["duration_seconds"], status=capture["status"],
            exit_code=capture["exit_code"], error=capture["error"],
            stdout_path=str(stdout.relative_to(self.directory)),
            stderr_path=str(stderr.relative_to(self.directory)),
            stdout_sha256=sha256_file(stdout), stderr_sha256=sha256_file(stderr),
            analyzer_id=analyzer_id, build_context_id=build_context_id)
        self.ledger.append(record)
        return record

    def execute(self, argv: Sequence[str], cwd: PathRef | None = None, *,
                timeout_seconds: float = 60, analyzer_id: str | None = None,
                build_context_id: str | None = None) -> CommandExecution:
        """Execute exactly argv (shell=False), preserving separate logs and status.

        The method does not choose analyzers, build commands, or an environment.
        Only paths resolved in this run's local environment may be used as cwd.
        """
        with exclusive_lock(self.directory / ".run-operation.lock"):
            return self._execute_locked(argv, cwd, timeout_seconds=timeout_seconds,
                                        analyzer_id=analyzer_id, build_context_id=build_context_id)

    def _execute_locked(self, argv: Sequence[str], cwd: PathRef | None = None, *,
                        timeout_seconds: float = 60, analyzer_id: str | None = None,
                        build_context_id: str | None = None) -> CommandExecution:
        if self.local_environment_id != self.context.environment.id:
            raise ValueError("Execution requires an explicit matching local environment binding")
        self._active()
        if (isinstance(argv, (str, bytes)) or not isinstance(argv, Sequence) or not argv or
                any(not isinstance(arg, str) or "\0" in arg for arg in argv) or not argv[0]):
            raise ValueError("argv must be a nonempty sequence of strings")
        if type(timeout_seconds) not in (int, float) or not 0 < timeout_seconds < float("inf"):
            raise ValueError("timeout_seconds must be finite and positive")
        if analyzer_id is not None and analyzer_id not in {a.id for a in self.context.analyzers}:
            raise ValueError("Unknown analyzer ID")
        if build_context_id is not None and build_context_id not in {b.id for b in self.context.build_contexts}:
            raise ValueError("Unknown BuildContext ID")
        cwd = cwd or self.context.project_root
        validate_model(cwd)
        resolver = PathResolver(self.context.roots, self.context.environment.id)
        resolved = resolver.resolve(cwd.raw_path, cwd.root_id)
        if resolved.environment_id != cwd.environment_id:
            raise ValueError("Command cwd environment does not match its declared root")

        identifier = "command-" + uuid4().hex
        command_dir = self.directory / "commands" / identifier
        command_dir.mkdir(parents=True, exist_ok=False)
        stdout, stderr = command_dir / "stdout.log", command_dir / "stderr.log"
        started_at, started = _utc_now(), time.monotonic()
        code, error, status = None, None, Status.FAILED
        interruption = None
        with stdout.open("xb") as out, stderr.open("xb") as err:
            if (resolved.resolved_path is None or resolved.error is not None or
                    resolved.resolution_environment_id != self.context.environment.id or
                    not Path(resolved.resolved_path).is_dir()):
                error = "Command cwd is not an available directory in the local environment"
            else:
                try:
                    process = subprocess.Popen(tuple(argv), cwd=resolved.resolved_path,
                                               stdout=out, stderr=err, shell=False,
                                               start_new_session=(os.name == "posix"))
                    try:
                        code = process.wait(timeout=timeout_seconds)
                        status = Status.OK if code == 0 else Status.FAILED
                        if code != 0:
                            error = f"Command exited with {code}"
                    except subprocess.TimeoutExpired:
                        _stop(process)
                        code, error = process.returncode, f"Command timed out after {timeout_seconds} seconds"
                    except BaseException as exception:
                        _stop(process)
                        code = process.returncode
                        error = f"Command interrupted: {type(exception).__name__}"
                        interruption = exception
                except FileNotFoundError as exception:
                    status, error = Status.UNAVAILABLE, str(exception)
                except OSError as exception:
                    error = str(exception)
            out.flush()
            err.flush()
            os.fsync(out.fileno())
            os.fsync(err.fileno())
        record = CommandExecution(
            id=identifier, argv=tuple(argv), cwd=resolved,
            environment_id=self.context.environment.id,
            started_at=started_at, ended_at=_utc_now(),
            duration_seconds=time.monotonic() - started,
            status=status, exit_code=code, error=error,
            stdout_path=str(stdout.relative_to(self.directory)),
            stderr_path=str(stderr.relative_to(self.directory)),
            stdout_sha256=sha256_file(stdout), stderr_sha256=sha256_file(stderr),
            analyzer_id=analyzer_id, build_context_id=build_context_id)
        self.ledger.append(record)
        if interruption is not None:
            raise interruption
        return record

    def finalize(self, status: Status | None = None) -> dict:
        """Seal the ledger and create a terminal result without overwriting it."""
        with exclusive_lock(self.directory / ".run-operation.lock"):
            return self._finalize_locked(status)

    def _finalize_locked(self, status: Status | None = None) -> dict:
        path = self.directory / "result.json"
        if path.exists():
            raise FileExistsError(path)
        if status is not None:
            status = Status(status)
        if self.ledger.verify()["sealed"]:
            # A prior finalization may have sealed successfully before a
            # metadata write failed. The verified seal is immutable/reusable.
            seal = read_json(self.directory / "ledger-seal.json")
        else:
            seal = self.ledger.seal()
        self.verify_command_logs()
        if status is None:
            incomplete = any(item.status != Status.OK for item in self.context.inputs)
            for record in self.ledger.read():
                if isinstance(record, (CommandExecution, Diagnostic, Coverage)) and record.status not in (Status.OK, Status.SKIPPED):
                    incomplete = True
            status = Status.PARTIAL if incomplete else Status.OK
        result = {"schema_version": self.context.schema_version, "run_id": self.context.run_id,
                  "status": status.value, "ended_at": _utc_now(),
                  "ledger_entries": seal["entries"], "ledger_last_sha256": seal["last_sha256"]}
        validate_document(result, "result")
        write_json_exclusive(path, result)
        return result


def create_run(project: Path, output_root: Path, *,
               build_contexts: Iterable[BuildContext] = (),
               inputs: Iterable[Path | str | PathRef] = (),
               analyzers: Iterable[AnalyzerInfo] = (),
               environment: EnvironmentInfo | None = None,
               roots: Iterable[PathRoot] = (), run_id: str | None = None,
               capture_git: bool = True) -> RunSession:
    """Create an immutable run for any existing project directory.

    Build contexts and analyzers are supplied, not auto-discovered. Relative
    input names use only the declared project root. Other or historical roots
    can be referenced explicitly with a PathRef; there is no host fallback.
    """
    project = Path(project).resolve(strict=True)
    if not project.is_dir():
        raise NotADirectoryError(project)
    identifier = new_run_id() if run_id is None else run_id
    if not isinstance(identifier, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,199}", identifier):
        raise ValueError("Run ID must be a safe, nonempty directory name")
    if environment is None:
        environment = EnvironmentInfo(
            id="environment-" + uuid4().hex, os_name=platform.system(),
            architecture=platform.machine(), description="Local execution environment")
    if not isinstance(environment, EnvironmentInfo):
        raise ValueError("environment must be an EnvironmentInfo model")
    if type(capture_git) is not bool:
        raise ValueError("capture_git must be boolean")
    if isinstance(inputs, (str, bytes)):
        raise ValueError("inputs must be an iterable of paths, not a single string")
    validate_model(environment)
    project_model = PathRoot("project", environment.id, str(project),
                             path_style="windows" if os.name == "nt" else "posix")
    root_records = _unique((project_model, *tuple(roots)), "root", PathRoot)
    build_records = _unique(build_contexts, "BuildContext", BuildContext)
    analyzer_records = _unique(analyzers, "analyzer", AnalyzerInfo)
    resolver = PathResolver(root_records, environment.id)
    project_ref = resolver.resolve(".", "project")
    captured_inputs = []
    for item in inputs:
        if isinstance(item, PathRef):
            reference = resolver.resolve(item.raw_path, item.root_id)
            if reference.environment_id != item.environment_id:
                raise ValueError("Input PathRef environment does not match its root")
        else:
            if not isinstance(item, (Path, str)):
                raise ValueError("inputs must contain Path, str or PathRef values")
            reference = resolver.resolve(str(item), "project")
        digest, size, error = None, None, reference.error
        if reference.resolved_path is not None and error is None:
            path = Path(reference.resolved_path)
            try:
                before = path.stat()
                if not path.is_file():
                    raise ValueError("Input is not a regular file")
                digest = sha256_file(path)
                after = path.stat()
                if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                    raise ValueError("Input changed while hashing")
                size = after.st_size
            except (OSError, ValueError) as exception:
                digest, size, error = None, None, str(exception)
        if digest is None and error is None:
            error = "Input cannot be resolved in the local environment"
        captured_inputs.append(InputFile(
            id="sha256:" + digest if digest else "missing-" + uuid4().hex,
            path=reference, sha256=digest, size=size,
            status=Status.OK if digest else Status.FAILED, error=error))
    context = RunContext(run_id=identifier, created_at=_utc_now(), project_root=project_ref,
                         environment=environment, roots=root_records,
                         source=SourceState(status=Status.SKIPPED),
                         build_contexts=build_records, inputs=tuple(captured_inputs),
                         analyzers=analyzer_records)
    validate_model(context)
    manifest = {"schema_version": context.schema_version, "run_id": context.run_id,
                "inputs": [item.to_dict() for item in context.inputs]}
    validate_document(manifest, "manifest")
    directory = Path(output_root).absolute() / identifier
    directory.parent.mkdir(parents=True, exist_ok=True)
    directory.mkdir(exist_ok=False)
    # Reserve the run before probing Git: a colliding run ID must not execute
    # even read-only subprocesses whose records cannot be added to that run.
    source, git_commands = (_git_capture(project) if capture_git else
                            (SourceState(status=Status.SKIPPED), []))
    context = replace(context, source=source)
    validate_model(context)
    with exclusive_lock(directory / ".run-operation.lock"):
        write_json_exclusive(directory / "run.json", context.to_dict())
        write_json_exclusive(directory / "input-manifest.json", manifest)
        session = RunSession(directory, context, local_environment_id=environment.id)
        for capture in git_commands:
            session._persist_capture(capture, project_ref)
        for item in context.inputs:
            if item.status != Status.OK:
                session.ledger.append(Diagnostic(
                    id="diagnostic-" + uuid4().hex, code="input-unavailable",
                    message=item.error or "Input unavailable", subject_id=item.id,
                    status=Status.FAILED, details={"path": item.path.to_dict()}))
    return session
