"""Append-only, digest-checked local evidence storage; no analyzer execution.

Each JSONL entry binds its type, sequence and predecessor to a SHA-256 digest.
This detects accidental changes and, after sealing, truncation. It is not a
signed log or a filesystem WORM guarantee against a user who can rewrite files.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Iterable

from .model import (
    MODEL_TYPES, Artifact, Assertion, CommandExecution, Diagnostic, Evidence,
    PathRef, Relationship, RunContext, Status,
)
from .validation import validate_document, validate_model, validate_record


class LedgerError(ValueError):
    """Invalid ledger operation or inconsistent provenance."""


class LedgerCorruptionError(LedgerError):
    """The stored log, its references or its seal failed verification."""


class LedgerSealedError(LedgerError):
    """A finalized ledger cannot receive further records."""


class LedgerBusyError(LedgerError):
    """Another writer holds the lock; no stale lock is removed automatically."""


def canonical_bytes(value: object) -> bytes:
    return json.dumps(value, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":"), allow_nan=False).encode("utf-8")


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise LedgerCorruptionError(f"Duplicate JSON key: {key}")
        result[key] = value
    return result


def _constant(value):
    raise LedgerCorruptionError(f"Non-finite JSON value: {value}")


def decode_json(data: str | bytes):
    """Strict shared JSON decoder for stored metadata and captured inputs."""
    return json.loads(data, object_pairs_hook=_pairs,
                      parse_constant=_constant)


def read_json(path: Path):
    return decode_json(path.read_text(encoding="utf-8"))


def write_json_exclusive(path: Path, value: object) -> None:
    """Write once. Never replace even an existing empty file or symlink."""
    data = canonical_bytes(value) + b"\n"
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


@contextmanager
def exclusive_lock(path: Path, timeout: float = 5.0):
    """Portable exclusive-create lock; stale locks require explicit recovery."""
    deadline = time.monotonic() + timeout
    while True:
        try:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            break
        except FileExistsError:
            if time.monotonic() >= deadline:
                raise LedgerBusyError(f"Storage lock exists: {path}") from None
            time.sleep(0.01)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(str(os.getpid()) + "\n")
            stream.flush()
        yield
    finally:
        path.unlink()


class EvidenceLedger:
    def __init__(self, directory: Path, context: RunContext, *, lock_timeout: float = 5.0,
                 create: bool = True):
        self.directory = Path(directory)
        if not self.directory.is_dir():
            raise LedgerError("Ledger directory must already exist")
        validate_model(context)
        self.context = context
        self.context_sha256 = hashlib.sha256(canonical_bytes(context.to_dict())).hexdigest()
        self.path = self.directory / "ledger.jsonl"
        self.seal_path = self.directory / "ledger-seal.json"
        self.lock_path = self.directory / ".ledger.lock"
        self.lock_timeout = lock_timeout
        self._roots = {r.id: r for r in context.roots}
        self._builds = {b.id: b for b in context.build_contexts}
        self._analyzers = {a.id: a for a in context.analyzers}
        if len(self._roots) != len(context.roots):
            raise LedgerError("Duplicate path root IDs")
        if len(self._builds) != len(context.build_contexts):
            raise LedgerError("Duplicate build context IDs")
        if len(self._analyzers) != len(context.analyzers):
            raise LedgerError("Duplicate analyzer IDs")
        self._inputs = {}
        for item in context.inputs:
            previous = self._inputs.setdefault(item.id, [])
            if previous and (previous[0].sha256, previous[0].size) != (item.sha256, item.size):
                raise LedgerError("An input ID has inconsistent content metadata")
            previous.append(item)
        self._base_ids = {context.run_id, context.environment.id, *self._builds,
                          *self._analyzers, *self._inputs}
        self._base_ids.update(r.environment_id for r in context.roots)
        self._base_ids.update(b.environment_id for b in context.build_contexts)
        namespaces = {"run": {context.run_id}, "build": set(self._builds),
                      "analyzer": set(self._analyzers), "input": set(self._inputs),
                      "environment": {context.environment.id, *(r.environment_id for r in context.roots),
                                      *(b.environment_id for b in context.build_contexts)}}
        owners = {}
        for namespace, identifiers in namespaces.items():
            for identifier in identifiers:
                if identifier in owners:
                    raise LedgerError(f"ID is ambiguous between {owners[identifier]} and {namespace}: {identifier}")
                owners[identifier] = namespace
        self._check_path(context.project_root)
        for item in context.inputs:
            self._check_path(item.path)
        for build in context.build_contexts:
            for path in (*build.build_roots, *build.artifact_roots):
                self._check_path(path)
        with self._lock():
            if self.path.is_symlink():
                raise LedgerError("Ledger file must not be a symlink")
            if not self.path.exists():
                if not create or self.seal_path.exists():
                    raise LedgerCorruptionError("Ledger file is missing; restoration never creates a replacement")
                with self.path.open("xb") as stream:
                    stream.flush()
                    os.fsync(stream.fileno())
            self._scan()

    def _lock(self):
        return exclusive_lock(self.lock_path, self.lock_timeout)

    def _check_path(self, path: PathRef) -> None:
        root = self._roots.get(path.root_id)
        if root is None or root.environment_id != path.environment_id:
            raise LedgerError("Path root/environment does not belong to this run")
        if path.resolved_path is not None:
            if path.resolution_environment_id != self.context.environment.id:
                raise LedgerError("A resolved path must name the local resolution environment")
            if path.environment_id != self.context.environment.id and root.local_path is None:
                raise LedgerError("Foreign paths require an explicit root mapping")

    def _validate_references(self, record, records: dict) -> None:
        identifier = record.id
        if identifier in records or identifier in self._base_ids:
            raise LedgerError(f"ID already exists: {identifier}")
        build_id = getattr(record, "build_context_id", None)
        if build_id is not None and build_id not in self._builds:
            raise LedgerError(f"Unknown build context: {build_id}")
        known = self._base_ids | records.keys()
        if isinstance(record, (Artifact, Evidence)):
            self._check_path(record.path)
        if isinstance(record, Evidence):
            matches = self._inputs.get(record.input_id, [])
            if not any(item.status == Status.OK and item.sha256 == record.input_sha256
                       and item.path == record.path for item in matches):
                raise LedgerError("Evidence must reference a hashed manifest input and its original path")
        if isinstance(record, (Assertion, Relationship)):
            if record.subject_id not in known:
                raise LedgerError(f"Unknown subject: {record.subject_id}")
            if isinstance(record, Relationship) and record.object_id not in known:
                raise LedgerError(f"Unknown relationship object: {record.object_id}")
            endpoints = [record.subject_id]
            if isinstance(record, Relationship):
                endpoints.append(record.object_id)
            for endpoint in endpoints:
                endpoint_context = (endpoint if endpoint in self._builds else
                                    getattr(records.get(endpoint), "build_context_id", None))
                if endpoint_context is not None and endpoint_context != build_id:
                    raise LedgerError("A build-specific subject/object requires its own context")
            for evidence_id in record.evidence_ids:
                evidence = records.get(evidence_id)
                if not isinstance(evidence, Evidence):
                    raise LedgerError(f"Unknown evidence: {evidence_id}")
                if evidence.build_context_id is not None and evidence.build_context_id != build_id:
                    raise LedgerError("Evidence from another build context cannot support this record")
        if isinstance(record, Diagnostic) and record.subject_id is not None and record.subject_id not in known:
            raise LedgerError(f"Unknown diagnostic subject: {record.subject_id}")
        if isinstance(record, CommandExecution):
            self._check_path(record.cwd)
            if record.environment_id != self.context.environment.id:
                raise LedgerError("Commands must record the local execution environment")
            if record.analyzer_id is not None and record.analyzer_id not in self._analyzers:
                raise LedgerError("Unknown analyzer ID")

    def _scan(self):
        records, previous, count = {}, None, 0
        if self.path.is_symlink() or not self.path.is_file():
            raise LedgerCorruptionError("Ledger must be an existing regular file, not a symlink")
        try:
            with self.path.open("rb") as stream:
                for count, line in enumerate(stream, 1):
                    if not line.endswith(b"\n"):
                        raise LedgerCorruptionError(f"Truncated entry at line {count}")
                    entry = json.loads(line.decode("utf-8"), object_pairs_hook=_pairs,
                                       parse_constant=_constant)
                    validate_document(entry, "ledger-entry")
                    if (entry["run_id"] != self.context.run_id
                            or entry["context_sha256"] != self.context_sha256):
                        raise LedgerCorruptionError("Ledger is bound to another run context")
                    digest = entry["sha256"]
                    payload = {k: v for k, v in entry.items() if k != "sha256"}
                    if hashlib.sha256(canonical_bytes(payload)).hexdigest() != digest:
                        raise LedgerCorruptionError(f"Digest mismatch at line {count}")
                    if entry["sequence"] != count or entry["previous_sha256"] != previous:
                        raise LedgerCorruptionError(f"Broken sequence/hash chain at line {count}")
                    validate_record(entry["record_type"], entry["record"])
                    record = MODEL_TYPES[entry["record_type"]].from_dict(entry["record"])
                    self._validate_references(record, records)
                    records[record.id] = record
                    previous = digest
            if self.seal_path.is_symlink() or (self.seal_path.exists() and not self.seal_path.is_file()):
                raise LedgerCorruptionError("Ledger seal must be a regular file, not a symlink")
            if self.seal_path.exists():
                seal = read_json(self.seal_path)
                validate_document(seal, "ledger-seal")
                if seal != {"schema_version": 1, "run_id": self.context.run_id,
                            "context_sha256": self.context_sha256,
                            "entries": count, "last_sha256": previous}:
                    raise LedgerCorruptionError("Ledger differs from its final seal")
        except LedgerCorruptionError:
            raise
        except Exception as error:
            raise LedgerCorruptionError(f"Invalid ledger: {error}") from error
        return records, previous, count

    def append(self, record) -> str:
        return self.append_many((record,))[0]

    def append_many(self, records: Iterable) -> tuple[str, ...]:
        """Prevalidate an entire batch before writing; never edit prior entries.

        Batches amortize log replay; they are not storage transactions. A partial
        final line is rejected on reopening. A valid whole-record prefix may
        survive interruption; a final seal detects later prefix truncation.
        No automatic repair, rollback or deletion is performed.
        """
        with self._lock():
            if self.seal_path.exists():
                raise LedgerSealedError("Ledger is sealed")
            index, previous, count = self._scan()
            entries, digests = [], []
            for record in records:
                record_type = next((name for name, cls in MODEL_TYPES.items() if type(record) is cls), None)
                if record_type is None:
                    raise LedgerError(f"Unsupported model type: {type(record).__name__}")
                data = record.to_dict()
                validate_record(record_type, data)
                # Detach values from caller-owned objects before persistence.
                detached = MODEL_TYPES[record_type].from_dict(data)
                self._validate_references(detached, index)
                count += 1
                payload = {"schema_version": 1, "run_id": self.context.run_id,
                           "context_sha256": self.context_sha256,
                           "sequence": count, "previous_sha256": previous,
                           "record_type": record_type, "record": data}
                previous = hashlib.sha256(canonical_bytes(payload)).hexdigest()
                entry = {**payload, "sha256": previous}
                validate_document(entry, "ledger-entry")
                entries.append(canonical_bytes(entry) + b"\n")
                digests.append(previous)
                index[detached.id] = detached
            if entries:
                with self.path.open("ab") as stream:
                    for entry in entries:
                        stream.write(entry)
                    stream.flush()
                    os.fsync(stream.fileno())
            return tuple(digests)

    def read(self) -> tuple:
        with self._lock():
            records, _, _ = self._scan()
            return tuple(records.values())

    def get(self, identifier: str):
        with self._lock():
            records, _, _ = self._scan()
            return records[identifier]

    def verify(self) -> dict:
        with self._lock():
            _, last, count = self._scan()
            return {"entries": count, "last_sha256": last, "sealed": self.seal_path.exists()}

    def seal(self) -> dict:
        with self._lock():
            _, last, count = self._scan()
            value = {"schema_version": 1, "run_id": self.context.run_id,
                     "context_sha256": self.context_sha256,
                     "entries": count, "last_sha256": last}
            validate_document(value, "ledger-seal")
            write_json_exclusive(self.seal_path, value)
            return value
