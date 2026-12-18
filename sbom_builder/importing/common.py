"""Digest-bound imports into the existing immutable stage-one model."""
from __future__ import annotations

import hashlib
from pathlib import Path

from ..interfaces import AnalysisResult, Availability
from ..ledger import canonical_bytes, decode_json
from ..model import (
    Assertion, AssertionStatus, Component, Coverage, Diagnostic, Evidence,
    InputFile, Relationship, RunContext, SourceLocator, Status,
)
from ..paths import PathResolver


def pointer(parent: str, key: str | int) -> str:
    return parent + "/" + str(key).replace("~", "~0").replace("/", "~1")


def input_key(item: InputFile) -> str:
    # Equal content at two original locations remains two distinct occurrences.
    return hashlib.sha256(canonical_bytes({"input_id": item.id, "path": item.path.to_dict()})).hexdigest()


def record_id(namespace: str, kind: str, locator: str) -> str:
    return kind + ":" + namespace + ":" + hashlib.sha256(locator.encode("utf-8")).hexdigest()


class OfflineInputError(ValueError):
    pass


def capture_input(context: RunContext, item: InputFile, local_environment_id: str) -> bytes:
    """Read only an explicit current/mapped input and verify the actual bytes."""
    if local_environment_id != context.environment.id:
        raise OfflineInputError("Explicit current environment binding does not match the run")
    if item not in context.inputs or item.status != Status.OK or item.sha256 is None:
        raise OfflineInputError("Input is unavailable or not registered in the immutable manifest")
    resolved = PathResolver(context.roots, local_environment_id).resolve(item.path.raw_path, item.path.root_id)
    if resolved.error is not None or resolved.exists is not True or resolved.resolved_path is None:
        raise OfflineInputError(resolved.error or "Input cannot be resolved in this environment")
    path = Path(resolved.resolved_path)
    if not path.is_file():
        raise OfflineInputError("Input is not a regular file")
    raw = path.read_bytes()
    if len(raw) != item.size or hashlib.sha256(raw).hexdigest() != item.sha256:
        raise OfflineInputError("Input bytes changed after the manifest was captured")
    return raw


class Facts:
    """Small per-document fact builder; IDs are locations, never package names."""
    def __init__(self, item: InputFile, build_context_id: str | None, source: str):
        self.item, self.build_context_id, self.source = item, build_context_id, source
        self.namespace = input_key(item)
        self.records, self.diagnostics = [], []
        self.counts = {}
        self._evidence = {}
        self.document_id = self.identifier("document", "")

    def identifier(self, kind: str, locator: str) -> str:
        return record_id(self.namespace, kind, locator)

    def increment(self, key: str, amount: int = 1):
        self.counts[key] = self.counts.get(key, 0) + amount

    def evidence(self, locator: str, *, type: str | None = None) -> str:
        if locator not in self._evidence:
            identifier = self.identifier("evidence", locator)
            self.records.append(Evidence(
                identifier, type or self.source + "-discovery", self.source, self.item.id,
                self.item.path, self.item.sha256, SourceLocator(json_pointer=locator),
                self.build_context_id, AssertionStatus.OBSERVED))
            self._evidence[locator] = identifier
        return self._evidence[locator]

    def claim(self, subject: str, predicate: str, value, locator: str, *, status=AssertionStatus.DECLARED):
        evidence = self.evidence(locator)
        identifier = self.identifier("assertion", predicate + "@" + locator)
        self.records.append(Assertion(identifier, subject, predicate, value, (evidence,),
                                      self.build_context_id, status))
        return identifier

    def document(self, kind: str):
        self.records.append(Component(self.document_id, kind, kind,
                                      {"input_id": self.item.id, "input_sha256": self.item.sha256,
                                       "path": self.item.path.to_dict(), "json_pointer": ""}))

    def diagnostic(self, code: str, message: str, locator: str = "", *, severity="warning",
                   status=Status.PARTIAL, details=None, identity_suffix=""):
        # Diagnostics also retain exact source provenance, including failed parses.
        data = {"input_id": self.item.id, "input_sha256": self.item.sha256,
                "path": self.item.path.to_dict(), "json_pointer": locator, **(details or {})}
        self.diagnostics.append(Diagnostic(
            self.identifier("diagnostic", code + "@" + locator + "#" + identity_suffix), code, message, severity, status,
            self.item.id, self.build_context_id, data))

    def result(self, status: Status | None = None) -> AnalysisResult:
        if status is None:
            status = Status.PARTIAL if any(d.status != Status.OK for d in self.diagnostics) else Status.OK
        for cls, label in ((Component, "ledger_components"), (Evidence, "evidence"),
                           (Assertion, "assertions"), (Relationship, "relationships")):
            self.counts[label] = sum(isinstance(r, cls) for r in self.records)
        self.counts["diagnostics"] = len(self.diagnostics)
        for severity in ("info", "warning", "error"):
            self.counts[severity + "_diagnostics"] = sum(d.severity == severity for d in self.diagnostics)
        coverage = Coverage(self.identifier("coverage", ""), self.source + ":offline-import", status,
                            self.build_context_id, self.counts,
                            ("Counts describe imported source records, not product composition or identity resolution.",))
        return AnalysisResult(status, tuple(self.records), tuple(self.diagnostics), (coverage,))


class OfflineImporter:
    """Base implementation of probe/load using RunContext and PathResolver."""
    source = "offline"

    def __init__(self, item: InputFile, *, local_environment_id: str, raw: bytes | None = None,
                 capture_error: str | None = None):
        self.item, self.local_environment_id, self.raw = item, local_environment_id, raw
        self.capture_error = capture_error

    def probe(self, context: RunContext) -> Availability:
        if self.local_environment_id != context.environment.id:
            return Availability(Status.UNAVAILABLE, "Current environment binding is required")
        if self.item not in context.inputs or self.item.status != Status.OK:
            return Availability(Status.UNAVAILABLE, "Input is absent from the hashed manifest")
        return Availability(Status.OK, "Offline import of an existing file; no external tool is invoked", "1")

    def load(self, context: RunContext):
        if self.capture_error is not None:
            raise OfflineInputError(self.capture_error)
        if self.probe(context).status != Status.OK:
            raise OfflineInputError("Input unavailable or environment binding mismatch")
        raw = self.raw if self.raw is not None else capture_input(context, self.item, self.local_environment_id)
        if hashlib.sha256(raw).hexdigest() != self.item.sha256 or len(raw) != self.item.size:
            raise OfflineInputError("Supplied bytes do not match the immutable input manifest")
        return decode_json(raw)

    def facts(self, context: RunContext, build):
        if build is not None and build not in context.build_contexts:
            raise ValueError("BuildContext is not registered in the run")
        return Facts(self.item, build.id if build else None, self.source)
