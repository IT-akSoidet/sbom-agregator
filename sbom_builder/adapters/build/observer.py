"""Import Observer path collections, not invented process or linker events."""
from __future__ import annotations

from datetime import datetime
from pathlib import PurePosixPath, PureWindowsPath

from ...importing.common import OfflineImporter, pointer
from ...importing.schema import errors
from ...model import AssertionStatus, PathRef, Status
from ...paths import PathResolver


class ObserverImporter(OfflineImporter):
    source = "observer"

    def __init__(self, item, *, local_environment_id, observation_root_id, raw=None, capture_error=None):
        super().__init__(item, local_environment_id=local_environment_id, raw=raw, capture_error=capture_error)
        self.observation_root_id = observation_root_id

    def analyze(self, context, build=None):
        facts = self.facts(context, build)
        self.report = {"format": "Observer observations", "input_id": self.item.id,
                       "path": self.item.path.to_dict(), "input_sha256": self.item.sha256}
        try:
            document = self.load(context)
        except (OSError, ValueError, UnicodeError, RecursionError) as error:
            facts.diagnostic("input-unreadable", str(error), severity="error", status=Status.FAILED)
            result = facts.result(Status.FAILED)
            self.report.update(status=result.status.value, counts=facts.counts)
            return result
        facts.document("observer-observation-document")
        if not isinstance(document, dict):
            facts.claim(facts.document_id, "observer:opaque-document", document, "")
            facts.diagnostic("invalid-observer-document", "Expected a JSON object", severity="error", status=Status.FAILED)
            result = facts.result(Status.FAILED)
            self.report.update(status=result.status.value, counts=facts.counts)
            return result
        validation = errors(document, "observer-observations.schema.json")
        facts.counts.update(schema_errors=len(validation), opened=0, executed=0, skipped_paths=0, unsupported_constructs=0)
        for i, error in enumerate(validation):
            facts.diagnostic("source-schema-error", error["message"], error["pointer"], identity_suffix=str(i),
                             severity="error", details={"source_pointer": error["pointer"], "validator": error["validator"]})
        root = next((r for r in context.roots if r.id == self.observation_root_id), None)
        if root is None or root.environment_id == self.local_environment_id or root.local_path is not None:
            raise ValueError("Observer paths require a registered foreign root without a local mapping")
        resolver = PathResolver(context.roots, self.local_environment_id)
        for key, value in document.items():
            locator = pointer("", key)
            if key not in {"opened", "executed"}:
                facts.claim(facts.document_id, "observer:" + key, value, locator)
                if key not in {"start", "stop", "workingDirectory"}:
                    facts.increment("unsupported_constructs")
                    facts.diagnostic("unknown-observer-field", "Unknown field retained without interpretation", locator,
                                     status=Status.UNSUPPORTED)
                continue
            if not isinstance(value, list):
                facts.claim(facts.document_id, "observer:" + key + "-unparsed", value, locator)
                continue
            for i, path in enumerate(value):
                leaf = pointer(locator, i)
                if not isinstance(path, str) or not path or "\0" in path:
                    facts.increment("skipped_paths")
                    facts.claim(facts.document_id, "observer:invalid-path", path, leaf)
                    continue
                style = PureWindowsPath if root.path_style == "windows" else PurePosixPath
                if style(path).is_absolute():
                    reference = resolver.resolve(path, self.observation_root_id)
                else:
                    reference = PathRef(path, root.id, root.environment_id,
                                        error="Relative observed path has no per-process cwd")
                    facts.diagnostic("observer-relative-path", "Retained without guessing a process cwd", leaf)
                facts.evidence(leaf, type="observer-path-observed")
                facts.claim(facts.document_id, "observer:" + key + "-path", reference.to_dict(), leaf,
                            status=AssertionStatus.OBSERVED)
                facts.increment(key)
        facts.claim(facts.document_id, "import:observation-granularity", "path-list", "")
        facts.diagnostic("observer-path-list-only", "No PID, per-event timestamp, argv, open result or target linkage in this format",
                         status=Status.PARTIAL)
        duration = None
        try:
            duration = (datetime.fromisoformat(document["stop"].replace("Z", "+00:00")) -
                        datetime.fromisoformat(document["start"].replace("Z", "+00:00"))).total_seconds()
            if duration < 0:
                facts.diagnostic("observer-negative-duration", "Stop precedes start", "/stop", severity="error")
        except (KeyError, TypeError, ValueError, AttributeError):
            facts.diagnostic("observer-time-unresolved", "Capture duration cannot be established", "/stop")
        result = facts.result()
        self.report.update(status=result.status.value, schema_valid=not validation, schema_errors=validation,
                           counts=facts.counts, duration_seconds=duration,
                           opened_unique=len(set(p for p in document.get("opened", []) if isinstance(p, str))) if isinstance(document.get("opened"), list) else 0,
                           executed_unique=len(set(p for p in document.get("executed", []) if isinstance(p, str))) if isinstance(document.get("executed"), list) else 0,
                           granularity="path-list", working_directory=document.get("workingDirectory"))
        return result
