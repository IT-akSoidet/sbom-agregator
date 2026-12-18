"""Static ELF/ar adapter producing existing Artifact/Evidence/Assertion models."""
from __future__ import annotations

import hashlib
import mmap
from pathlib import Path

from ...binary.discovery import classify
from ...binary.formats import BinaryFormatError, UnsupportedBinaryFormat, parse_archive, parse_elf
from ...interfaces import AnalysisResult, Availability
from ...importing.common import input_key, record_id
from ...ledger import canonical_bytes
from ...model import Artifact, Assertion, AssertionStatus, Coverage, Diagnostic, Evidence, SourceLocator, Status
from ...paths import PathResolver


def artifact_id(item, build_id):
    namespace = hashlib.sha256(canonical_bytes({"input": input_key(item), "build": build_id})).hexdigest()
    return record_id(namespace, "artifact", "")


class BinaryAnalyzer:
    def __init__(self, item, *, local_environment_id, discovery_kind="binary-candidate"):
        self.item, self.local_environment_id, self.discovery_kind = item, local_environment_id, discovery_kind

    def probe(self, context):
        if self.local_environment_id != context.environment.id or self.item not in context.inputs or self.item.status != Status.OK:
            return Availability(Status.UNAVAILABLE, "A registered readable input and explicit local environment are required")
        return Availability(Status.OK, "Built-in static parser; no project program or dynamic loader is invoked", "elf-ar-v1")

    def analyze(self, context, build=None):
        if build is not None and build not in context.build_contexts:
            raise ValueError("Unknown BuildContext")
        build_id = build.id if build else None
        identifier = artifact_id(self.item, build_id)
        records, diagnostics, metadata, status = [], [], None, Status.OK
        error = None
        if self.probe(context).status != Status.OK:
            status, error = Status.UNAVAILABLE, "Input unavailable or environment binding mismatch"
        else:
            try:
                ref = PathResolver(context.roots, self.local_environment_id).resolve(self.item.path.raw_path, self.item.path.root_id)
                if ref.error or ref.exists is not True or not ref.resolved_path:
                    raise OSError(ref.error or "Input cannot be resolved")
                path = Path(ref.resolved_path)
                with path.open("rb") as stream:
                    before = path.stat()
                    if before.st_size != self.item.size:
                        raise BinaryFormatError("Input size changed after manifest capture")
                    if before.st_size == 0:
                        raise UnsupportedBinaryFormat("Empty binary candidate")
                    with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as data:
                        if hashlib.sha256(data).hexdigest() != self.item.sha256:
                            raise BinaryFormatError("Input content differs from immutable manifest")
                        magic = data[:8]
                        if magic.startswith(b"\x7fELF"):
                            metadata = parse_elf(data)
                        elif magic in (b"!<arch>\n", b"!<thin>\n"):
                            metadata = parse_archive(data)
                            if any(m.get("format") == "invalid-ELF" for m in metadata["members"]):
                                status = Status.PARTIAL
                                error = "Archive contains malformed ELF members; membership and errors retained"
                        else:
                            raise UnsupportedBinaryFormat("Unsupported candidate format: " + str(classify(data[:256], path.name)))
                    after = path.stat()
                    if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
                        raise BinaryFormatError("Input changed while parsing")
            except UnsupportedBinaryFormat as exception:
                status, error = Status.UNSUPPORTED, str(exception)
            except (OSError, ValueError, UnicodeError) as exception:
                status, error = Status.FAILED, str(exception)
        kind = "symlink" if self.item.path.symlink_chain else metadata.get("kind", self.discovery_kind) if metadata else self.discovery_kind
        records.append(Artifact(identifier, self.item.path, kind, self.item.sha256,
                                metadata.get("architecture") if metadata else None, build_id))
        if metadata is not None:
            evidence_id = identifier + ":bytes"
            records.append(Evidence(evidence_id, "elf-metadata" if metadata["format"] == "ELF" else "archive-membership",
                                    "static-binary-parser-v1", self.item.id, self.item.path, self.item.sha256,
                                    SourceLocator(byte_offset=0), build_id))
            records.append(Assertion(identifier + ":metadata", identifier, "binary:metadata", metadata,
                                     (evidence_id,), build_id, AssertionStatus.OBSERVED))
        if error is not None:
            diagnostics.append(Diagnostic(identifier + ":diagnostic", "binary-" + status.value, error,
                                          "error" if status == Status.FAILED else "warning", status, identifier, build_id,
                                          {"path": self.item.path.to_dict(), "input_sha256": self.item.sha256}))
        counts = {"artifacts": 1, "elf_parsed": int(bool(metadata) and metadata["format"] == "ELF"),
                  "archives_parsed": int(bool(metadata) and metadata["format"] == "ar"),
                  "failed": int(status == Status.FAILED), "unsupported": int(status == Status.UNSUPPORTED),
                  "unavailable": int(status == Status.UNAVAILABLE)}
        self.report = {"artifact_id": identifier, "path": self.item.path.to_dict(), "sha256": self.item.sha256,
                       "status": status.value, "metadata": metadata, "error": error}
        coverage = Coverage(identifier + ":coverage", "static-binary", status, build_id, counts,
                            ("Archive membership is not linker selection; DT_NEEDED is not a shipped-file assertion.",))
        return AnalysisResult(status, tuple(records), tuple(diagnostics), (coverage,))
