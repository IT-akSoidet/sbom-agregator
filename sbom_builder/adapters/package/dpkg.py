"""dpkg-query against an explicit, captured target database only."""
from __future__ import annotations

import hashlib
import os
import re
import shutil
from pathlib import Path, PurePosixPath

from ...interfaces import AnalysisResult, Availability
from ...importing.common import capture_input, record_id
from ...ledger import canonical_bytes
from ...model import Assertion, AssertionStatus, Component, Coverage, Diagnostic, Evidence, Relationship, SourceLocator, Status


def database_files(directory: Path) -> list[Path]:
    """Explicit database enumeration, no fallback to /var/lib/dpkg on this host."""
    directory = Path(directory)
    return [p for p in (directory / "status", directory / "arch", directory / "arch-native", directory / "info/format",
                        directory / "diversions", directory / "statoverride")
            if p.is_file()] + sorted((directory / "info").glob("*.list"))


def _pattern(path):
    return "".join({"[": "[[]", "*": "[*]", "?": "[?]", "\\": "\\\\"}.get(c, c) for c in path)


def _status_paragraphs(raw):
    result, fields, start = [], {}, 1
    for number, line in enumerate(raw.decode("utf-8").splitlines() + [""], 1):
        if not line:
            if fields: result.append((fields, start))
            fields, start = {}, number + 1
        elif not line[0].isspace() and ": " in line:
            key, value = line.split(": ", 1)
            fields[key] = value
    return result


class DpkgProvider:
    """Requests contain a target PathRef and optionally an existing Artifact ID.

    Ownership means a declaration in this exact dpkg database. It does not
    prove that a file's current bytes match a package or an upstream release.
    """
    def __init__(self, session, *, database_root_id, target_environment_id, requests,
                 dpkg_query="dpkg-query"):
        self.session, self.database_root_id, self.target_environment_id = session, database_root_id, target_environment_id
        self.requests, self.dpkg_query = tuple(requests), dpkg_query

    def probe(self, context):
        if self.session.local_environment_id != context.environment.id:
            return Availability(Status.UNAVAILABLE, "Explicit runtime environment binding required for package database reads")
        root = next((r for r in context.roots if r.id == self.database_root_id), None)
        if root is None or root.environment_id != self.target_environment_id:
            return Availability(Status.UNAVAILABLE, "Explicit target dpkg database is not registered")
        if not any(i.path.root_id == root.id and i.path.relative_path == "status" and i.status == Status.OK for i in context.inputs):
            return Availability(Status.UNAVAILABLE, "No captured target status database")
        if not shutil.which(self.dpkg_query):
            return Availability(Status.UNAVAILABLE, "dpkg-query executable is unavailable")
        return Availability(Status.OK, "Explicit isolated dpkg database; no host database fallback", "dpkg-provider-v1")

    def analyze(self, context, build=None):
        if context != self.session.context or (build is not None and build not in context.build_contexts):
            raise ValueError("Package provider must use its recorded RunContext")
        build_id = build.id if build else None
        namespace = hashlib.sha256(canonical_bytes({"root": self.database_root_id, "environment": self.target_environment_id,
                                                   "build": build_id})).hexdigest()
        records, diagnostics, rows = [], [], []
        counts = {"requested": len(self.requests), "owners": 0, "unowned": 0, "unresolved": 0, "environment_mismatch": 0}

        def diagnostic(code, message, key, *, status=Status.PARTIAL):
            diagnostics.append(Diagnostic(record_id(namespace, "diagnostic", code + key), code, message,
                                          "error" if status == Status.FAILED else "warning", status,
                                          build_context_id=build_id,
                                          details={"database_root_id": self.database_root_id,
                                                   "target_environment_id": self.target_environment_id}))

        available = self.probe(context)
        if available.status != Status.OK:
            diagnostic("package-provider-unavailable", available.reason, "", status=Status.UNAVAILABLE)
            counts["unresolved"] = len(self.requests)
            self.report = {"status": "unavailable", "counts": counts, "requests": [], "reason": available.reason}
            return AnalysisResult(Status.UNAVAILABLE, (), tuple(diagnostics),
                                  (Coverage(record_id(namespace, "coverage", ""), "dpkg", Status.UNAVAILABLE, build_id, counts),))
        db_inputs = [i for i in context.inputs if i.path.root_id == self.database_root_id]
        data, line_sources = {}, {}
        try:
            for item in db_inputs:
                logical = PurePosixPath(item.path.relative_path)
                if logical.is_absolute() or ".." in logical.parts:
                    raise ValueError("Invalid database-relative input path")
                raw = capture_input(context, item, context.environment.id)
                data[logical.as_posix()] = (item, raw)
                for number, line in enumerate(raw.decode("utf-8").splitlines(), 1):
                    if logical.suffix == ".list":
                        line_sources.setdefault(line, []).append((logical.stem, item, number))
            snapshot = self.session.directory / "package-db" / namespace
            snapshot.mkdir(parents=True, exist_ok=False)
            for relative, (_, raw) in data.items():
                path = snapshot / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as stream:
                    stream.write(raw); stream.flush(); os.fsync(stream.fileno())
        except (OSError, ValueError, UnicodeError) as error:
            diagnostic("package-database-capture-failed", str(error), "", status=Status.FAILED)
            counts["unresolved"] = len(self.requests)
            self.report = {"status": "failed", "counts": counts, "requests": [], "reason": str(error)}
            return AnalysisResult(Status.FAILED, (), tuple(diagnostics),
                                  (Coverage(record_id(namespace, "coverage", ""), "dpkg", Status.FAILED, build_id, counts),))
        status_input, status_bytes = data["status"]
        paragraphs = _status_paragraphs(status_bytes)
        # Record actual dpkg tool version through the existing command runner.
        tool = shutil.which(self.dpkg_query)
        version_command = self.session.execute([tool, "--version"], build_context_id=build_id)
        version_text = (self.session.directory / version_command.stdout_path).read_text(encoding="utf-8", errors="replace").splitlines()
        for index, request in enumerate(self.requests):
            path = request["path"]
            row = {"path": path.to_dict(), "owners": [], "status": "unresolved"}
            rows.append(row)
            if path.environment_id != self.target_environment_id:
                counts["environment_mismatch"] += 1; counts["unresolved"] += 1
                diagnostic("package-environment-mismatch", "Target file environment differs from the selected database", str(index))
                continue
            logical = PurePosixPath(path.raw_path)
            if not logical.is_absolute() or ".." in logical.parts or "\0" in path.raw_path:
                counts["unresolved"] += 1
                diagnostic("package-path-invalid", "An exact absolute target path is required", str(index))
                continue
            source_id = request.get("subject_id")
            if source_id is None:
                source_id = record_id(namespace, "package-query", str(index))
                records.append(Component(source_id, path.raw_path, "package-query-target", path.to_dict()))
            proofs = line_sources.get(path.raw_path, [])
            if not proofs:
                counts["unowned"] += 1; row["status"] = "no-owner-in-snapshot"
                diagnostic("package-unowned", "No exact path in captured dpkg .list files; no host lookup", str(index))
                continue
            query = self.session.execute([tool, "--admindir=" + str(snapshot), "--search", _pattern(path.raw_path)],
                                          build_context_id=build_id)
            if query.status != Status.OK:
                counts["unresolved"] += 1
                diagnostic("package-query-failed", query.error or "dpkg-query did not complete successfully", str(index), status=Status.FAILED)
                continue
            stdout = (self.session.directory / query.stdout_path).read_text(encoding="utf-8", errors="strict")
            owners = set()
            for line in stdout.splitlines():
                if ": " not in line:
                    continue
                listed, filename = line.rsplit(": ", 1)
                if filename == path.raw_path:
                    owners.update(part.strip() for part in listed.split(","))
            if not owners:
                counts["unresolved"] += 1
                diagnostic("package-query-failed", "Unrecognized dpkg-query result", str(index), status=Status.FAILED)
                continue
            for owner in sorted(owners):
                if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9-]+)?", owner):
                    counts["unresolved"] += 1
                    diagnostic("package-owner-unsupported", "Diversion or unknown owner syntax retained in command log", str(index) + owner)
                    continue
                legacy_layout = "info/format" not in data or data["info/format"][1].strip() == b"0"
                listed = [proof for proof in proofs if proof[0] == owner or
                          (":" not in owner and proof[0].split(":")[0] == owner) or
                          (legacy_layout and proof[0] == owner.split(":")[0])]
                if not listed:
                    counts["unresolved"] += 1
                    diagnostic("package-owner-unproven", "Search output has no exact captured .list evidence", str(index) + owner)
                    continue
                fmt = "${binary:Package}\t${Version}\t${Architecture}\t${source:Package}\t${source:Version}\t${db:Status-Status}\n"
                info = self.session.execute([tool, "--admindir=" + str(snapshot), "--show", "--showformat=" + fmt, owner],
                                            build_context_id=build_id)
                fields = (self.session.directory / info.stdout_path).read_text(encoding="utf-8").strip("\n").split("\t")
                if info.status != Status.OK or len(fields) != 6 or not fields[1] or fields[5] != "installed":
                    counts["unresolved"] += 1
                    diagnostic("package-version-unresolved", "No unambiguous installed package version; no substitution", str(index) + owner)
                    continue
                name, version, architecture, source_package, source_version, installed = fields
                matched = [(fields, line) for fields, line in paragraphs if fields.get("Package") == name.split(":")[0]
                           and fields.get("Architecture") == architecture and fields.get("Version") == version
                           and fields.get("Status") == "install ok installed"]
                if len(matched) != 1:
                    counts["unresolved"] += 1
                    diagnostic("package-status-unproven", "Reported version not present in the captured status", str(index) + owner)
                    continue
                package_id = record_id(namespace, "package", str(index) + ":" + owner)
                evidence_ids = []
                for n, (item, line) in enumerate([(status_input, matched[0][1]), (listed[0][1], listed[0][2])]):
                    evidence_id = package_id + ":evidence:" + str(n)
                    records.append(Evidence(evidence_id, "package-ownership", "dpkg-query", item.id, item.path,
                                            item.sha256, SourceLocator(line_start=line), build_id))
                    evidence_ids.append(evidence_id)
                value = {"name": name, "version": {"kind": "distro-binary", "text": version},
                         "architecture": architecture, "source_package": source_package,
                         "source_package_version": source_version, "environment_id": self.target_environment_id,
                         "logical_path": path.raw_path, "method": "captured-dpkg-database",
                         "content_verified_against_package": False, "commands": [query.id, info.id]}
                records.append(Component(package_id, name, "distro-binary-package",
                                         {"database_root_id": self.database_root_id, "environment_id": self.target_environment_id}))
                records.append(Assertion(package_id + ":ownership", package_id, "package:ownership", value,
                                         tuple(evidence_ids), build_id, AssertionStatus.DECLARED))
                records.append(Relationship(package_id + ":file", source_id, package_id, "database-claimed-owner",
                                            tuple(evidence_ids), build_id, AssertionStatus.DECLARED))
                row["owners"].append(value); counts["owners"] += 1; row["status"] = "database-claim"
        state = Status.PARTIAL if diagnostics else Status.OK
        self.report = {"status": state.value, "counts": counts, "requests": rows,
                       "target_environment_id": self.target_environment_id, "database_snapshot": str(snapshot.relative_to(self.session.directory)),
                       "tool_version": version_text[0] if version_text else None, "version_command": version_command.id}
        return AnalysisResult(state, tuple(records), tuple(diagnostics),
                              (Coverage(record_id(namespace, "coverage", ""), "dpkg", state, build_id, counts),))
