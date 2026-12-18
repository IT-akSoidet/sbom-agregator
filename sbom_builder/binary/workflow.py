"""Discover first, freeze inputs, then analyze using the existing run/ledger."""
from __future__ import annotations

import hashlib
import os
import platform
from collections import Counter
from dataclasses import replace
from pathlib import Path, PurePosixPath
from uuid import uuid4

from ..adapters.binary.elf import BinaryAnalyzer
from ..adapters.package.dpkg import DpkgProvider, database_files
from ..ledger import canonical_bytes, write_json_exclusive
from ..model import (AnalyzerInfo, Artifact, Assertion, AssertionStatus, BuildContext, Coverage, Diagnostic,
                     EnvironmentInfo, Evidence, PathRef, PathRoot, SourceLocator, Status)
from ..paths import PathResolver, sha256_file
from ..runner import create_run, new_run_id
from .discovery import discover


def analyze_binaries(project: Path, output_root: Path, *, scopes, local_environment_id=None,
                     package_db: Path | None = None, target_root: Path | None = None,
                     package_environment_id: str | None = None) -> dict:
    environment = EnvironmentInfo(local_environment_id or "binary-capture-" + uuid4().hex,
                                  platform.system(), platform.machine(), "Static analysis of local artifact snapshots")
    scopes = tuple(scopes)
    if not scopes:
        raise ValueError("Select at least one explicit artifact root")
    project = Path(project).absolute()
    if not project.is_dir():
        raise ValueError("Project root must be an existing directory")
    output_root = Path(output_root).absolute()
    for scope in scopes:
        if not isinstance(scope, dict) or "path" not in scope:
            raise ValueError("Every artifact scope requires a path")
        if set(scope) - {"path", "label", "exclude", "environment_id", "logical_root"}:
            raise ValueError("Unknown artifact scope field")
        if output_root.is_relative_to(Path(scope["path"]).absolute()):
            raise ValueError("Output must be outside scanned artifact roots")
    if (package_db is not None or target_root is not None) and not package_environment_id:
        raise ValueError("An explicit target package environment ID is required")
    if target_root is not None and package_db is None:
        package_db = Path(target_root) / "var/lib/dpkg"
    capture = output_root / "captures" / new_run_id()
    capture.mkdir(parents=True, exist_ok=False)
    roots, builds, captures, original_files = [], [], [], []
    for i, scope in enumerate(scopes):
        root_id, build_id = "artifact-root-" + str(i), "binary-scope-" + str(i)
        local = Path(scope["path"]).absolute()
        source_environment = scope.get("environment_id", environment.id)
        original = scope.get("logical_root", str(local))
        mapped = source_environment != environment.id or original != str(local)
        root = PathRoot(root_id, source_environment, original, str(local) if mapped else None,
                        "windows" if os.name == "nt" and not mapped else "posix")
        roots.append(root)
        root_ref = PathResolver((root,), environment.id).resolve(".", root_id)
        builds.append(BuildContext(build_id, scope.get("label", str(local)), source_environment,
                                   configuration={"kind": "existing-artifact-snapshot", "build_environment": "unverified",
                                                  "scope": {**scope, "path": str(local)}}, artifact_roots=(root_ref,)))
        snapshot = discover(root, environment.id, exclude=scope.get("exclude", ()))
        snapshot["build_context_id"] = build_id
        captures.append(snapshot)
        for entry in snapshot["entries"]:
            if entry["sha256"] is not None:
                original_files.append(PathRef.from_dict(entry["path"]))
    snapshot_file = capture / "discovery.json"
    write_json_exclusive(snapshot_file, {"schema_version": 1, "scopes": captures})
    capture_root = PathRoot("discovery-capture", environment.id, str(capture.absolute()))
    roots.append(capture_root)
    snapshot_ref = PathResolver((capture_root,), environment.id).resolve("discovery.json", capture_root.id)
    db_refs = []
    if package_db is not None:
        db_root = PathRoot("target-dpkg-db", package_environment_id, "/var/lib/dpkg", str(Path(package_db).absolute()))
        roots.append(db_root)
        resolver = PathResolver((db_root,), environment.id)
        db_refs = [resolver.resolve(p.relative_to(package_db).as_posix(), db_root.id) for p in database_files(Path(package_db))]
    session = create_run(project, output_root / "runs", environment=environment, roots=roots,
                         build_contexts=builds, inputs=(snapshot_ref, *original_files, *db_refs), capture_git=False,
                         analyzers=(AnalyzerInfo("static-binary", "Built-in ELF/ar parser", "1", Status.OK),
                                    AnalyzerInfo("target-dpkg", "Explicit target dpkg database", "1",
                                                 Status.OK if db_refs else Status.UNAVAILABLE)))
    indexed = {(i.path.root_id, i.path.raw_path): i for i in session.context.inputs}
    discovery_changes = [indexed[(entry["path"]["root_id"], entry["path"]["raw_path"])].id
                         for captured in captures for entry in captured["entries"]
                         if entry["sha256"] is not None and
                         indexed[(entry["path"]["root_id"], entry["path"]["raw_path"])].sha256 != entry["sha256"]]
    snapshot_input = indexed[(snapshot_ref.root_id, snapshot_ref.raw_path)]
    records, diagnostics, coverage, reports, requests = [], [], [], [], {}
    for i, (captured, build) in enumerate(zip(captures, builds)):
        counts = Counter(); kinds = Counter(); needed = Counter(); digests = set(); artifact_reports = []
        requests[build.id] = []
        for j, entry in enumerate(captured["entries"]):
            path = PathRef.from_dict(entry["path"])
            item = indexed.get((path.root_id, path.raw_path))
            if item is not None:
                analyzer = BinaryAnalyzer(item, local_environment_id=environment.id, discovery_kind=entry["kind"])
                result = analyzer.analyze(session.context, build)
                records.extend(result.records); diagnostics.extend(result.diagnostics); coverage.extend(result.coverage)
                report = analyzer.report
                identifier = report["artifact_id"]
                metadata = report["metadata"]
                counts["binary_" + report["status"]] += 1
                if metadata is not None and metadata["format"] == "ELF":
                    counts["elf_parsed"] += 1
                    counts[metadata["kind"]] += 1
                    needed.update(metadata["needed_names"])
                    if not metadata["needed_names"]:
                        counts["elf_zero_needed"] += 1
                        if metadata["elf_type"] in (2, 3): counts["linked_elf_zero_needed"] += 1
                elif metadata is not None:
                    counts["archives_parsed"] += 1
                    counts["thin_archives"] += int(metadata["thin"])
                    counts["archive_members"] += metadata["member_count"]
                    counts["external_archive_members"] += sum(m["storage"] == "external" for m in metadata["members"])
                    counts["archives_with_duplicate_names"] += bool(metadata["duplicate_member_names"])
                artifact_reports.append({"artifact_id": identifier, "path": path.to_dict(), "sha256": item.sha256,
                                         "status": report["status"], "error": report["error"],
                                         "format": metadata["format"] if metadata else None,
                                         "kind": metadata.get("kind") if metadata else entry["kind"],
                                         "needed": metadata.get("needed_names", []) if metadata else [],
                                         "member_count": metadata.get("member_count", 0) if metadata else 0})
            else:
                identifier = "artifact-discovery:" + build.id + ":" + entry["key"]
                records.append(Artifact(identifier, path, entry["kind"], build_context_id=build.id))
                counts["unresolved_links_or_files"] += 1
                diagnostics.append(Diagnostic(identifier + ":unresolved", "artifact-unresolved", entry["error"] or "No regular target file bytes",
                                              "warning", Status.PARTIAL, identifier, build.id,
                                              {"path": path.to_dict(), "symlink_target": entry["symlink_target"]}))
                artifact_reports.append({"artifact_id": identifier, "path": path.to_dict(), "sha256": None,
                                         "status": "unresolved", "kind": entry["kind"], "error": entry["error"]})
            evidence_id = identifier + ":discovery-proof"
            records.append(Evidence(evidence_id, "artifact-discovery", "filesystem-discovery-v1", snapshot_input.id,
                                    snapshot_input.path, snapshot_input.sha256,
                                    SourceLocator(json_pointer=f"/scopes/{i}/entries/{j}"), build.id))
            records.append(Assertion(identifier + ":discovery", identifier, "artifact:discovery", entry,
                                     (evidence_id,), build.id, AssertionStatus.OBSERVED))
            counts["artifacts"] += 1; kinds[entry["kind"]] += 1
            if entry["sha256"]: digests.add(entry["sha256"])
            if package_db is not None and entry["sha256"] is not None:
                logical_path = str(PurePosixPath(captured["root"]["original_path"]) / path.relative_path)
                requests[build.id].append({"subject_id": identifier, "path": replace(path, raw_path=logical_path)})
        counts["unique_content_hashes"] = len(digests)
        counts["needed_occurrences"] = sum(needed.values())
        counts["unique_needed_names"] = len(needed)
        counts["discovery_errors"] = len(captured["errors"])
        counts["skipped_nonartifact_links"] = len(captured.get("skipped_links", []))
        for n, error in enumerate(captured["errors"]):
            diagnostics.append(Diagnostic(build.id + ":discovery-error:" + str(n), "discovery-error", str(error),
                                          "warning", Status.PARTIAL, build.id, build.id, error))
        if not db_refs:
            diagnostics.append(Diagnostic(build.id + ":no-package-db", "target-package-db-unavailable",
                                          "No target dpkg database was selected; host package metadata is not substituted",
                                          "warning", Status.UNAVAILABLE, build.id, build.id,
                                          {"needed_occurrences_without_origin": sum(needed.values())}))
        state = Status.PARTIAL if any(counts["binary_" + value] for value in ("partial", "failed", "unsupported", "unavailable")) or counts["unresolved_links_or_files"] or captured["errors"] or not db_refs else Status.OK
        coverage.append(Coverage(build.id + ":discovery-coverage", "artifact-discovery", state, build.id, dict(counts)))
        reports.append({"label": build.label, "build_context_id": build.id, "root": captured["root"],
                        "counts": dict(counts), "kinds": dict(kinds), "needed": dict(sorted(needed.items())),
                        "artifacts": artifact_reports, "discovery_status": captured["status"]})
    session.ledger.append_many((*records, *diagnostics, *coverage))
    package_reports = []
    if package_db is not None:
        for build in builds:
            provider = DpkgProvider(session, database_root_id="target-dpkg-db", target_environment_id=package_environment_id,
                                    requests=requests[build.id])
            result = provider.analyze(session.context, build)
            session.ledger.append_many((*result.records, *result.diagnostics, *result.coverage))
            package_reports.append({"build_context_id": build.id, **provider.report})
    # Recheck captured artifact/DB bytes; discovery snapshot also remains an input.
    changes = list(discovery_changes)
    for item in session.context.inputs:
        if item.status == Status.OK:
            try:
                if sha256_file(Path(item.path.resolved_path)) != item.sha256:
                    changes.append(item.id)
            except OSError:
                changes.append(item.id)
    if changes:
        session.ledger.append(Diagnostic("binary-inputs-changed", "binary-inputs-changed", "Inputs changed during static analysis",
                                        details={"input_ids": changes}))
    terminal = session.finalize()
    report = {"schema_version": 1, "run_id": session.context.run_id, "directory": str(session.directory),
              "status": terminal["status"], "scopes": reports, "packages": package_reports,
              "package_origin_status": "explicit-database" if db_refs else "unavailable-no-target-database",
              "input_hashes_unchanged": not changes, "ledger": terminal,
              "scope": "Existing artifact bytes and explicit dpkg ownership claims; no product/shipping or static-code inclusion inference"}
    write_json_exclusive(session.directory / "binary-report.json", report)
    return report
