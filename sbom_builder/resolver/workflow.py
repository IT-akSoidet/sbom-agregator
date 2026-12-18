"""Offline resolver workflow; every invocation creates separate captures and run."""
from __future__ import annotations

import platform
from dataclasses import replace
from pathlib import Path

from .. import __version__
from ..ledger import read_json, write_json_exclusive
from ..model import AnalyzerInfo, EnvironmentInfo, PathRoot, Status
from ..paths import PathResolver, sha256_file
from ..runner import create_run, new_run_id
from . import POLICY_VERSION
from .adapter import ComponentResolver
from .engine import resolve
from .sources import copy_once, normalize_bundle, normalize_supplement, snapshot_run
from .storage import validate, write_jsonl
from .validation import validate_resolution


OUTPUT_KINDS = {"identities": "Identity", "components": "ResolvedComponent", "upstreams": "Identity", "decisions": "Decision", "conflicts": "Decision",
                "unresolved": "Decision", "usages": "Usage"}


def resolve_components(project: Path, output: Path, *, source_runs, input_root: Path,
                       project_label="project", supplements=(), local_environment_id=None):
    project, input_root, output = Path(project).resolve(strict=True), Path(input_root).resolve(strict=True), Path(output).resolve()
    capture = output / "captures" / new_run_id()
    capture.mkdir(parents=True, exist_ok=False)
    occurrences, events, builds, sources, source_errors, seen = [], [], {}, [], [], {}
    duplicates = 0
    catalog = {"policy": POLICY_VERSION, "project": project_label, "source_runs": [str(p) for p in source_runs],
               "supplements": list(supplements)}
    write_json_exclusive(capture / "catalog.json", catalog)
    for index, raw in enumerate(source_runs):
        original = Path(raw)
        original = original if original.is_absolute() else input_root / original
        destination = capture / "sources" / str(index)
        try:
            bundle = snapshot_run(original, destination, project_label)
            fingerprint = sha256_file(destination / "run.json"), bundle.ledger_sha256
            if bundle.context.run_id in seen:
                if seen[bundle.context.run_id] != fingerprint:
                    raise ValueError("The same source run ID has different context/ledger bytes")
                duplicates += 1
                continue
            seen[bundle.context.run_id] = fingerprint
            rows, facts, contexts = normalize_bundle(bundle)
            occurrences.extend(rows)
            events.extend(facts)
            builds.update({b.id: b for b in contexts})
            sources.append({"path": str(original), "snapshot": str(destination.relative_to(capture)),
                            "run_id": bundle.context.run_id, "ledger_sha256": bundle.ledger_sha256,
                            "ledger_records": len(bundle.records), "status": bundle.result["status"],
                            "occurrences": len(rows), "events": len(facts)})
        except (OSError, ValueError, TypeError) as error:
            source_errors.append({"source": str(original), "error": str(error),
                                  "status": "unavailable" if isinstance(error, FileNotFoundError) else "failed"})
    for index, spec in enumerate(supplements):
        original = Path(spec["path"])
        original = original if original.is_absolute() else input_root / original
        destination = capture / "supplements" / (str(index) + original.suffix)
        try:
            copy_once(original, destination)
            rows, facts, context = normalize_supplement(destination, {"project": project_label, **spec}, sha256_file(destination))
            occurrences.extend(rows)
            events.extend(facts)
            if context.id in builds and builds[context.id].environment_id != context.environment_id:
                raise ValueError("Supplement context has incompatible environments")
            if context.id in builds:
                previous = builds[context.id]
                context = replace(context, configuration={**dict(context.configuration),
                                  "sources": [*previous.configuration["sources"], *context.configuration["sources"]]})
            builds[context.id] = context
            sources.append({"path": str(original), "snapshot": str(destination.relative_to(capture)), "profile": spec["profile"],
                            "sha256": sha256_file(destination), "status": "partial", "occurrences": len(rows), "events": len(facts)})
        except (OSError, ValueError, TypeError, KeyError) as error:
            source_errors.append({"source": str(original), "error": str(error),
                                  "status": "unavailable" if isinstance(error, FileNotFoundError) else "failed"})
    occurrences.sort(key=lambda o: o.id)
    from ..ledger import canonical_bytes
    events.sort(key=canonical_bytes)
    result = resolve(occurrences, events)
    validate_resolution(result, occurrences, build_contexts=builds)
    write_jsonl(capture / "occurrences.jsonl", occurrences, "Occurrence")
    write_jsonl(capture / "events.jsonl", events, "Event")
    for name, kind in OUTPUT_KINDS.items():
        write_jsonl(capture / (name + ".jsonl"), result[name], kind)
    write_json_exclusive(capture / "source-index.json", {"sources": sources, "errors": source_errors, "duplicate_sources_ignored": duplicates})
    code = {str(p.relative_to(Path(__file__).parent)): sha256_file(p) for p in sorted(Path(__file__).parent.rglob("*.py"))}
    policy = {"version": POLICY_VERSION, "code_sha256": code,
              "schema_sha256": sha256_file(Path(__file__).parent / "schemas/resolver.schema.json"),
              "rules": ["exact-declared-release-coordinate", "unknown-version-isolation", "negative-identifier-constraint",
                        "equal-sha256-artifact-content", "needed-is-requirement", "link-phases-remain-distinct"],
              "generic_unqualified_purl": "candidate-only", "name_version": "candidate-only", "product_presence": "unknown"}
    write_json_exclusive(capture / "policy.json", policy)
    files = sorted(p for p in capture.rglob("*") if p.is_file())
    environment = EnvironmentInfo(local_environment_id or "resolver-host-" + new_run_id(), platform.system(), platform.machine(), "Offline resolution capture")
    root = PathRoot("resolver-capture", environment.id, str(capture))
    resolver = PathResolver((root,), environment.id)
    session = create_run(project, output / "runs", environment=environment, roots=(root,), build_contexts=tuple(builds[k] for k in sorted(builds)),
                         inputs=[resolver.resolve(str(p), root.id) for p in files],
                         analyzers=(AnalyzerInfo("component-resolver", "Component Resolver", POLICY_VERSION, Status.OK),), capture_git=False)
    inputs = {Path(i.path.raw_path).name: i for i in session.context.inputs if Path(i.path.raw_path).parent == capture}
    selected = {name: inputs[name + ".jsonl"] for name in ("occurrences", "events", *OUTPUT_KINDS)}
    adapter = ComponentResolver(selected, local_environment_id=environment.id, counts=result["counts"], source_errors=source_errors)
    analysis = adapter.analyze(session.context)
    session.ledger.append_many((*analysis.records, *analysis.diagnostics, *analysis.coverage))
    raw = session.directory / "raw"
    raw.mkdir()
    snapshots = []
    for file, item in zip(files, session.context.inputs):
        relative = file.relative_to(capture)
        destination = raw / relative
        copy_once(file, destination)
        if sha256_file(destination) != item.sha256:
            raise ValueError("Resolver input changed after manifest capture")
        snapshots.append({"input_id": item.id, "sha256": item.sha256, "relative_capture_path": str(relative),
                          "snapshot": str(destination.relative_to(session.directory))})
    write_json_exclusive(session.directory / "raw-snapshots.json", {"schema_version": 1, "inputs": snapshots})
    final = session.finalize(analysis.status)
    report = {"schema_version": 1, "policy_version": POLICY_VERSION, "run_id": session.context.run_id,
              "directory": str(session.directory), "project": project_label, "status": final["status"],
              "counts": result["counts"], "source_runs": sources, "source_errors": source_errors,
              "duplicate_sources_ignored": duplicates, "build_contexts": [b.to_dict() for b in session.context.build_contexts],
              "ledger": {"entries": final["ledger_entries"], "last_sha256": final["ledger_last_sha256"]},
              "files": {name: {"path": "raw/" + name + ".jsonl", "sha256": sha256_file(raw / (name + ".jsonl")),
                                "records": len(result[name])} for name in OUTPUT_KINDS},
              "policy": policy, "limitations": ["Delivery boundary and product presence are unknown.",
                  "Unqualified generic PURLs, names, ABI/SONAME and constraints do not establish release identity.",
                  "Archive membership, linker input, extraction and retained sections are independent.",
                  "DT_NEEDED is a requirement, not proof of a supplied library.",
                  "Historical metadata is declared and never enriched using current host packages."]}
    validate(report, "Report")
    write_json_exclusive(session.directory / "resolver-report.json", report)
    return report
