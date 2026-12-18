"""One sealed export run, with a separate document or diagnostic per context."""
from collections import Counter
import re
from pathlib import Path

from ..ledger import read_json, write_json_exclusive
from ..model import (AnalyzerInfo, Assertion, AssertionStatus, BuildContext,
                     Coverage, Diagnostic, Evidence, SourceLocator, Status)
from ..paths import sha256_file
from ..resolver.storage import write_jsonl
from ..runner import create_run
from . import POLICY, SPEC
from .cyclonedx import project_context
from .reader import Projection, accepted, check_input, digest, snapshot
from .validation import reconcile_sources, validate_report


def result_files(view, contexts):
    from .binaries import aggregate, inventory_groups
    evidence = getattr(view,"binary_evidence",{})
    groups = inventory_groups(view) if evidence else []
    if evidence:
        yield "inventory-groups.jsonl", groups
    for ctx in contexts:
        if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", ctx):
            raise ValueError("Unsafe context ID")
        projected = project_context(view, ctx)
        reconcile_sources(view, ctx, projected)
        if ctx in evidence:
            projected = aggregate(view,ctx,projected,groups)
        for filename, value in projected.items():
            yield f"contexts/{ctx}/{filename}", value
    yield "unscoped.json", {"issues": view.issues[None], "records": dict(view.scoped[None])}


def report_for(session, view, entry, checks, summaries, files):
    counts = Counter()
    for summary in summaries:
        counts.update(summary["counts"])
    report = {"run_id": session.context.run_id, "spec_version": SPEC, "policy": POLICY,
              "accepted": entry, "input_checks": checks, "source_errors": view.report["source_errors"],
              "counts": dict(counts), "contexts": summaries, "files": files,
              "status": "partial" if counts["documents"] else "skipped"}
    validate_report(report)
    return report


def records_for(session, report):
    source = next(i for i in session.context.inputs if i.path.relative_path == "resolver-report.json")
    evidence = Evidence("resolver-report", "resolver-projection", POLICY, source.id, source.path,
                        source.sha256, SourceLocator(json_pointer=""))
    yield evidence
    yield Assertion("export-index", session.context.run_id, "export:report", {"sha256_canonical": digest(report)},
                    (evidence.id,), status=AssertionStatus.OBSERVED)
    for row in report["contexts"]:
        ctx = row["build_context_id"]
        yield Assertion("projection-" + ctx, ctx, "export:build-context", row, (evidence.id,),
                        ctx, AssertionStatus.DECLARED)
        yield Coverage("coverage-" + ctx, "build-inventory", Status(row["status"]), ctx, row["counts"],
                       ("Physical configuration and product presence are not established.",))
        if row["status"] == "skipped":
            yield Diagnostic("skipped-" + ctx, "no-exportable-components", row["policy"],
                             severity="warning", status=Status.SKIPPED, build_context_id=ctx)


def export_run(resolver_run, project, output, *, catalog, build_context=None, spec_version=SPEC, binary_profile=None):
    if spec_version != SPEC:
        raise ValueError("Only CycloneDX 1.7 is supported")
    source = Path(resolver_run).resolve(strict=True)
    target = Path(output).resolve()
    entry, files = accepted(source, project, Path(catalog))
    if (target / project).resolve().is_relative_to(source):
        raise ValueError("Cannot write inside a resolver input")
    contexts = {c["id"]: c for c in read_json(source / "run.json")["build_contexts"]}
    selected = sorted(contexts) if build_context is None else [build_context]
    if not selected or set(selected) - contexts.keys():
        raise ValueError("Unknown or absent BuildContext")
    session = create_run(source, target / project, inputs=sorted(files), capture_git=False,
                         build_contexts=[BuildContext.from_dict(contexts[k]) for k in selected],
                         analyzers=(AnalyzerInfo("build-export", "CycloneDX Build Export", POLICY, Status.OK),))
    if {i.path.relative_path: i.sha256 for i in session.context.inputs} != files:
        raise ValueError("Resolver manifest changed during export")
    local = session.directory / "resolver"
    snapshot(source, local, files)
    checks = check_input(local, entry)
    view = Projection(local, entry)
    if binary_profile is not None:
        from .binaries import capture
        view.binary_evidence = capture(view, local, selected, binary_profile)
        checks["binary_snapshots"] = {ctx:digest(snapshot) for ctx,snapshot in view.binary_evidence.items()}
    summaries, outputs = [], {}
    for relative, value in result_files(view, selected):
        path = session.directory / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.name == "summary.json":
            summaries.append(value)
        if path.suffix == ".jsonl":
            write_jsonl(path, value)
        else:
            write_json_exclusive(path, value)
        outputs[relative] = sha256_file(path)
    report = report_for(session, view, entry, checks, summaries, outputs)
    write_json_exclusive(session.directory / "export-report.json", report)
    session.ledger.append_many(tuple(records_for(session, report)))
    session.finalize(Status(report["status"]))
    return {"directory": str(session.directory), "run_id": session.context.run_id, "project": project,
            "status": report["status"], "counts": report["counts"]}
