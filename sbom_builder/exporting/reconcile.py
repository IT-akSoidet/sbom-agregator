"""Reconcile every output byte with the sealed export and pinned Stage 5 tree."""
from pathlib import Path
import hashlib

from ..ledger import read_json, canonical_bytes
from ..paths import sha256_file
from ..runner import RunSession
from .reader import Projection, digest, inventory
from .workflow import records_for, report_for, result_files
from .validation import require, validate_report


def verify_export(directory):
    directory = Path(directory)
    report = read_json(directory / "export-report.json")
    validate_report(report)
    session = RunSession.load(directory)
    require(session.ledger.verify()["sealed"] and read_json(directory / "result.json")["status"] == report["status"],
            "Unsealed or inconsistent export result")
    require(session.ledger.read() == tuple(records_for(session, report)), "Export ledger mismatch")
    local = directory / "resolver"
    require(not local.is_symlink(), "Invalid resolver copy")
    files = inventory(local)
    require(files == {i.path.relative_path: i.sha256 for i in session.context.inputs}
            and digest(files) == report["accepted"]["tree_sha256"], "Pinned resolver run changed")
    view = Projection(local, report["accepted"])
    selected = [b.id for b in session.context.build_contexts]
    require([b.to_dict() for b in session.context.build_contexts] == [view.contexts[k] for k in selected],
            "Unexpected BuildContext")
    if "binary_snapshots" in report["input_checks"]:
        from .binaries import restore
        view.binary_evidence = restore(directory, selected, report["input_checks"]["binary_snapshots"])
    expected, summaries = {}, []
    for relative, value in result_files(view, selected):
        path = directory / relative
        if path.name == "summary.json":
            summaries.append(value)
        h = hashlib.sha256()
        for row in value if path.suffix == ".jsonl" else [value]:
            h.update(canonical_bytes(row) + b"\n")
        expected[relative] = h.hexdigest()
        require(path.resolve().is_relative_to(directory.resolve()) and not path.is_symlink()
                and sha256_file(path) == expected[relative], "Export replay mismatch: " + relative)
    require(not (directory / "contexts").is_symlink() and
            inventory(directory / "contexts") == {k.removeprefix("contexts/"): v for k, v in expected.items()
                                                  if k.startswith("contexts/")}, "Unexpected context file")
    require(report == report_for(session, view, report["accepted"], report["input_checks"], summaries, expected),
            "Incorrect summaries, selection or output hashes")
    return {"ok": True, "resolver_tree_verified": True, "contexts": len(selected), "files": len(expected),
            "counts": report["counts"]}
