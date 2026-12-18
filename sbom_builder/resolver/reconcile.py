"""Verify portable resolver output and independently replay its decisions."""
from __future__ import annotations

import tempfile
import hashlib
from pathlib import Path, PurePosixPath

from ..ledger import canonical_bytes, read_json
from ..model import Assertion, Component, Relationship
from ..paths import sha256_file
from ..runner import RunSession
from .engine import resolve
from .model import Occurrence
from .sources import copy_once, load_bundle, normalize_bundle, normalize_supplement
from .storage import read_jsonl, validate
from .workflow import OUTPUT_KINDS
from .validation import validate_resolution


def verify_resolver_run(directory: Path, *, replay_sources=True):
    """Only read the NEW run. Historical projects/runs may be unavailable."""
    directory = Path(directory)
    session = RunSession.load(directory)
    info = session.ledger.verify()
    if not info["sealed"]:
        raise ValueError("Resolver result must be sealed")
    report = read_json(directory / "resolver-report.json")
    validate(report, "Report")
    raw = directory / "raw"
    manifest = {i.id: i for i in session.context.inputs}
    snapshots = read_json(directory / "raw-snapshots.json")["inputs"]
    by_capture_path, checks = {}, 0
    for row in snapshots:
        relative = PurePosixPath(row["snapshot"])
        capture_relative = PurePosixPath(row["relative_capture_path"])
        if relative.is_absolute() or capture_relative.is_absolute() or ".." in relative.parts or ".." in capture_relative.parts:
            raise ValueError("Unsafe resolver snapshot path")
        path = directory.joinpath(*relative.parts)
        path.resolve(strict=True).relative_to(directory.resolve())
        if path.is_symlink() or sha256_file(path) != row["sha256"] or manifest[row["input_id"]].sha256 != row["sha256"]:
            raise ValueError("Resolver raw snapshot hash mismatch")
        if row["relative_capture_path"] in by_capture_path:
            raise ValueError("Duplicate resolver snapshot alias")
        by_capture_path[row["relative_capture_path"]] = path
        checks += 1
    if {r["input_id"] for r in snapshots} != set(manifest):
        raise ValueError("Incomplete resolver raw snapshots")
    occurrences = [Occurrence.from_dict(row) for row in read_jsonl(raw / "occurrences.jsonl")]
    events = list(read_jsonl(raw / "events.jsonl"))
    rebuilt = resolve(occurrences, events, policy=report["policy_version"])
    semantic = validate_resolution(rebuilt, occurrences, build_contexts={b.id: b for b in session.context.build_contexts})
    for name in OUTPUT_KINDS:
        rows = [r.to_dict() if hasattr(r, "to_dict") else r for r in rebuilt[name]]
        actual = list(read_jsonl(raw / (name + ".jsonl")))
        if canonical_bytes(rows) != canonical_bytes(actual):
            raise ValueError("Resolver replay differs: " + name)
        if report["files"][name] != {"path": "raw/" + name + ".jsonl", "sha256": sha256_file(raw / (name + ".jsonl")), "records": len(actual)}:
            raise ValueError("Resolver output index differs: " + name)
    if report["counts"] != rebuilt["counts"] or report["run_id"] != session.context.run_id:
        raise ValueError("Resolver counts/run identity mismatch")
    if report["ledger"] != {"entries": info["entries"], "last_sha256": info["last_sha256"]}:
        raise ValueError("Resolver report ledger mismatch")
    policy, catalog, source_index = (read_json(raw / name) for name in ("policy.json", "catalog.json", "source-index.json"))
    if (report["policy"] != policy or report["policy_version"] != policy["version"] or
            report["project"] != catalog["project"] or report["source_errors"] != source_index["errors"] or
            report["source_runs"] != source_index["sources"] or
            report["duplicate_sources_ignored"] != source_index["duplicate_sources_ignored"] or
            report["build_contexts"] != [b.to_dict() for b in session.context.build_contexts]):
        raise ValueError("Resolver report differs from captured policy/catalog/context")
    # Check every ledger batch against its exact hashed JSONL rows. Hash-chain
    # validation alone cannot detect an implementation dropping a whole batch.
    tables = {name: list(read_jsonl(raw / (name + ".jsonl"))) for name in ("occurrences", "events", *OUTPUT_KINDS)}
    covered = {name: set() for name in tables}
    scoped_rows, expected_scoped = set(), set(range(1, len(tables["usages"]) + 1))
    source_by_component = {r["id"]: r for r in tables["components"]}
    ledger_checks = 0
    for record in session.ledger.read():
        if not isinstance(record, Assertion):
            continue
        data = record.to_dict()["value"]
        name = record.predicate.removeprefix("resolver:")
        if name in tables:
            first, entries = data["first_line"], data["entries"]
            original = tables[name][first - 1:first - 1 + len(entries)]
            expected = []
            for n, row in enumerate(original, first):
                digest = hashlib.sha256(canonical_bytes(row)).hexdigest()
                indexed = {"id": row.get("id", "sha256:" + digest), "line": n, "record_sha256": digest}
                if "rule" in row:
                    indexed.update({k: row[k] for k in ("outcome", "rule", "explanation", "subjects")})
                expected.append(indexed)
            if entries != expected or not entries or len(entries) > 64:
                raise ValueError("Resolver ledger batch differs from its input: " + name)
            lines = set(range(first, first + len(entries)))
            if lines & covered[name]:
                raise ValueError("Duplicate resolver ledger batch")
            covered[name].update(lines)
            ledger_checks += len(entries)
        elif name == "build-usages":
            for row in data["entries"]:
                n = row["line"]
                value = tables["usages"][n - 1]
                digest = hashlib.sha256(canonical_bytes(value)).hexdigest()
                if (n in scoped_rows or row != {"id": value["id"], "line": n, "record_sha256": digest} or
                        value["build_context_id"] != record.build_context_id):
                    raise ValueError("Resolver scoped usage differs from its input/context")
                scoped_rows.add(n)
                ledger_checks += 1
        elif name == "version":
            row = source_by_component[record.subject_id]
            if data != {"value": row["version"], "kind": row["version_kind"], "product_presence": "unknown"} or record.status.value != row["version_status"]:
                raise ValueError("Resolver ledger version differs from release projection")
            ledger_checks += 1
    if any(covered[name] != set(range(1, len(rows) + 1)) for name, rows in tables.items()) or scoped_rows != expected_scoped:
        raise ValueError("Resolver ledger projection is incomplete")
    normalized_checks, source_runs = 0, 0
    if replay_sources:
        index = source_index
        expected_occurrences, expected_events = [], []
        with tempfile.TemporaryDirectory(prefix="sbom-resolver-restore-") as temporary:
            root = Path(temporary)
            for source in index["sources"]:
                location = source["snapshot"]
                if "run_id" in source:
                    selected = root / source["run_id"]
                    for alias, captured in by_capture_path.items():
                        if alias.startswith(location + "/"):
                            copy_once(captured, selected / alias.removeprefix(location + "/"))
                    bundle = load_bundle(selected, report["project"])
                    rows, facts, _ = normalize_bundle(bundle)
                    source_runs += 1
                else:
                    # The absolute source path is metadata only; match the
                    # explicitly selected snapshot ordinal, never open it.
                    ordinal = int(Path(location).stem)
                    spec = catalog["supplements"][ordinal]
                    rows, facts, _ = normalize_supplement(by_capture_path[location], {"project": report["project"], **spec}, source["sha256"])
                expected_occurrences.extend(rows)
                expected_events.extend(facts)
        expected_occurrences.sort(key=lambda o: o.id)
        expected_events.sort(key=canonical_bytes)
        if canonical_bytes([o.to_dict() for o in expected_occurrences]) != canonical_bytes([o.to_dict() for o in occurrences]) or canonical_bytes(expected_events) != canonical_bytes(events):
            raise ValueError("Normalized projection differs from sealed source snapshots")
        normalized_checks = len(expected_occurrences) + len(expected_events)
    return {"ok": True, "snapshots_checked": checks, "source_runs_checked": source_runs,
            "normalized_records_checked": normalized_checks, "ledger_values_checked": ledger_checks,
            "semantic_checks": semantic, "counts": rebuilt["counts"], "ledger": info}
