"""Verify map facts and capture provenance using only a saved run's raw copies."""
from __future__ import annotations

import hashlib
import json
import tempfile
from collections import Counter
from pathlib import Path

from ..ledger import canonical_bytes, read_json
from ..runner import RunSession
from .validation import validate_link_report
from .capture import load_capture
from .gnu_ld import GNUMapParser


def verify_link_run(directory):
    directory = Path(directory)
    session = RunSession.load(directory)
    report = read_json(directory / "link-map-report.json")
    validate_link_report(report)
    if report["ledger"] != read_json(directory / "result.json"):
        raise ValueError("Report does not match the sealed terminal result")
    snapshots = read_json(directory / "raw-snapshots.json")["snapshots"]
    expected_inputs = [i.to_dict() for i in session.context.inputs if i.status.value == "ok"]
    if sorted(canonical_bytes(s["input"]) for s in snapshots) != sorted(canonical_bytes(i) for i in expected_inputs):
        raise ValueError("Raw snapshots do not cover every hashed manifest occurrence")
    sources, rows = {}, {}
    for row in snapshots:
        relative = Path(row["stored_path"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Raw snapshot path escapes run")
        path = directory / relative
        if path.is_symlink() or not path.resolve().is_relative_to(directory.resolve()):
            raise ValueError("Raw snapshot must be a regular file inside the run")
        raw = path.read_bytes()
        item = row["input"]
        if hashlib.sha256(raw).hexdigest() != item["sha256"] or len(raw) != item["size"]:
            raise ValueError("Raw snapshot hash/size differs from manifest")
        key = (item["path"]["root_id"], item["path"]["raw_path"])
        sources[key] = raw; rows[key] = row
    counts, evidence, parsed_sources, seen = Counter(), {}, {}, Counter()
    binding_captures, errors = set(), []

    def source(proof):
        key = (proof["path"]["root_id"], proof["path"]["raw_path"])
        return key, sources[key]

    def verify_row(value, proofs, build_id):
        proof = next(p for p in proofs if p["type"].startswith("gnu-ld-map"))
        key, raw = source(proof)
        if key not in parsed_sources:
            parsed = GNUMapParser().parse(raw)
            parsed_sources[key] = {(r.kind, r.line_start, r.line_end): r.to_dict() for r in parsed.records}
        identity = (value["kind"], value["line_start"], value["line_end"])
        original = parsed_sources[key][identity]
        for field in ("data", "raw_lines", "byte_offset"):
            if canonical_bytes(value[field]) != canonical_bytes(original[field]):
                raise ValueError("Persisted map field differs from raw source: " + field)
        loc = proof["locator"]
        if loc["line_start"] > value["line_start"] or loc["line_end"] < value["line_end"]:
            raise ValueError("Map row is outside Evidence source range")
        seen[(key, build_id, identity)] += 1
        counts["map_value_checks"] += 1
        counts["source:" + value["kind"]] += 1

    with (directory / "ledger.jsonl").open(encoding="utf-8") as stream:
        for line in stream:
            envelope = json.loads(line); record = envelope["record"]
            typ = envelope["record_type"]; counts[typ] += 1
            if typ == "evidence":
                evidence[record["id"]] = record
            elif typ == "diagnostic":
                counts["diagnostic:" + record["code"]] += 1
            elif typ == "assertion":
                proofs = [evidence[eid] for eid in record["evidence_ids"]]
                value, predicate = record["value"], record["predicate"]
                try:
                    if predicate in {"link:input-sections", "link:cross-references"}:
                        for entry in value["entries"]: verify_row(entry, proofs, record["build_context_id"])
                    elif predicate in {"link:link-input", "link:archive-selected", "link:as-needed", "link:input-group", "link:output"}:
                        verify_row(value, proofs, record["build_context_id"])
                    elif predicate == "link:context":
                        proof = proofs[0]; _, raw = source(proof)
                        original = json.loads(raw)
                        for part in proof["locator"]["json_pointer"].split("/")[1:]:
                            original = original[int(part)] if isinstance(original, list) else original[part]
                        if canonical_bytes(original) != canonical_bytes(value):
                            raise ValueError("Link context differs from source snapshot")
                        counts["context_value_checks"] += 1
                    elif predicate == "link:map-output-binding" and value["status"] == "verified-capture":
                        proof = next(p for p in proofs if p["type"] == "sealed-link-execution")
                        key, raw = source(proof)
                        capture_line = json.loads(raw.splitlines()[proof["locator"]["line_start"] - 1])
                        captured = capture_line["record"]["value"]
                        if capture_line["record"]["predicate"] != "link:capture" or captured["map"]["sha256"] != value["map_sha256"] or captured["output"]["sha256"] != value["output_sha256"]:
                            raise ValueError("Binding hashes differ from captured output observations")
                        if key not in binding_captures:
                            with tempfile.TemporaryDirectory() as temp:
                                copied = Path(temp)
                                for (root_id, _), row in rows.items():
                                    if root_id != key[0]: continue
                                    relative = Path(row["input"]["path"]["relative_path"])
                                    if relative.is_absolute() or ".." in relative.parts:
                                        raise ValueError("Capture metadata path escapes reconstruction")
                                    target = copied / relative
                                    target.parent.mkdir(parents=True, exist_ok=True)
                                    target.write_bytes(sources[(root_id, row["input"]["path"]["raw_path"])])
                                checked = load_capture(copied)
                                if canonical_bytes(checked["data"]) != canonical_bytes(captured):
                                    raise ValueError("Reconstructed sealed capture differs from binding source")
                            binding_captures.add(key)
                        counts["verified_binding_checks"] += 1
                except (OSError, ValueError, KeyError, StopIteration) as error:
                    errors.append({"assertion_id": record["id"], "error": str(error)})
    for (key, build_id, identity), count in seen.items():
        if count != 1:
            errors.append({"source": str(key), "record": identity, "error": "Duplicate persisted source record"})
    source_builds = {(key, build) for key, build, _ in seen}
    for scope in report["scopes"]:
        if scope["status"] in {"ok", "partial"}:
            build_id = scope["build_context_id"]
            identities = [(key, identity) for key, parsed in parsed_sources.items() for identity in parsed
                          if (key, build_id) in source_builds]
            for key, identity in identities:
                if (key, build_id, identity) not in seen:
                    errors.append({"build_context_id": build_id, "record": identity, "error": "Missing persisted source record"})
    return {"ok": not errors, "counts": dict(counts), "raw_snapshots": len(snapshots), "errors": errors}
