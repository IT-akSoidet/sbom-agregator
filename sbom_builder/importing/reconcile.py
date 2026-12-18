"""Independent checks of persisted claims against their captured source JSON."""
from __future__ import annotations

import hashlib
from collections import Counter
from pathlib import Path

from ..ledger import canonical_bytes, decode_json, read_json


def at(document, locator):
    value = document
    for token in locator.split("/")[1:] if locator else ():
        token = token.replace("~1", "/").replace("~0", "~")
        value = value[int(token)] if isinstance(value, list) else value[token]
    return value


def verify_persisted(directory: Path) -> dict:
    """Stream once, check chain/seal and every imported field/path/edge claim.

    Schema/reference validation is already applied by EvidenceLedger at append
    and seal. This check is independent of the importer's own reported counts.
    """
    directory = Path(directory)
    context = read_json(directory / "run.json")
    context_digest = hashlib.sha256(canonical_bytes(context)).hexdigest()
    snapshots = read_json(directory / "raw-snapshots.json")["inputs"]
    sources = {}
    for item in snapshots:
        path = (directory / item["snapshot"]).resolve(strict=True)
        path.relative_to(directory.resolve())
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != item["sha256"]:
            raise ValueError("Raw snapshot digest mismatch")
        try:
            sources[item["input_id"]] = decode_json(raw)
        except ValueError:
            continue  # Failed JSON import has diagnostics and a preserved byte snapshot.
    evidence, nodes, ids = {}, {}, set()
    previous, sequence, checks = None, 0, 0
    types, predicates, relationships = Counter(), Counter(), Counter()
    inventory = Counter()
    with (directory / "ledger.jsonl").open("rb") as stream:
        for line in stream:
            if not line.endswith(b"\n"):
                raise ValueError("Truncated ledger line")
            entry = decode_json(line)
            sequence += 1
            digest = entry["sha256"]
            payload = {k: v for k, v in entry.items() if k != "sha256"}
            if (entry["sequence"] != sequence or entry["previous_sha256"] != previous or
                    entry["run_id"] != context["run_id"] or entry["context_sha256"] != context_digest or
                    hashlib.sha256(canonical_bytes(payload)).hexdigest() != digest):
                raise ValueError("Ledger chain/run context mismatch")
            previous = digest
            kind, record = entry["record_type"], entry["record"]
            if record["id"] in ids:
                raise ValueError("Duplicate internal record ID")
            ids.add(record["id"])
            types[kind] += 1
            if kind == "evidence":
                if record["input_sha256"] != record["input_id"].removeprefix("sha256:"):
                    raise ValueError("Evidence digest differs from its manifest content ID")
                at(sources[record["input_id"]], record["locator"]["json_pointer"])
                evidence[record["id"]] = record
                checks += 1
            elif kind == "component":
                nodes[record["id"]] = record
                origin = record.get("origin") or {}
                if origin.get("role") == "inventory":
                    inventory[origin["input_id"]] += 1
            elif kind == "assertion":
                predicates[record["predicate"]] += 1
                source = evidence[record["evidence_ids"][0]]
                original = at(sources[source["input_id"]], source["locator"]["json_pointer"])
                value = record["value"]
                if record["predicate"] in {"observer:opened-path", "observer:executed-path"}:
                    if value["raw_path"] != original or value["resolved_path"] is not None or value["exists"] is not None:
                        raise ValueError("Observed path changed or became a claimed local artifact")
                    checks += 1
                elif not record["predicate"].startswith("import:"):
                    if value != original:
                        raise ValueError("Imported raw assertion differs from the original JSON value")
                    checks += 1
            elif kind == "relationship":
                relationships[record["kind"]] += 1
                if record["kind"] in {"cdx:dependsOn", "cdx:provides"}:
                    for endpoint, evidence_id in zip(("subject_id", "object_id"), record["evidence_ids"]):
                        proof = evidence[evidence_id]
                        raw_ref = at(sources[proof["input_id"]], proof["locator"]["json_pointer"])
                        origin = nodes[record[endpoint]]["origin"]
                        defined = at(sources[origin["input_id"]], origin["json_pointer"])
                        if raw_ref != defined["bom-ref"]:
                            raise ValueError("Dependency endpoint differs from its source reference")
                        checks += 1
    seal = read_json(directory / "ledger-seal.json")
    if seal != {"schema_version": 1, "run_id": context["run_id"], "context_sha256": context_digest,
                "entries": sequence, "last_sha256": previous}:
        raise ValueError("Final seal differs from stored records")
    return {"entries": sequence, "source_value_checks": checks, "record_types": dict(types),
            "assertion_predicates": dict(predicates), "relationship_kinds": dict(relationships),
            "inventory_by_input_id": dict(inventory), "snapshot_files": len(snapshots), "ok": True}


def compare_controls(report: dict, summary: list[dict], observer_control: dict | None = None) -> list[dict]:
    controls = {r["file"]: r for r in summary}
    checks = []
    fields = {"inventory_components": "components", "missing_versions": "missing_version",
              "duplicate_bom_ref_keys": "duplicate_bom_ref_keys", "dependency_rows": "dependency_rows",
              "unique_dependsOn_edges": "unique_dependsOn_edges", "unique_provides_edges": "unique_provides_edges",
              "dangling_graph_refs": "dangling_graph_refs", "reachable_inventory_refs": "reachable_inventory_refs"}
    for item in report["inputs"]:
        name, counts = item["path"]["raw_path"], item["counts"]
        if item["format"] == "CycloneDX":
            control = controls[name]
            for measured, expected in fields.items():
                checks.append({"file": name, "metric": measured, "actual": counts.get(measured),
                               "expected": int(control[expected]), "matches": counts.get(measured) == int(control[expected])})
            checks.append({"file": name, "metric": "input_sha256", "actual": item["input_sha256"],
                           "expected": control["file_sha256"], "matches": item["input_sha256"] == control["file_sha256"]})
            checks.append({"file": name, "metric": "schema_valid", "actual": item.get("schema_valid"),
                           "expected": control["schema_valid"] == "True", "matches": item.get("schema_valid") == (control["schema_valid"] == "True")})
            checks.append({"file": name, "metric": "dependencies_present", "actual": item.get("dependencies_present"),
                           "expected": control["dependencies_present"] == "True",
                           "matches": item.get("dependencies_present") == (control["dependencies_present"] == "True")})
        elif observer_control:
            for measured, expected in (("opened", "opened_records"), ("executed", "executed_records")):
                checks.append({"file": name, "metric": measured, "actual": counts.get(measured),
                               "expected": observer_control[expected], "matches": counts.get(measured) == observer_control[expected]})
            for measured, expected in (("opened_unique", "opened_unique"), ("executed_unique", "executed_unique")):
                checks.append({"file": name, "metric": measured, "actual": item.get(measured),
                               "expected": observer_control[expected], "matches": item.get(measured) == observer_control[expected]})
    return checks
