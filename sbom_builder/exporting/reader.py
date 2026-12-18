"""Pin a whole accepted resolver tree, then replay only an isolated copy."""
from collections import defaultdict
import hashlib
from pathlib import Path
import re

from ..ledger import canonical_bytes, read_json
from ..paths import sha256_file
from ..resolver import SUPPORTED_POLICIES
from ..resolver.reconcile import verify_resolver_run
from ..resolver.sources import copy_once
from ..resolver.storage import read_jsonl, validate
from ..resolver.workflow import OUTPUT_KINDS



def digest(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def inventory(root):
    files = {}
    for p in sorted(root.rglob("*")):
        if p.is_symlink() or not (p.is_dir() or p.is_file()):
            raise ValueError(f"Unexpected link or special file in resolver run: {p}")
        if p.is_file():
            files[p.relative_to(root).as_posix()] = sha256_file(p)
    return files


def accepted(root, project, catalog):
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", project):
        raise ValueError("Invalid project key")
    data = read_json(catalog)
    entries = [r for r in data["accepted"] if r["project"] == project and r["run_id"] == root.name]
    if data["schema_version"] != 1 or len(entries) != 1:
        raise ValueError("An explicit accepted resolver run is required")
    entry = entries[0]
    files = inventory(root)
    if digest(files) != entry["tree_sha256"]:
        raise ValueError("Accepted resolver tree SHA-256 mismatch")
    return entry, files


def snapshot(source, destination, files):
    for name in files:
        copy_once(source / name, destination / name)
    if inventory(destination) != files:
        raise ValueError("Resolver input changed while copying")


def check_input(path, entry):
    report = read_json(path / "resolver-report.json")
    terminal = read_json(path / "result.json")
    if (report["project"] != entry["project"] or report["run_id"] != entry["run_id"]
            or report["status"] not in {"ok", "partial"} or terminal["status"] != report["status"]
            or report["policy_version"] not in SUPPORTED_POLICIES):
        raise ValueError("Resolver project, status or policy mismatch")
    # Guard the paths used by source replay before it creates temporary files.
    for source in report["source_runs"]:
        if "run_id" in source and not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._-]*", source["run_id"]):
            raise ValueError("Unsafe source run ID")
    names = {i["path"]["relative_path"]: i["sha256"] for i in read_json(path / "run.json")["inputs"]}
    rows = read_json(path / "raw-snapshots.json")["inputs"]
    if (len(rows) != len(names) or {r["relative_capture_path"]: r["sha256"] for r in rows} != names
            or any(r["snapshot"] != "raw/" + r["relative_capture_path"] for r in rows)):
        raise ValueError("Resolver snapshot aliases differ from manifest")
    checks = verify_resolver_run(path)
    return {k: checks[k] for k in ("ok", "snapshots_checked", "source_runs_checked",
                                   "normalized_records_checked", "ledger_values_checked")}


class Projection:
    """Context-local indexes over verified Resolver JSONL. Never open external paths."""

    def __init__(self, path, entry):
        self.report = read_json(path / "resolver-report.json")
        self.project = entry["project"]
        self.run_id = entry["run_id"]
        self.contexts = {b["id"]: b for b in self.report["build_contexts"]}
        self.profiles = entry.get("build_inventories", {})
        if self.profiles.keys() - self.contexts.keys():
            raise ValueError("Unknown inventory context")
        self.data = {}
        self.scoped = defaultdict(lambda: defaultdict(list))
        self.issues = defaultdict(list)
        self.blocked = set()
        raw = path / "raw"
        for name, kind in {"occurrences": "Occurrence", "events": "Event", **OUTPUT_KINDS}.items():
            index = self.data[name] = {}
            for n, row in enumerate(read_jsonl(raw / (name + ".jsonl")), 1):
                validate(row, kind)
                if "id" in row:
                    if row["id"] in index:
                        raise ValueError(f"Duplicate {kind} ID")
                    index[row["id"]] = row
                if name in {"usages", "occurrences", "events"}:
                    ctx = row["build_context_id"]
                    if (row["project"] != self.project or
                            ctx is not None and row["environment_id"] != self.contexts[ctx]["environment_id"]):
                        raise ValueError("Project or environment mismatch")
                    self.scoped[ctx][name].append((n, row))
                if name in {"unresolved", "conflicts"}:
                    contexts = {self.data["occurrences"][oid]["build_context_id"] for oid in row["subjects"]}
                    if not contexts:
                        contexts = {ref.get("build_context_id") for ref in row["references"]} or {None}
                    for ctx in contexts:
                        self.issues[ctx].append(row)
                if row.get("rule") == "negative-identifier-constraint":
                    self.blocked.update(row["subjects"])
        # Stage 5 intentionally omits document-level assertions from occurrences.
        # Read only lifecycle evidence in its sealed ledger copies. Never reimport a BOM.
        self.lifecycle = {}
        for source in self.report["source_runs"]:
            if "run_id" not in source:
                continue
            mapping = {b["configuration"]["original_build_context"]["id"]: b["id"]
                       for b in self.contexts.values() if b["configuration"].get("source_run_id") == source["run_id"]}
            ledger = raw / source["snapshot"] / "ledger.jsonl"
            ledger.resolve(strict=True).relative_to(raw.resolve())
            if sha256_file(ledger) != source["ledger_sha256"]:
                raise ValueError("Source ledger SHA-256 mismatch")
            for n, envelope in enumerate(read_jsonl(ledger), 1):
                record = envelope["record"]
                if (record.get("predicate") == "cdx:metadata:lifecycles" and record["status"] == "declared"
                        and isinstance(record["value"], list) and {"phase": "build"} in record["value"]):
                    self.lifecycle[mapping[record["build_context_id"]]] = {
                        "source_run_id": source["run_id"], "ledger_sha256": source["ledger_sha256"],
                        "ledger_line": n, "assertion_id": record["id"], "evidence_ids": record["evidence_ids"]}
