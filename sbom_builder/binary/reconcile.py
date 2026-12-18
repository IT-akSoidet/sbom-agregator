"""Check persisted binary assertions against the explicitly rebound source bytes."""
from __future__ import annotations

import hashlib
import json
import mmap
from collections import Counter
from pathlib import Path

from ..ledger import canonical_bytes, read_json
from ..model import PathRef
from ..paths import PathResolver
from ..runner import RunSession
from .formats import parse_archive, parse_elf


def verify_binary_run(directory: Path, *, local_environment_id: str) -> dict:
    session = RunSession.load(directory, local_environment_id=local_environment_id)
    if session.context.environment.id != local_environment_id:
        raise ValueError("Explicit current capture environment binding required for source verification")
    resolver = PathResolver(session.context.roots, local_environment_id)
    inputs = {(i.path.root_id, i.path.raw_path): i for i in session.context.inputs}
    evidence, artifacts, captures, metadata = {}, {}, {}, {}
    counts = Counter()
    errors = []
    # load() has already verified schemas, IDs, references, chain, seal and commands.
    # Stream raw assertions rather than constructing another full model index.
    with (directory / "ledger.jsonl").open(encoding="utf-8") as stream:
        for line in stream:
            envelope = json.loads(line)
            record, typ = envelope["record"], envelope["record_type"]
            counts[typ] += 1
            if typ == "artifact":
                artifacts[record["id"]] = record
            elif typ == "evidence":
                evidence[record["id"]] = record
            elif typ == "diagnostic":
                counts["diagnostic:" + record["code"]] += 1
            elif typ == "assertion" and record["predicate"] in {"binary:metadata", "artifact:discovery"}:
                proof = evidence[record["evidence_ids"][0]]
                path = PathRef.from_dict(proof["path"])
                resolved = resolver.resolve(path.raw_path, path.root_id)
                try:
                    if resolved.error or resolved.exists is not True:
                        raise ValueError(resolved.error or "Source input unavailable")
                    key = (path.root_id, path.raw_path)
                    if record["predicate"] == "artifact:discovery":
                        if key not in captures:
                            raw = Path(resolved.resolved_path).read_bytes()
                            if hashlib.sha256(raw).hexdigest() != proof["input_sha256"]:
                                raise ValueError("Discovery capture hash mismatch")
                            captures[key] = json.loads(raw)
                        value = captures[key]
                        for part in proof["locator"]["json_pointer"].split("/")[1:]:
                            part = part.replace("~1", "/").replace("~0", "~")
                            value = value[int(part)] if isinstance(value, list) else value[part]
                        if canonical_bytes(value) != canonical_bytes(record["value"]):
                            raise ValueError("Discovery assertion differs from snapshot pointer")
                        counts["discovery_value_checks"] += 1
                    else:
                        item = inputs[key]
                        with Path(resolved.resolved_path).open("rb") as source, mmap.mmap(source.fileno(), 0, access=mmap.ACCESS_READ) as data:
                            if hashlib.sha256(data).hexdigest() != item.sha256:
                                raise ValueError("Binary source differs from input hash")
                            value = parse_elf(data) if record["value"]["format"] == "ELF" else parse_archive(data)
                        if canonical_bytes(value) != canonical_bytes(record["value"]):
                            raise ValueError("Binary metadata differs from source bytes")
                        if artifacts[record["subject_id"]]["sha256"] != item.sha256:
                            raise ValueError("Artifact hash differs from input")
                        counts["binary_value_checks"] += 1
                        counts["archive_member_checks"] += value.get("member_count", 0)
                        # Keep only fields needed for independent audit controls.
                        metadata[resolved.resolved_path] = {k: value.get(k) for k in
                            ("format", "needed_names", "sonames", "rpath", "runpath", "gnu_build_ids", "machine")}
                        metadata[resolved.resolved_path]["sha256"] = item.sha256
                except (OSError, ValueError, KeyError) as error:
                    errors.append({"assertion_id": record["id"], "error": str(error)})
    return {"ok": not errors, "counts": dict(counts), "errors": errors, "metadata": metadata}


def compare_audit(workspace: Path, project: Path, checks: dict, verified: dict) -> list:
    results = []
    for relative, expected in checks["artifacts"].items():
        path = (workspace / relative).absolute()
        if not path.is_relative_to(project.absolute()):
            continue
        actual = verified["metadata"].get(str(path))
        if actual is None:
            results.append({"file": relative, "field": "present-in-analysis", "matches": False})
            continue
        for field, value in (("sha256", actual["sha256"]), ("needed", actual["needed_names"]),
                             ("soname", [v["name"] for v in actual["sonames"]]),
                             ("rpath", [v["name"] for v in actual["rpath"] + actual["runpath"]]),
                             ("build_id", actual["gnu_build_ids"])):
            results.append({"file": relative, "field": field, "expected": expected[field], "actual": value,
                            "matches": expected[field] == value})
    return results
