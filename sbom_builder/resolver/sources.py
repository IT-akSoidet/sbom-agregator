"""Read sealed run snapshots through the existing core, without touching originals."""
from __future__ import annotations

import csv
import io
import os
import shutil
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path, PurePosixPath, PureWindowsPath

from ..ledger import EvidenceLedger, read_json, write_json_exclusive
from ..model import (Artifact, Assertion, BuildContext, Component, Coverage, Diagnostic,
                     Evidence, PathRoot, Relationship, RunContext, SourceLocator, to_json_value)
from ..paths import PathResolver, sha256_file
from ..validation import validate_document, validate_model
from .model import Claim, Occurrence, identifier


def copy_once(source: Path, destination: Path):
    if source.is_symlink() or not source.is_file():
        raise ValueError(f"Snapshot input must be a regular file: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with source.open("rb") as src, destination.open("xb") as dst:
        before = os.fstat(src.fileno())
        shutil.copyfileobj(src, dst, 1024 * 1024)
        dst.flush()
        os.fsync(dst.fileno())
        after = os.fstat(src.fileno())
    if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
        raise ValueError("Source changed during capture")
    if sha256_file(source) != sha256_file(destination):
        raise ValueError("Source changed during capture hashing")


class _ScannedLedger(EvidenceLedger):
    def _scan(self):
        self.scanned = super()._scan()
        return self.scanned


@dataclass
class Bundle:
    directory: Path
    key: str
    project: str
    context: RunContext
    records: dict
    lines: dict
    ledger_sha256: str
    result: dict

    def reference(self, record):
        value = {"source": self.key, "source_run_id": self.context.run_id,
                 "source_record_id": record.id, "ledger_sha256": self.ledger_sha256,
                 "ledger_line": self.lines[record.id], "source_status": self.result["status"],
                 "original_evidence": [self.records[e].to_dict() for e in getattr(record, "evidence_ids", ())]}
        if isinstance(record, Component) and record.origin:
            value["source_origin"] = to_json_value(record.origin)
            value["original_inputs"] = [i.to_dict() for i in self.context.inputs if i.id == record.origin.get("input_id")]
        elif isinstance(record, Artifact):
            value["original_artifact"] = record.to_dict()
        return value

    def build_id(self, old):
        return identifier("build", self.context.run_id, old) if old else None


def load_bundle(directory: Path, project: str, *, key: str | None = None):
    """The caller supplies a NEW snapshot directory: locks stay in that copy."""
    context_raw, manifest = read_json(directory / "run.json"), read_json(directory / "input-manifest.json")
    validate_document(context_raw, "run")
    validate_document(manifest, "manifest")
    context = RunContext.from_dict(context_raw)
    validate_model(context)
    if manifest != {"schema_version": context.schema_version, "run_id": context.run_id,
                    "inputs": [i.to_dict() for i in context.inputs]}:
        raise ValueError("Source manifest differs from RunContext")
    if not (directory / "ledger-seal.json").is_file():
        raise ValueError("Resolver requires a sealed source run")
    ledger = _ScannedLedger(directory, context, create=False)
    records, last, count = ledger.scanned
    result = read_json(directory / "result.json")
    validate_document(result, "result")
    if (result["run_id"] != context.run_id or result["ledger_entries"] != count or result["ledger_last_sha256"] != last):
        raise ValueError("Source terminal result differs from its sealed ledger")
    for record in records.values():
        if type(record).__name__ != "CommandExecution":
            continue
        for field in ("stdout", "stderr"):
            raw, expected = getattr(record, field + "_path"), getattr(record, field + "_sha256")
            if raw is None and expected is None:
                continue
            path = PurePosixPath((raw or "").replace("\\", "/"))
            if not raw or not expected or path.is_absolute() or PureWindowsPath(raw).drive or ".." in path.parts:
                raise ValueError("Unsafe or incomplete source command log")
            local = directory.joinpath(*path.parts)
            local.resolve(strict=True).relative_to(directory.resolve())
            if local.is_symlink() or sha256_file(local) != expected:
                raise ValueError("Source command log hash mismatch")
    return Bundle(directory, key or context.run_id, project, context, records,
                  {r: n for n, r in enumerate(records, 1)}, sha256_file(directory / "ledger.jsonl"), result)


def snapshot_run(source: Path, destination: Path, project: str):
    """Never call RunSession.load on historical directories (it creates locks)."""
    destination.mkdir(parents=True, exist_ok=False)
    for name in ("run.json", "input-manifest.json", "ledger.jsonl", "ledger-seal.json", "result.json"):
        copy_once(source / name, destination / name)
    # Command logs are owned by the run, never external manifest inputs.
    # Paths are checked before copying and checked again against command records.
    commands = source / "commands"
    if commands.exists():
        for path in sorted(commands.rglob("*.log")):
            copy_once(path, destination / path.relative_to(source))
    snapshots = source / "raw-snapshots.json"
    if snapshots.is_file():
        copy_once(snapshots, destination / snapshots.name)
        for item in read_json(snapshots).get("inputs", []):
            raw = item.get("snapshot")
            if not raw:
                continue
            relative = PurePosixPath(raw)
            if relative.is_absolute() or ".." in relative.parts or PureWindowsPath(raw).drive:
                raise ValueError("Unsafe raw source snapshot path")
            selected = source.joinpath(*relative.parts)
            selected.resolve(strict=True).relative_to(source.resolve())
            copy_once(selected, destination.joinpath(*relative.parts))
            if sha256_file(destination.joinpath(*relative.parts)) != item["sha256"]:
                raise ValueError("Raw source snapshot hash mismatch")
    return load_bundle(destination, project)


def normalize_bundle(bundle: Bundle):
    claims, context_of, objects = defaultdict(list), defaultdict(set), {}
    occurrences, events = [], []
    oid = lambda rid: identifier("occurrence", bundle.project, bundle.context.run_id, rid)
    environments = {b.id: b.environment_id for b in bundle.context.build_contexts}
    for record in bundle.records.values():
        if isinstance(record, Assertion):
            claims[record.subject_id].append(record)
            if record.build_context_id:
                context_of[record.subject_id].add(record.build_context_id)
        elif isinstance(record, (Artifact, Component)):
            objects[record.id] = record
    for rid, record in objects.items():
        if isinstance(record, Component) and record.kind in {"cyclonedx-document", "observer-observation-document"}:
            continue
        old_build = getattr(record, "build_context_id", None)
        if old_build is None and len(context_of[rid]) == 1:
            old_build = next(iter(context_of[rid]))
        origin = to_json_value(record.origin) if isinstance(record, Component) else {}
        normalized = []
        for claim in claims[rid]:
            normalized.append(Claim(claim.predicate, to_json_value(claim.value), claim.status.value, bundle.reference(claim)))
        environment = environments.get(old_build, bundle.context.environment.id)
        domain = "artifact" if isinstance(record, Artifact) else "software"
        role = origin.get("role", "inventory") if isinstance(origin, dict) else "inventory"
        occurrence = Occurrence(oid(rid), record.path.raw_path if isinstance(record, Artifact) else record.name,
                                domain, bundle.project, bundle.context.run_id, rid, bundle.build_id(old_build),
                                environment, bundle.reference(record), tuple(normalized),
                                record.path.to_dict() if isinstance(record, Artifact) else None,
                                record.sha256 if isinstance(record, Artifact) else None,
                                role, bundle.result["status"])
        occurrences.append(occurrence)
        for claim in claims[rid]:
            value = to_json_value(claim.value)
            if claim.predicate == "binary:metadata" and isinstance(value, dict):
                if value.get("format") == "ELF":
                    for index, needed in enumerate(value.get("needed", [])):
                        events.append({"kind": "dynamic-requirement", "occurrence_id": oid(rid),
                                       "project": bundle.project, "build_context_id": bundle.build_id(old_build),
                                       "environment_id": environment, "status": claim.status.value,
                                       "reference": bundle.reference(claim), "value": {**needed, "ordinal": index}})
                elif value.get("format") == "ar":
                    for member in value.get("members", []):
                        member_claim = Claim("archive:membership", {**member, "container_occurrence_id": oid(rid)},
                                             claim.status.value, bundle.reference(claim))
                        occurrences.append(Occurrence(
                            identifier("occurrence", oid(rid), "member", member["ordinal"]), member["name"],
                            "archive-member", bundle.project, bundle.context.run_id,
                            rid + ":member:" + str(member["ordinal"]), bundle.build_id(old_build), environment,
                            bundle.reference(claim), (member_claim,), sha256=member.get("sha256"),
                            role="archive-membership", source_status=bundle.result["status"]))
            if claim.predicate.startswith("link:") or claim.predicate == "package:ownership":
                events.append({"kind": claim.predicate, "occurrence_id": oid(rid), "project": bundle.project,
                               "build_context_id": bundle.build_id(old_build), "environment_id": environment,
                               "status": claim.status.value, "reference": bundle.reference(claim), "value": value,
                               "source_subject_id": rid})
    for record in bundle.records.values():
        if isinstance(record, Assertion) and record.predicate in {"observer:opened-path", "observer:executed-path"}:
            events.append({"kind": record.predicate, "project": bundle.project,
                           "build_context_id": bundle.build_id(record.build_context_id),
                           "environment_id": environments.get(record.build_context_id, bundle.context.environment.id),
                           "status": record.status.value, "reference": bundle.reference(record),
                           "value": to_json_value(record.value), "occurrence_id": None})
        elif isinstance(record, Relationship):
            events.append({"kind": "source-relationship", "project": bundle.project,
                           "build_context_id": bundle.build_id(record.build_context_id),
                           "environment_id": environments.get(record.build_context_id, bundle.context.environment.id),
                           "status": record.status.value, "reference": bundle.reference(record),
                           "value": {"kind": record.kind, "subject": oid(record.subject_id), "object": oid(record.object_id)}})
        elif isinstance(record, (Diagnostic, Coverage)):
            events.append({"kind": "source-diagnostic" if isinstance(record, Diagnostic) else "source-coverage",
                           "project": bundle.project, "build_context_id": bundle.build_id(record.build_context_id),
                           "environment_id": environments.get(record.build_context_id, bundle.context.environment.id),
                           "status": record.status.value, "reference": bundle.reference(record), "value": record.to_dict()})
    builds = [BuildContext(bundle.build_id(b.id), b.label, b.environment_id, b.build_system, b.compiler, b.linker,
                           b.architecture, {"source_run_id": bundle.context.run_id,
                                            "original_build_context": b.to_dict(), "identity": "independent-source-context"})
              for b in bundle.context.build_contexts]
    return occurrences, events, builds


def normalize_supplement(path: Path, spec: dict, digest: str):
    """Explicit data profiles, not new build-system analyzers or command execution."""
    project, env, build = spec["project"], spec["environment_id"], spec["build_context_id"]
    profile, source = spec["profile"], spec["path"]
    build_id = identifier("supplement-build", project, env, build)
    reference = {"source": source, "input_sha256": digest, "source_status": "partial", "profile": profile,
                 "environment_id": env, "build_context_id": build_id}
    occurrences, events = [], []
    def occurrence(name, domain, key, claims, role="inventory"):
        occurrences.append(Occurrence(identifier("occurrence", project, source, digest, build_id, key), name, domain, project,
                                      "supplement:" + digest, str(key), build_id, env,
                                      {**reference, "locator": key}, tuple(claims), role=role))
    if profile == "compilation-database":
        data = read_json(path)
        if not isinstance(data, list):
            raise ValueError("Compilation database must be an array")
        for i, row in enumerate(data):
            if not isinstance(row, dict) or not isinstance(row.get("file"), str) or not isinstance(row.get("directory"), str):
                events.append({"kind": "supplement-error", "project": project, "reference": {**reference, "locator": f"/{i}"},
                               "value": "Malformed compilation database entry"})
                continue
            path_root = PathRoot(identifier("compilation-cwd", env, row["directory"]), env, row["directory"],
                                 path_style=spec.get("path_style", "posix"))
            # Always a foreign lexical resolution, even if a caller happens to
            # choose an environment name resembling the local machine.
            resolver = PathResolver((path_root,), "resolver-lexical-only:" + env)
            paths = {"cwd_root": path_root.to_dict(), "source": resolver.resolve(row["file"], path_root.id).to_dict()}
            if isinstance(row.get("output"), str):
                paths["output"] = resolver.resolve(row["output"], path_root.id).to_dict()
            occurrence(row["file"], "compilation-unit", f"/{i}",
                       [Claim("build:compilation-command", {"original": row, "paths": paths}, "declared", {**reference, "locator": f"/{i}"})], "build-input")
    elif profile == "header-dependencies":
        groups = {}
        with path.open(newline="", encoding="utf-8-sig") as stream:
            reader = csv.DictReader(stream)
            required = {"dependency", "object_target", "package_owner", "package_version", "package_architecture"}
            if not required.issubset(reader.fieldnames or ()):
                raise ValueError("Header dependency profile has missing columns")
            for number, row in enumerate(reader, 2):
                key = (row["package_owner"], row["package_version"], row["package_architecture"])
                group = groups.setdefault(key, {"csv_rows": [], "targets": set(), "header_count": 0})
                group["csv_rows"].append(number)
                group["targets"].add(row["object_target"])
                group["header_count"] += 1
        for (package, version, arch), group in sorted(groups.items()):
            loc = {**reference, "csv_rows": group["csv_rows"]}
            payload = {**group, "targets": sorted(group["targets"]), "package": package or None,
                       "version": version or None, "architecture": arch or None,
                       "ownership_content_verified": False}
            assertions = [Claim("build:header-dependencies", payload, "declared", loc)]
            if version:
                assertions.append(Claim("version:distro-binary", version, "declared", loc))
            occurrence(package or "unattributed header prerequisites", "header-package", list((package, version, arch)), assertions, "build-dependency")
    elif profile == "package-ownership-csv":
        with path.open(newline="", encoding="utf-8-sig") as stream:
            reader = csv.DictReader(stream)
            if not {"package_owner", "package_version", "resolved_path"}.issubset(reader.fieldnames or ()):
                raise ValueError("Package ownership profile has missing columns")
            for number, row in enumerate(reader, 2):
                ref = {**reference, "locator": {"csv_row": number}}
                cs = [Claim("package:historical-ownership", row, "declared", ref)]
                if row["package_version"]:
                    cs.append(Claim("version:distro-binary", row["package_version"], "declared", ref))
                occurrence(row["package_owner"] or row["resolved_path"] or "unresolved package claim", "historical-package",
                           number, cs, "package-origin-claim")
    elif profile == "metadata-claims":
        # A caller selects typed JSON pointers; names/versions are read, never supplied as corrections.
        from ..importing.reconcile import at
        data = read_json(path)
        for selector in spec.get("selectors", []):
            pointer = selector["pointer"]
            row = at(data, pointer)
            if not isinstance(row, dict):
                raise ValueError("Selected metadata record is not an object")
            name, version = row.get(selector.get("name_field", "name")), row.get(selector.get("version_field", "version"))
            if not isinstance(name, str) or not name:
                raise ValueError("Selected metadata record has no name")
            ref = {**reference, "locator": {"json_pointer": pointer}}
            cs = [Claim("build:metadata", row, "declared", ref)]
            if isinstance(version, str) and version:
                cs.append(Claim("version:" + selector.get("version_kind", "tool-reported"), version, "declared", ref))
            occurrence(name, "software", pointer, cs, "build-dependency")
    else:
        raise ValueError(f"Unsupported supplement profile: {profile}")
    context = BuildContext(build_id, build, env, configuration={"kind": "historical-metadata-claims",
                          "sources": [{"profile": profile, "source": source}], "physical_build_configuration": "unverified"})
    return occurrences, events, context
