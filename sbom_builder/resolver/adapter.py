"""Analyzer Protocol adapter over hashed resolution snapshots."""
from __future__ import annotations

import hashlib
from collections import defaultdict

from ..importing.common import capture_input
from ..interfaces import AnalysisResult, Availability
from ..ledger import canonical_bytes, decode_json
from ..model import (Assertion, AssertionStatus, Component, Coverage, Diagnostic,
                     Evidence, Relationship, SourceLocator, Status)
from . import POLICY_VERSION
from .model import identifier


def projection_entry(row, line):
    """The complete immutable record is in the manifest's hashed JSONL input."""
    digest = hashlib.sha256(canonical_bytes(row)).hexdigest()
    result = {"id": row.get("id", "sha256:" + digest), "line": line, "record_sha256": digest}
    if "rule" in row:
        result.update({k: row[k] for k in ("outcome", "rule", "explanation", "subjects")})
    return result


class ComponentResolver:
    """Store the checked projection using the existing immutable core models.

    Large record sets use 64-entry assertions with per-entry source locators;
    JSONL files themselves are immutable manifest inputs, not a second database.
    """
    def __init__(self, items, *, local_environment_id, counts, source_errors=()):
        self.items, self.local_environment_id, self.counts = items, local_environment_id, counts
        self.source_errors = tuple(source_errors)

    def probe(self, context):
        expected = {"occurrences", "events", "identities", "components", "upstreams", "decisions", "conflicts", "unresolved", "usages"}
        ok = set(self.items) == expected and self.local_environment_id == context.environment.id and all(i in context.inputs and i.sha256 for i in self.items.values())
        return Availability(Status.OK if ok else Status.UNAVAILABLE, "Explicit hashed offline projection inputs", POLICY_VERSION)

    def analyze(self, context, build=None):
        if build is not None:
            raise ValueError("Resolution spans explicitly independent contexts; select contexts in the input catalog")
        if self.probe(context).status != Status.OK:
            return AnalysisResult(Status.UNAVAILABLE, diagnostics=(Diagnostic(identifier("unavailable", context.run_id),
                                  "resolver-input-unavailable", "A hashed input or local capture binding is unavailable", status=Status.UNAVAILABLE),))
        root = Component(identifier("view", context.run_id), "Component resolution view", "resolution-view",
                         {"policy": POLICY_VERSION, "product_presence": "unknown"})
        records, diagnostics = [root], []
        upstream_evidence, component_evidence, software = {}, {}, {}
        loaded = {}
        for name, item in self.items.items():
            raw = capture_input(context, item, self.local_environment_id)
            rows = [decode_json(line) for line in raw.splitlines()]
            loaded[name] = rows
            for start in range(0, len(rows), 64):
                batch = rows[start:start + 64]
                proof = identifier("projection-evidence", context.run_id, name, start)
                records.append(Evidence(proof, "resolver-" + name, POLICY_VERSION, item.id, item.path, item.sha256,
                                        SourceLocator(line_start=start + 1, line_end=start + len(batch))))
                if name == "identities":
                    for row in batch:
                        records.append(Component(row["id"], str(row["coordinate_family"]), row["identity_kind"], row))
                        upstream_evidence[row["id"]] = proof
                elif name == "components":
                    # Artifact identities are byte-equivalence projections. They
                    # remain in the batch; no fictitious software owner is made.
                    for row in batch:
                        if row["domain"] in {"software", "header-package", "historical-package"}:
                            records.append(Component(row["id"], row["names"][0], "component-release", row))
                            component_evidence[row["id"]] = proof
                            software[row["id"]] = row
                records.append(Assertion(identifier("projection", context.run_id, name, start), root.id,
                                         "resolver:" + name, {"first_line": start + 1, "entries": [projection_entry(r, start + n + 1) for n, r in enumerate(batch)]}, (proof,),
                                         status=AssertionStatus.DECLARED))
        for rid, row in software.items():
            proof = component_evidence[rid]
            if row["version"] is not None:
                records.append(Assertion(identifier("release-version", context.run_id, rid), rid, "resolver:version",
                                         {"value": row["version"], "kind": row["version_kind"], "product_presence": "unknown"},
                                         (proof,), status=AssertionStatus(row["version_status"])))
            if row["identity_id"]:
                records.append(Relationship(identifier("release-of", context.run_id, rid), rid, row["identity_id"],
                                            "release-of", (proof, upstream_evidence[row["identity_id"]]), status=AssertionStatus.DECLARED))
        # Build-scoped usages also get real context-scoped Evidence/Assertions,
        # while decisions spanning different builds remain global projections.
        item = self.items["usages"]
        scoped = defaultdict(list)
        for n, row in enumerate(loaded["usages"], 1):
            scoped[row["build_context_id"]].append((n, row))
        for build_id, rows in sorted(scoped.items(), key=lambda p: p[0] or ""):
            for start in range(0, len(rows), 64):
                batch = rows[start:start + 64]
                proof = identifier("usage-evidence", context.run_id, build_id, start)
                records.append(Evidence(proof, "resolver-build-usages", POLICY_VERSION, item.id, item.path, item.sha256,
                                        SourceLocator(line_start=batch[0][0], line_end=batch[-1][0]), build_id))
                records.append(Assertion(identifier("build-usages", context.run_id, build_id, start), root.id,
                                         "resolver:build-usages", {"entries": [projection_entry(r, n) for n, r in batch]},
                                         (proof,), build_id, AssertionStatus.DECLARED))
        for index, error in enumerate(self.source_errors):
            diagnostics.append(Diagnostic(identifier("source-error", context.run_id, index), "resolver-source-invalid",
                                          error["error"], "error", Status.PARTIAL, details=error))
        status = Status.PARTIAL if self.counts["unresolved_records"] or self.counts["unattributed_artifact_occurrences"] or self.source_errors else Status.OK
        if self.counts["conflicts"]:
            diagnostics.append(Diagnostic(identifier("conflicts", context.run_id), "resolver-claim-conflicts",
                                          "Conflicting claims remain attached to their occurrences", "warning", Status.PARTIAL,
                                          details={"count": self.counts["conflicts"]}))
            status = Status.PARTIAL
        if any(o["source_status"] != "ok" for o in loaded.get("occurrences", [])):
            status = Status.PARTIAL
        source_states = {e["reference"].get("source_status") for e in loaded.get("events", []) if e.get("reference")}
        if source_states - {"ok", None}:
            status = Status.PARTIAL
        if self.counts["unresolved_observer_paths"]:
            status = Status.PARTIAL
        if status == Status.PARTIAL:
            diagnostics.append(Diagnostic(identifier("incomplete", context.run_id), "resolver-incomplete-origin-or-release",
                                          "Unknown identities, source limitations and product presence remain explicit", "warning", Status.PARTIAL,
                                          details=self.counts))
        if not self.counts["source_occurrences"] and self.source_errors:
            status = Status.FAILED
        elif not self.counts["source_occurrences"] and source_states == {"unsupported"}:
            status = Status.UNSUPPORTED
        elif not self.counts["source_occurrences"] and source_states == {"unavailable"}:
            status = Status.UNAVAILABLE
        elif not self.counts["source_occurrences"] and source_states == {"failed"}:
            status = Status.FAILED
        elif not self.counts["source_occurrences"] and not loaded.get("events"):
            status = Status.SKIPPED
        counters = {k: v for k, v in self.counts.items() if isinstance(v, int)}
        coverage = Coverage(identifier("coverage", context.run_id), "component-resolution", status, counters=counters,
                            notes=("Source inventory, build use, extraction, retained bytes, runtime requirement and delivery are independent.",
                                   "No Product SBOM, component version voting, target-host lookup or CVE matching."))
        return AnalysisResult(status, tuple(records), tuple(diagnostics), (coverage,))
