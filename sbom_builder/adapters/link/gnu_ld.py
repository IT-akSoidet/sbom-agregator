"""GNU map facts, independent link phases and evidence-bound output identity."""
from __future__ import annotations

import hashlib
import json
import posixpath
from collections import Counter, defaultdict

from ...interfaces import AnalysisResult, Availability
from ...binary.formats import parse_elf
from ...importing.common import capture_input, input_key, record_id
from ...ledger import canonical_bytes, decode_json
from ...link.formats import UnsupportedMap
from ...link.capture import load_capture
from ...link.gnu_ld import GNUMapParser
from ...link.paths import LinkPaths
from ...model import (Artifact, Assertion, AssertionStatus, Coverage, Diagnostic, Evidence, PathRef,
                      Relationship, SourceLocator, Status)


class GNUMapAnalyzer:
    def __init__(self, item, *, local_environment_id, context_item, scope_index, binary_item=None,
                 capture_item=None, response_items=(), context_sources=()):
        self.item, self.local_environment_id, self.context_item = item, local_environment_id, context_item
        self.scope_index, self.binary_item, self.capture_item = scope_index, binary_item, capture_item
        self.response_items = tuple(response_items)
        self.context_sources = tuple(context_sources)

    def probe(self, context):
        if self.local_environment_id != context.environment.id or any(i not in context.inputs or i.status != Status.OK
                                                                              for i in (self.item, self.context_item)):
            return Availability(Status.UNAVAILABLE, "Current binding and hashed map/context inputs are required")
        return Availability(Status.OK, "Offline GNU ld map parsing; no linker or input executable is invoked", "gnu-ld-map-v1")

    def analyze(self, context, build=None):
        if build is None or build not in context.build_contexts:
            raise ValueError("A registered independent BuildContext is required")
        namespace = hashlib.sha256(canonical_bytes({"input": input_key(self.item), "build": build.id})).hexdigest()
        identifier = lambda kind, locator: record_id(namespace, kind, locator)
        map_id = identifier("artifact", "map")
        records = [Artifact(map_id, self.item.path, "linker-map", self.item.sha256, build_context_id=build.id)]
        diagnostics, counts = [], Counter()

        def problem(code, message, line=None, details=None, status=Status.PARTIAL):
            diagnostics.append(Diagnostic(identifier("diagnostic", code + str(len(diagnostics))), code, message,
                                          "error" if status == Status.FAILED else "warning", status, map_id, build.id,
                                          {"map_input_id": self.item.id, "map_sha256": self.item.sha256,
                                           "path": self.item.path.to_dict(), "line_start": line, **(details or {})}))

        def evidence(key, item, locator, kind):
            eid = identifier("evidence", key)
            records.append(Evidence(eid, kind, "gnu-ld-map-v1", item.id, item.path, item.sha256, locator, build.id))
            return eid

        def claim(key, predicate, value, eids, *, subject=map_id, status=AssertionStatus.DECLARED):
            records.append(Assertion(identifier("assertion", key), subject, predicate, value, tuple(eids), build.id, status))

        if self.probe(context).status != Status.OK:
            state, parsed = Status.UNAVAILABLE, None
            problem("map-input-unavailable", "Map/context input or runtime binding is unavailable", status=state)
        else:
            try:
                raw = capture_input(context, self.item, self.local_environment_id)
                metadata = decode_json(capture_input(context, self.context_item, self.local_environment_id))["scopes"][self.scope_index]
                parsed = GNUMapParser().parse(raw)
                state = Status.OK
            except UnsupportedMap as error:
                state, parsed = Status.UNSUPPORTED, None
                problem("map-format-unsupported", str(error), status=state)
            except (OSError, ValueError, KeyError) as error:
                state, parsed = Status.FAILED, None
                problem("map-parse-failed", str(error), status=state)
        if parsed is None:
            self.report = {"status": state.value, "map_artifact_id": map_id, "counts": {}, "binding": {"status": "unverified"}}
            return AnalysisResult(state, tuple(records), tuple(diagnostics),
                                  (Coverage(identifier("coverage", "map"), "gnu-ld-map", state, build.id, {}),))
        paths = LinkPaths(context.roots, self.local_environment_id, build.environment_id, metadata["link_cwd"])
        context_eid = evidence("link-context", self.context_item,
                               SourceLocator(json_pointer="/scopes/" + str(self.scope_index)), "link-context")
        context_eids = [context_eid]
        for i, (item, locator) in enumerate(self.context_sources):
            if item.status == Status.OK:
                capture_input(context, item, self.local_environment_id)
                context_eids.append(evidence("context-source:" + str(i), item, locator, "link-context-source"))
            else:
                problem("link-context-source-unavailable", "A recorded command context source is unavailable")
        claim("context", "link:context", metadata, context_eids)
        for error in metadata.get("context_errors", []):
            problem(error["code"], error.get("message", str(error)), details=error)
        for error in parsed.diagnostics:
            problem(error["code"], error["message"], error["line_start"])
        full_eid = evidence("map-profile", self.item, SourceLocator(line_start=1, line_end=len(raw.splitlines()), byte_offset=0), "gnu-ld-map")
        nodes, node_values, retention = {}, {}, defaultdict(Counter)
        path_problems = Counter()
        selection_counts = Counter(canonical_bytes({k: r.data[k] for k in ("raw", "archive", "member")}).decode("utf-8")
                                   for r in parsed.records if r.kind == "archive-selected")
        ambiguous_members = {key for key, count in selection_counts.items() if count > 1}
        selection_candidates = defaultdict(list)
        if ambiguous_members:
            problem("archive-member-identity-ambiguous", "Repeated container/member names do not identify archive byte offsets",
                    details={"notations": [json.loads(k) for k in sorted(ambiguous_members)],
                             "policy": "Extraction occurrences stay distinct; section/xref attribution is unresolved"})

        def node(value, eid, occurrence=None):
            base_key = canonical_bytes(value).decode("utf-8")
            key = base_key + ("@extraction:" + str(occurrence) if base_key in ambiguous_members and occurrence is not None else "")
            if key in nodes:
                return nodes[key]
            raw_path = value.get("archive", value.get("path"))
            if not raw_path:
                raise ValueError("Map file entity lacks a file path")
            ref = paths.resolve(raw_path)
            aid = identifier("artifact", key)
            nodes[key] = aid; node_values[aid] = value
            records.append(Artifact(aid, ref, "archive-member-reference" if "archive" in value else "link-input-file",
                                    build_context_id=build.id))
            if "archive" in value:
                container = node({"raw": value["archive"], "path": value["archive"]}, eid)
                claim("member:" + aid, "link:archive-member-reference",
                      {"archive_artifact_id": container, "member_name": value["member"], "member_ordinal": None,
                       "member_sha256": None, "member_identity": "ambiguous-container-name" if base_key in ambiguous_members else "container-and-name-only",
                       "extraction_line": occurrence, "original": value}, [eid], subject=aid)
            if ref.error:
                code = "link-path-unmapped" if ref.resolution_method == "foreign-environment" else "link-path-missing" if ref.exists is False else "link-path-unresolved"
                path_problems[code] += 1
                # Individual unresolved paths remain in Artifact records; group
                # diagnostics below keep large maps readable without losing paths.
            return aid

        batched = {"input-section": [], "cross-reference": []}
        outputs, selected = [], []
        for number, row in enumerate(parsed.records):
            counts[row.kind] += 1
            value = row.to_dict()
            if row.kind in batched:
                eid = full_eid
                if row.kind == "input-section":
                    aid = node(row.data["file"], eid)
                    value["artifact_id"] = aid
                    member_key = canonical_bytes(row.data["file"]).decode("utf-8")
                    if member_key in ambiguous_members:
                        value["ambiguous_extraction_candidates"] = selection_candidates[member_key]
                    retention[aid][row.data["disposition"] + "_sections"] += 1
                    if row.data["size"]:
                        retention[aid][row.data["disposition"] + "_nonzero_sections"] += 1
                        retention[aid][row.data["disposition"] + "_size"] += row.data["size"]
                    counts[row.data["disposition"] + "_sections"] += 1
                else:
                    value["artifact_ids"] = [node(e["file"], eid) for e in row.data["entries"]]
                    counts["cross_reference_file_entries"] += len(row.data["entries"])
                batched[row.kind].append(value)
                continue
            eid = evidence("line:" + str(number), self.item,
                           SourceLocator(line_start=row.line_start, line_end=row.line_end, byte_offset=row.byte_offset), "gnu-ld-map-record")
            if row.kind == "link-input":
                aid = node(row.data["file"], eid)
                value["artifact_id"] = aid; value["phase"] = "presented-to-linker"
                retention[aid]["load_occurrences"] += 1
                records.append(Relationship(identifier("relationship", "input:" + str(number)), map_id, aid, "link-input", (eid,), build.id, AssertionStatus.DECLARED))
            elif row.kind == "archive-selected":
                member_value = {k: row.data[k] for k in ("raw", "archive", "member")}
                aid = node(member_value, eid, occurrence=row.line_start)
                selection_candidates[canonical_bytes(member_value).decode("utf-8")].append(aid)
                value["artifact_id"] = aid; value["phase"] = "extracted-from-archive"
                retention[aid]["extraction_records"] += 1
                if row.data["referrer"] is not None:
                    requester = node(row.data["referrer"], eid)
                    value["requester_artifact_id"] = requester
                    records.append(Relationship(identifier("relationship", "requester:" + str(number)), requester, aid,
                                                "link-triggered-extraction", (eid,), build.id, AssertionStatus.DECLARED))
                records.append(Relationship(identifier("relationship", "selected:" + str(number)), map_id, aid,
                                            "link-extracted-member", (eid,), build.id, AssertionStatus.DECLARED))
                selected.append(value)
            elif row.kind == "as-needed":
                if row.data["referrer"] is not None:
                    value["requester_artifact_id"] = node(row.data["referrer"], eid)
                value["library_resolution"] = "unverified-soname; no cwd/host library lookup"
            elif row.kind == "output":
                outputs.append(row.data)
                value["path_resolution"] = paths.describe(row.data["path"])
            claim("record:" + str(number), "link:" + row.kind, value, [eid])
        # Bounded batches retain each row's own raw lines/offsets. They avoid
        # creating tens of thousands of redundant ledger envelopes for --cref.
        for kind, values in batched.items():
            for offset in range(0, len(values), 64):
                chunk = values[offset:offset + 64]
                first, last = chunk[0], chunk[-1]
                eid = evidence(kind + ":" + str(offset), self.item,
                               SourceLocator(line_start=first["line_start"], line_end=last["line_end"], byte_offset=first["byte_offset"]), "gnu-ld-map-record-batch")
                claim(kind + ":" + str(offset), "link:" + ("input-sections" if kind == "input-section" else "cross-references"), {"entries": chunk}, [eid])
        summaries = [{"artifact_id": aid, "original": node_values[aid], **dict(values),
                      "all_code_retained": None, "allocation_flags": "unknown",
                      "meaning": "reported input/extraction and section contributions are independent observations"}
                     for aid, values in retention.items()]
        for offset in range(0, len(summaries), 64):
            claim("retention:" + str(offset), "link:retention-summary", {"entries": summaries[offset:offset + 64]}, [full_eid])
        for code, count in path_problems.items():
            problem(code, "Some map file references cannot be resolved in the selected source environment",
                    details={"count": count, "paths_preserved_in_artifacts": True})
        response_count = 0
        for i, item in enumerate(self.response_items):
            if item.status == Status.OK:
                eid = evidence("response:" + str(i), item, SourceLocator(byte_offset=0), "link-response-file")
                claim("response:" + str(i), "link:response-file", {"input_id": item.id, "sha256": item.sha256,
                      "path": item.path.to_dict(), "context_describes_original_argument": True}, [context_eid, eid])
                response_count += 1
        binding = {"status": "unverified", "map_sha256": self.item.sha256, "output_sha256": None,
                   "reason": "No validated sealed link execution capture", "binary_artifact_id": None}
        binding_evidence = [full_eid, context_eid]
        if self.binary_item is not None and self.binary_item.status == Status.OK:
            try:
                binary = capture_input(context, self.binary_item, self.local_environment_id)
                elf = parse_elf(binary)
                bid = identifier("artifact", "output-binary")
                records.append(Artifact(bid, self.binary_item.path, elf["kind"], self.binary_item.sha256,
                                        elf["architecture"], build_context_id=build.id))
                binding.update({"output_sha256": self.binary_item.sha256, "binary_artifact_id": bid,
                                "output_elf": {k: elf[k] for k in ("class", "architecture", "kind")}})
                binding_evidence.append(evidence("binary-identity", self.binary_item, SourceLocator(byte_offset=0), "link-output-identity"))
            except (OSError, ValueError) as error:
                problem("link-output-unavailable", str(error))
        capture = metadata.get("capture")
        if capture is not None and binding["output_sha256"] and self.capture_item is not None:
            data = capture["data"]
            issues = []
            try:
                from ...paths import PathResolver
                root_id = capture["root_id"]
                ref = PathResolver(context.roots, self.local_environment_id).resolve(".", root_id)
                if ref.error or ref.exists is not True:
                    raise ValueError("Explicit execution capture root is unavailable")
                for item in context.inputs:
                    if item.path.root_id == root_id:
                        capture_input(context, item, self.local_environment_id)
                checked_capture = load_capture(ref.resolved_path)
                if checked_capture["data"] != data or checked_capture["line"] != capture["line"]:
                    raise ValueError("Context differs from the verified sealed capture")
            except (OSError, ValueError, KeyError) as error:
                issues.append("invalid-capture: " + str(error))
            if self.item.sha256 != data["map"]["sha256"]: issues.append("map-hash-mismatch")
            if self.binary_item.sha256 != data["output"]["sha256"]: issues.append("binary-hash-mismatch")
            if metadata["link_cwd"] != data["logical_cwd"]: issues.append("cwd-mismatch")
            if build.environment_id != data["source_environment_id"]: issues.append("environment-mismatch")
            if not data["inputs_unchanged"]: issues.append("link-inputs-changed")
            if metadata["command"] != data["command"]: issues.append("command-mismatch")
            if metadata.get("context_errors"): issues.append("incomplete-link-context")
            expected = data["command"]["output_arguments"][-1]
            if len(outputs) != 1 or posixpath.normpath(paths.logical(outputs[0]["path"])) != posixpath.normpath(paths.logical(expected)):
                issues.append("map-output-identity-mismatch")
            if self.capture_item.status != Status.OK: issues.append("capture-source-unavailable")
            if self.capture_item.path.root_id != capture["root_id"] or self.capture_item.path.relative_path != "ledger.jsonl":
                issues.append("capture-evidence-is-not-the-recorded-ledger")
            if not issues:
                # Workflow validated this sealed capture against runner commands,
                # logs, response snapshots and output Artifact hashes.
                capture_input(context, self.capture_item, self.local_environment_id)
                binding_evidence.append(evidence("capture-proof", self.capture_item,
                                                 SourceLocator(line_start=capture["line"], line_end=capture["line"]), "sealed-link-execution"))
                binding.update({"status": "verified-capture", "reason": "Both hashes and map OUTPUT agree with the sealed recorded GNU ld execution",
                                "capture_command_id": data["command_id"], "capture_input_sha256": self.capture_item.sha256})
            else:
                binding["reason"] = ", ".join(issues)
        if binding["status"] != "verified-capture":
            problem("map-output-binding-unverified", binding["reason"], details=binding)
        claim("binding", "link:map-output-binding", binding, binding_evidence,
              status=AssertionStatus.RESOLVED if binding["status"] == "verified-capture" else AssertionStatus.UNVERIFIED)
        if binding["status"] == "verified-capture":
            records.append(Relationship(identifier("relationship", "map-output"), map_id, binding["binary_artifact_id"],
                                        "link-map-output", tuple(binding_evidence), build.id, AssertionStatus.RESOLVED))
        counts.update({"artifacts": len(nodes) + 1 + int(binding["binary_artifact_id"] is not None),
                       "response_files": response_count, "verified_output_binding": int(binding["status"] == "verified-capture"),
                       "unresolved_file_references": sum(path_problems.values())})
        state = Status.PARTIAL if diagnostics else Status.OK
        self.report = {"status": state.value, "map_artifact_id": map_id, "map_sha256": self.item.sha256,
                       "counts": dict(counts), "binding": binding, "selected_members": selected,
                       "link_cwd": metadata["link_cwd"], "source_environment_id": build.environment_id,
                       "sections": list(parsed.sections), "diagnostic_codes": dict(Counter(d.code for d in diagnostics))}
        return AnalysisResult(state, tuple(records), tuple(diagnostics),
                              (Coverage(identifier("coverage", "map"), "gnu-ld-map", state, build.id, dict(counts),
                                        ("LOAD, archive extraction and section retention are different facts.",
                                         "First Cross Reference file is preserved as first-listed, not an unconditional definition.",
                                         "Output binding requires a matching sealed capture, not filename similarity.")),))
