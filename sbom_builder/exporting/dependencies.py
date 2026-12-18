"""Project typed relationships by occurrence, not by global release membership."""
from collections import defaultdict


def graph(usages, endpoints, occurrences, decisions):
    proofs = defaultdict(list)
    skipped = []
    for u in usages:
        if u["category"] != "declared-dependency":
            continue
        d = u["details"]
        edge = d["edge"]
        a, b = edge["subject"], edge["object"]
        kind = {"cdx:dependsOn": "dependsOn", "cdx:provides": "provides"}.get(edge["kind"])
        reason = None
        if not kind or u["status"] not in {"declared", "observed", "resolved"}:
            reason = "unverified-edge"
        elif not (a in endpoints and b in endpoints):
            reason = "endpoint-not-exported"
        elif (occurrences[a]["source_run_id"] != occurrences[b]["source_run_id"]
              or occurrences[a]["source_run_id"] != u["reference"].get("source_run_id")
              or d["subject_component"] != endpoints[a][1] or d["object_component"] != endpoints[b][1]):
            reason = "endpoint-origin-mismatch"
        elif endpoints[a][0] == endpoints[b][0]:
            reason = "self-reference-after-projection"
        elif not u["reference"].get("original_evidence"):
            reason = "missing-edge-evidence"
        if reason:
            skipped.append({"kind": "relationship", "usage_id": u["id"], "reason": reason, "edge": edge})
            continue
        key = (endpoints[a][0], kind, endpoints[b][0])
        proofs[key].append({"usage_id": u["id"], "status": u["status"], "edge": edge,
                            "rule": d["rule"], "explanation": d["explanation"], "reference": u["reference"],
                            "endpoint_decision_ids": [decisions[a], decisions[b]]})
    adjacency = defaultdict(lambda: defaultdict(list))
    provenance = []
    for (a, kind, b), evidence in sorted(proofs.items()):
        adjacency[a][kind].append(b)
        provenance.append({"kind": "edge", "from": a, "relation": kind, "to": b,
                           "rule": "same-context-typed-source-edge",
                           "explanation": "Both source occurrences were admitted and retain a direct declared relationship.",
                           "sources": evidence})
    return [{"ref": a, **fields} for a, fields in sorted(adjacency.items())], provenance, skipped
