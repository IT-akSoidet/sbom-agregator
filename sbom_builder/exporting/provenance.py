"""References resolve inside the embedded, hash-pinned resolver run."""
from .reader import digest


def component_proof(node, release, members, decision):
    return {"kind": "component", "bom_ref": node["bom-ref"], "component_sha256": digest(node),
            "resolver_component_id": release["id"], "identity_id": release["identity_id"],
            "rule": "identified-context-use", "explanation": "The release has a supported identity and local build evidence.",
            "decision": {key: decision[key] for key in ("id", "outcome", "rule", "explanation")},
            "sources": [{"occurrence_id": o["id"], "source_run_id": o["source_run_id"],
                         "source_record_id": o["source_record_id"], "role": role, "reference": o["reference"],
                         "usage_id": u["id"], "usage_rule": u["details"]["rule"],
                         "usage_explanation": u["details"]["explanation"],
                         "claims": o["claims"]} for o, u, role in members]}


def usage_index(rows):
    # Every occurrence and event, including unresolved runtime requirements, has a
    # stable one-based pointer into the sealed projection. Avoid copying big batches.
    return [{"line": n, "id": u["id"], "category": u["category"], "occurrence_id": u["occurrence_id"],
             "component_id": u["component_id"], "status": u["status"], "rule": u["details"]["rule"],
             "explanation": u["details"]["explanation"], "record_sha256": digest(u)}
            for n, u in rows]
