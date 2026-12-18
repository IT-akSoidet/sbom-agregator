"""Semantic identity, projection-reference and context checks (no graph repair)."""
from __future__ import annotations


def validate_resolution(result, occurrences, *, build_contexts=None):
    def index(rows, name):
        ids = [r["id"] if isinstance(r, dict) else r.id for r in rows]
        if len(set(ids)) != len(ids):
            raise ValueError("Duplicate resolver " + name + " ID")
        return set(ids)
    source_ids = index(occurrences, "occurrence")
    components = index(result["components"], "component")
    families = index(result["identities"], "coordinate-identity")
    upstreams = index(result["upstreams"], "upstream")
    identity_kinds = {r["id"]: r["identity_kind"] for r in result["identities"]}
    if not upstreams.issubset(families) or any(identity_kinds[i] != "upstream-coordinate" for i in upstreams):
        raise ValueError("An upstream identity must be an upstream coordinate, not a distro package")
    decisions = index(result["decisions"], "decision")
    conflicts = index(result["conflicts"], "conflict")
    usages = index(result["usages"], "usage")
    covered = set()
    for row in result["components"]:
        if row.upstream_id is not None and row.upstream_id not in upstreams:
            raise ValueError("Unresolved upstream identity reference")
        if row.identity_id is not None and row.identity_id not in families:
            raise ValueError("Unresolved coordinate family reference")
        if row.upstream_id is not None and row.upstream_id != row.identity_id:
            raise ValueError("Upstream and coordinate family references disagree")
        if row.decision_id not in decisions or set(row.conflict_ids) - conflicts:
            raise ValueError("Unresolved component decision/conflict reference")
        if set(row.occurrence_ids) - source_ids or covered.intersection(row.occurrence_ids):
            raise ValueError("A source occurrence is missing or assigned to multiple releases")
        covered.update(row.occurrence_ids)
        if row.product_presence != "unknown":
            raise ValueError("Resolver cannot establish product delivery")
    if covered != source_ids:
        raise ValueError("Unassigned source occurrences")
    for row in result["decisions"]:
        if set(row.subjects) - source_ids or not row.references or not row.explanation:
            raise ValueError("Resolution decision has invalid subjects/provenance/explanation")
    for row in result["usages"]:
        if row.occurrence_id is not None and row.occurrence_id not in source_ids:
            raise ValueError("Usage references an unknown occurrence")
        if row.component_id is not None and row.component_id not in components:
            raise ValueError("Usage references an unknown component")
        if row.build_context_id is not None and build_contexts is not None and row.build_context_id not in build_contexts:
            raise ValueError("Usage references an unknown BuildContext")
        if row.build_context_id is not None and isinstance(build_contexts, dict) and row.environment_id != build_contexts[row.build_context_id].environment_id:
            raise ValueError("Usage and BuildContext have different environments")
        if row.shipped != "unknown":
            raise ValueError("Resolver cannot promote a requirement to a shipped library")
    return {"components": len(components), "upstreams": len(upstreams), "decisions": len(decisions), "usages": len(usages),
            "occurrences": len(covered)}
