from collections import Counter


def summarize(occurrences, usages, nodes, proofs, excluded, issues):
    categories = Counter(u["category"] for u in usages)
    versions = Counter(next(p["value"] for p in node["properties"] if p["name"] == "sbom_builder:version_status")
                       for node in nodes)
    reasons = Counter(r["reason"] for r in excluded if r["kind"] == "occurrence")
    edge_reasons = Counter(r["reason"] for r in excluded if r["kind"] == "relationship")
    roles = Counter(role for node in nodes for prop in node["properties"]
                    if prop["name"] == "sbom_builder:usage_category" for role in prop["value"].split(","))
    missing = ["delivery-boundary", "complete-dependency-graph", "verified-physical-build"]
    for category in ("build-input", "build-dependency", "artifact-discovered", "static-contribution", "dynamic-requirement"):
        if not categories[category]:
            missing.append(category)
    if not nodes:
        missing.append("exportable-software")
    counts = dict(occurrences=len(occurrences), usages=len(usages), documents=int(bool(nodes)),
                  components=len(nodes), excluded_occurrences=sum(reasons.values()),
                  included_occurrences=len(occurrences)-sum(reasons.values()),
                  confirmed_versions=versions["resolved"], declared_versions=versions["declared"],
                  observed_versions=versions["observed"], missing_versions=versions["unverified"],
                  source_edges=categories["declared-dependency"], excluded_edges=sum(edge_reasons.values()),
                  dependencies=sum(p["relation"] == "dependsOn" for p in proofs),
                  provides=sum(p["relation"] == "provides" for p in proofs),
                  duplicate_edges=sum(len(p["sources"]) - 1 for p in proofs),
                  unresolved=sum(i["outcome"] == "unresolved" for i in issues),
                  conflicts=sum(i["outcome"] == "conflict" for i in issues),
                  dynamic_requirements=categories["dynamic-requirement"],
                  static_contributions=categories["static-contribution"])
    return {"status": "partial", "product_presence": "unknown", "counts": counts, "exported_roles": dict(roles), "usage_categories": dict(categories),
            "excluded_by_reason": dict(reasons), "excluded_edges_by_reason": dict(edge_reasons), "missing": missing}
