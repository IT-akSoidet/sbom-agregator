"""A pure projection of one BuildContext, independent of the export clock."""
from collections import defaultdict

from . import POLICY, SPEC
from .components import component, properties
from .coverage import summarize
from .dependencies import graph
from .policy import REASONS, admission, classify
from .provenance import component_proof, usage_index
from .validation import validate_bom


def project_context(view, ctx):
    build = view.contexts[ctx]
    rows = view.scoped[ctx]
    occurrences = {o["id"]: o for _, o in rows["occurrences"]}
    usages = [u for _, u in rows["usages"]]
    primary = {u["occurrence_id"]: u for u in usages if u["details"]["rule"] == "independent-source-usage"}
    if set(primary) != occurrences.keys():
        raise ValueError("Incomplete context usage projection")
    policy = classify(view, ctx, occurrences.values(), usages)
    profile = view.profiles.get(ctx, {})
    groups = defaultdict(list)
    exclusions, proofs, nodes = [], [], []
    endpoints, decision_ids = {}, {}
    root = None

    def reject(oid, reason):
        exclusions.append({"kind": "occurrence", "occurrence_id": oid, "name": occurrences[oid]["name"],
                           "resolver_component_id": primary[oid]["component_id"], "reason": reason,
                           "decision_id": decision_ids[oid]})

    for oid, o in occurrences.items():
        usage = primary[oid]
        release = view.data["components"][usage["component_id"]]
        decision_ids[oid] = release["decision_id"]
        role, reason = admission(o, usage, release, policy, profile, view.blocked)
        if reason:
            reject(oid, reason)
        else:
            groups[release["id"]].append((o, usage, role))
    for rid, members in sorted(groups.items()):
        release = view.data["components"][rid]
        decision = view.data["decisions"][release["decision_id"]]
        try:
            node = component(view, ctx, release, members)
        except ValueError as exc:
            for o, _, _ in members:
                reject(o["id"], str(exc))
            continue
        if members[0][2] == "project-root":
            root = node
        else:
            nodes.append(node)
        proofs.append(component_proof(node, release, members, decision))
        for o, _, _ in members:
            endpoints[o["id"]] = node["bom-ref"], rid
    edges, edge_proofs, skipped = graph(usages, endpoints, occurrences, decision_ids)
    exclusions.extend(skipped)
    proofs.extend(edge_proofs)
    identity = dict(project=view.project, build_context_id=ctx, environment_id=build["environment_id"],
                    resolver_run_id=view.run_id)
    for proof in proofs:
        proof.update(identity)
    issues = view.issues[ctx]
    all_nodes = nodes + ([root] if root else [])
    coverage = summarize(occurrences, usages, all_nodes, edge_proofs, exclusions, issues)
    diagnostics = [e for _, e in rows["events"] if e["kind"] in {"source-diagnostic", "source-coverage"}]
    diagnostics.append({"code": policy, "message": REASONS[policy], "lifecycle": view.lifecycle.get(ctx)})
    summary = {**identity, "label": build["label"], "policy": policy, "status": "partial" if all_nodes else "skipped",
               "root": root and root["bom-ref"], "counts": coverage["counts"]}
    output = {"summary.json": summary, "coverage.json": coverage, "excluded.jsonl": exclusions,
              "unresolved.jsonl": issues, "provenance.jsonl": proofs, "diagnostics.jsonl": diagnostics,
              "usages.jsonl": usage_index(rows["usages"])}
    if not all_nodes:
        diagnostics.append({"code": "no-exportable-components", "message": "No identified software with admissible build evidence."})
        output["validation.json"] = {"status": "skipped", "reason": "no-exportable-components"}
        return output
    if not root:
        diagnostics.append({"code": "root-omitted", "message": "No independently attributed project root. No synthetic root edges."})
    metadata = {"lifecycles": [{"phase": "build"}],
                "properties": properties(**identity, coverage="partial", policy=POLICY,
                                         document_kind="build", product_presence="unknown",
                                         physical_build_configuration="unverified")}
    if root:
        metadata["component"] = root
    refs = sorted(n["bom-ref"] for n in all_nodes)
    bom = {"$schema": "https://cyclonedx.org/schema/bom-1.7.schema.json", "bomFormat": "CycloneDX",
           "specVersion": SPEC, "version": 1, "metadata": metadata, "components": nodes,
           "compositions": [{"aggregate": "incomplete", "assemblies": refs, "dependencies": refs}]}
    if edges:
        bom["dependencies"] = edges
    output["validation.json"] = validate_bom(bom, proofs, identity)
    output["bom.json"] = bom
    return output
