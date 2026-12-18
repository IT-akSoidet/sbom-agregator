"""Schema validation plus stricter, exporter-specific semantic invariants."""
from pathlib import Path
import re
from ..importing.schema import errors, schema_digests
from ..ledger import read_json
from ..validation import _validate
from . import SPEC
from .components import SENTINELS, checked_purl
from .reader import digest


def validate_report(report):
    _validate(report, read_json(Path(__file__).parent / "schemas/export-report.schema.json"))


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def validate_bom(bom, provenance, identity):
    problems = errors(bom, "bom-1.7.schema.json")
    if problems:
        raise ValueError(f"CycloneDX 1.7 schema: {problems[0]}")
    require(bom["specVersion"] == SPEC and bom["metadata"]["lifecycles"] == [{"phase": "build"}],
            "Unexpected specification or lifecycle")
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    require(all(props.get("sbom_builder:" + k) == v for k, v in identity.items())
            and props.get("sbom_builder:product_presence") == "unknown"
            and props.get("sbom_builder:coverage") == "partial", "Incorrect context or completeness")
    nodes = list(bom["components"])
    if "component" in bom["metadata"]:
        nodes.append(bom["metadata"]["component"])
    refs = {node.get("bom-ref") for node in nodes}
    require(refs and None not in refs and len(refs) == len(nodes), "Duplicate or missing bom-ref")
    require(bom.get("compositions") == [{"aggregate": "incomplete", "assemblies": sorted(refs),
                                        "dependencies": sorted(refs)}], "Incomplete composition references")
    components, edges = {}, set()
    for proof in provenance:
        require(all(proof.get(k) == v for k, v in identity.items()) and proof.get("sources")
                and proof.get("rule") and proof.get("explanation"), "Incomplete provenance")
        if proof["kind"] == "component":
            key = proof["bom_ref"]
            require(key not in components and proof["decision"]["rule"] and proof["decision"]["explanation"],
                    "Duplicate or unexplained component proof")
            components[key] = proof
        else:
            key = proof["from"], proof["relation"], proof["to"]
            require(proof["kind"] == "edge" and key not in edges, "Duplicate edge proof")
            edges.add(key)
        for source in proof["sources"]:
            refs_to_check = [source["reference"]] if proof["kind"] == "edge" else [c["reference"] for c in source["claims"]]
            for ref in refs_to_check:
                if "profile" in ref:
                    require(re.fullmatch("[0-9a-f]{64}", ref["input_sha256"]) and
                            (ref.get("csv_rows") or ref.get("locator") is not None), "Missing supplement proof")
                else:
                    require(ref.get("source_run_id") and ref.get("ledger_line") and ref.get("original_evidence")
                            and all(e.get("locator") and re.fullmatch("[0-9a-f]{64}", e["input_sha256"])
                                    for e in ref["original_evidence"]), "Missing original evidence")
    require(components.keys() == refs, "Incomplete provenance for components")
    for node in nodes:
        proof = components[node["bom-ref"]]
        expected = "sbom-builder:" + digest([identity["project"], identity["build_context_id"], proof["resolver_component_id"]])
        require(node["bom-ref"] == expected and proof["component_sha256"] == digest(node), "Component differs from provenance")
        if "version" in node:
            require(node["version"].strip().casefold() not in SENTINELS, "Invalid version")
        if "purl" in node:
            p = checked_purl(node["purl"])
            require(p.canonical == node["purl"] and (not p.version or p.version == node.get("version")),
                    "PURL version or canonical spelling mismatch")
    actual, subjects = set(), set()
    for row in bom.get("dependencies", []):
        a = row["ref"]
        require(a in refs and a not in subjects and (row.get("dependsOn") or row.get("provides")), "Bad graph source")
        subjects.add(a)
        for kind in ("dependsOn", "provides"):
            for b in row.get(kind, []):
                require(b in refs and a != b, "Bad graph endpoint")
                actual.add((a, kind, b))
    require(actual == edges, "Incomplete provenance for graph")
    return {"status": "ok", "schema": bom["$schema"], "schema_sha256": schema_digests()["bom-1.7.schema.json"],
            "bom_sha256_canonical": digest(bom), "components_checked": len(nodes), "edges_checked": len(actual),
            "semantic_checks": ["context", "scope-of-document", "identity", "versions", "purl", "graph", "provenance"]}


def reconcile_sources(view, ctx, output):
    """Independently account for the original occurrences and typed edge endpoints."""
    local = {o["id"]: o for _, o in view.scoped[ctx]["occurrences"]}
    usages = {u["id"]: u for _, u in view.scoped[ctx]["usages"]}
    original = {key for key, u in usages.items() if u["category"] == "declared-dependency"}
    seen, seen_edges = {}, set()
    nodes = {}
    if "bom.json" in output:
        bom = output["bom.json"]
        nodes = {n["bom-ref"]: n for n in bom["components"]}
        if "component" in bom["metadata"]:
            root = bom["metadata"]["component"]
            nodes[root["bom-ref"]] = root
    for proof in output["provenance.jsonl"]:
        if proof["kind"] != "component":
            continue
        node = nodes[proof["bom_ref"]]
        release = view.data["components"][proof["resolver_component_id"]]
        require(proof["decision"]["id"] == release["decision_id"] and
                proof["identity_id"] == release["identity_id"] and not release["conflict_ids"],
                "Untraceable resolver decision")
        if "version" in node:
            require(node["version"] == release["version"] and release["version_kind"] not in
                    {"constraint", "abi-api", "unknown", "build-context", "distro-source"}, "Invalid release version")
        for src in proof["sources"]:
            oid = src["occurrence_id"]
            o = local[oid]
            use = usages[src["usage_id"]]
            require(oid not in seen and oid in release["occurrence_ids"] and use["component_id"] == release["id"]
                    and use["occurrence_id"] == oid and o["claims"] == src["claims"] and src["reference"] == o["reference"]
                    and o["source_run_id"] == src["source_run_id"] and o["name"] == node["name"],
                    "Source occurrence, usage, name or claims mismatch")
            seen[oid] = proof["bom_ref"]
    for proof in output["provenance.jsonl"]:
        if proof["kind"] != "edge":
            continue
        for source in proof["sources"]:
            uid = source["usage_id"]
            usage = usages[uid]
            edge = usage["details"]["edge"]
            require(uid not in seen_edges and usage["reference"] == source["reference"] and
                    edge["kind"] == "cdx:" + proof["relation"] and edge == source["edge"] and
                    seen[edge["subject"]] == proof["from"] and seen[edge["object"]] == proof["to"],
                    "Edge disagrees with source")
            seen_edges.add(uid)
    omitted = [r["occurrence_id"] for r in output["excluded.jsonl"] if r["kind"] == "occurrence"]
    skipped = [r["usage_id"] for r in output["excluded.jsonl"] if r["kind"] == "relationship"]
    require(set(omitted) | seen.keys() == local.keys() and len(omitted) + len(seen) == len(local),
            "Occurrence partition is incomplete")
    require(set(skipped) | seen_edges == original and len(skipped) + len(seen_edges) == len(original),
            "Relationship partition is incomplete")
