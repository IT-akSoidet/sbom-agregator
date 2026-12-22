"""Views of one validated project inventory. Never infer identity from a name."""
import csv
import json
from collections import Counter, defaultdict

from .artifacts.workflow import digest
from .exporting.components import properties
from .importing.schema import errors
from .link.driver import digest as file_hash


def index(doc):
    nodes = [doc["metadata"]["component"], *doc["components"]]
    by_ref = {n["bom-ref"]: n for n in nodes}
    graph = {d["ref"]: set(d.get("dependsOn", [])) for d in doc["dependencies"]}
    if len(nodes) != len(by_ref) or len(graph) != len(doc["dependencies"]):
        raise ValueError("Duplicate component or dependency reference")
    refs = set(graph)
    for d in doc["dependencies"]:
        refs.update(graph[d["ref"]])
        refs.update(d.get("provides", []))
    for c in doc["compositions"]:
        for key in ("assemblies", "dependencies"):
            refs.update(c.get(key, []))
    if refs - by_ref.keys() or graph.keys() != by_ref.keys():
        raise ValueError("Dangling or missing graph reference")
    return by_ref, graph


def reachable(graph, start):
    seen = {start}
    todo = [start]
    while todo:
        for target in graph[todo.pop()] - seen:
            seen.add(target)
            todo.append(target)
    return seen - {start}


def project_graph(doc):
    nodes, edges = index(doc)
    files = {n["name"]: r for r, n in nodes.items() if n["type"] == "file"}
    software = nodes.keys() - set(files.values())
    owners = defaultdict(set)
    review = []
    for row in doc["dependencies"]:
        for f in row.get("provides", []):
            if f not in software and row["ref"] in software:
                owners[f].add(row["ref"])
            else:
                raise ValueError("Invalid project provider")
    for f in files.values():
        attrs = {p["name"]: p["value"] for p in nodes[f].get("properties", [])}
        if attrs.get("sbom_builder:package_owner") == "ambiguous" or len(owners[f]) > 1:
            review.append(dict(file=f, reason="ambiguous-owner", candidates=sorted(owners[f])))
        if attrs.get("sbom_builder:kind") == "symlink":
            target = files.get(attrs.get("sbom_builder:resolved"))
            if target:
                edges[f].add(target)
            else:
                review.append(dict(file=f, reason="unresolved-link"))

    blocked = {item["file"] for item in review if item["reason"] == "ambiguous-owner"}
    # A catalog binds selected delivery ELF to upstream software. The package
    # also lists these files for inventory, which is not a second software use.
    selected = defaultdict(set)
    for r in software:
        if any(p == {"name": "sbom_builder:scope", "value": "upstream-project"}
               for p in nodes[r].get("properties", [])):
            for f in edges[r] - software:
                selected[f].add(r)
    for f, projects in selected.items():
        candidates = projects | owners[f]
        if len(candidates) > 1:
            blocked.add(f)
            review.append(dict(file=f, reason="ambiguous-binding", candidates=sorted(candidates)))
    result = {r: set() for r in software}
    bindings = defaultdict(set)
    for f, packages in owners.items():
        if f not in blocked:
            for package in packages:
                edges[package].add(f)
    for src in sorted(software):
        todo = list(edges[src])
        seen = set()
        while todo:
            ref = todo.pop()
            if ref in seen or ref == src:
                continue
            seen.add(ref)
            if ref in software:
                result[src].add(ref)
                continue
            if ref in blocked:
                continue
            boundary = owners[ref] or selected[ref]
            if boundary and src not in boundary:
                result[src].update(boundary)
                continue
            bindings[ref].add(src)
            # file -> provider is ownership. Continue from the provider
            # through every ELF it owns, including internal cycles.
            todo.extend(edges[ref] - owners[ref])
    compact = dict(doc, components=[n for n in doc["components"] if n["type"] != "file"],
                   dependencies=[dict(ref=r, dependsOn=sorted(result[r])) for r in sorted(result)],
                   compositions=[dict(c, dependencies=sorted(software),
                                      assemblies=sorted(set(c["assemblies"]) & software))
                                 for c in doc["compositions"]])
    props = [p for p in doc["metadata"]["properties"] if p["name"] != "sbom_builder:profile"]
    compact["metadata"] = dict(doc["metadata"], properties=props + properties(
        profile="sca", inventory_sha256=digest(doc)))
    index(compact)
    problems = errors(compact, "bom-" + doc["specVersion"] + ".schema.json")
    if problems:
        raise ValueError(str(problems[0]))
    return compact, bindings, review


def write_profile(folder, profile, source, doc, quality, manifest, delivery,
                  bindings, review, evidence, conflicts):
    original, edges = index(source)
    nodes, graph = index(doc)
    root = doc["metadata"]["component"]["bom-ref"]
    direct = graph[root]
    reached = reachable(graph, root)
    excluded = sorted(original.keys() - nodes.keys())
    software = {r: n for r, n in nodes.items() if n["type"] != "file"}
    hashes = {p.name: file_hash(p) for p in sorted(evidence.glob("*.json"))}
    paths = defaultdict(set)
    origins = defaultdict(set)
    for r, n in original.items():
        if n["type"] != "file":
            continue
        path = n["name"]
        paths[r].add(path)
        if path in delivery:
            for target in reachable(edges, r) | {r}:
                origins[target].add(path)
        for target in edges[r] | bindings.get(r, set()):
            paths[target].add(path)
    paths[root].update(p for p, row in delivery.items() if row["kind"] != "directory")
    mapping = folder / "mapping.csv"
    with mapping.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["source_ref", "new_ref", "name", "version", "reason",
                         "context_refs", "delivery_paths", "files_sha256", "evidence_sha256", "inventory_sha256"])
        for r, n in sorted(original.items()):
            context = sorted(bindings.get(r, []))
            reason = "preserved" if r in nodes else "file-without-independent-identity"
            files = {p: manifest["files"][p].get("sha256") for p in sorted(paths[r])}
            writer.writerow([r, r if r in nodes else "", n["name"], n.get("version", ""),
                             reason, json.dumps(context), json.dumps(sorted(origins[r] | (paths[r] & delivery.keys()))),
                             json.dumps(files), json.dumps(hashes),
                             quality["bom_sha256"]])
    return dict(quality, profile=profile, components=len(doc["components"]),
                types=Counter(n["type"] for n in doc["components"]),
                included_refs=sorted(nodes), excluded_refs=excluded,
                depends_on=sum(map(len, graph.values())),
                provides=sum(len(d.get("provides", [])) for d in doc["dependencies"]),
                direct_refs=sorted(direct), transitive_refs=sorted(reached - direct),
                unreachable_refs=sorted(nodes.keys() - reached - {root}),
                missing_identifiers=sorted(r for r, n in software.items()
                                           if not n.get("purl") and not n.get("cpe")),
                unknown_version_refs=sorted(r for r, n in software.items() if not n.get("version")),
                source_limitations=dict(conflicts=conflicts, review=review,
                                        missing_requirements=quality["missing_requirements"]),
                broken_refs=[], export_errors=[], schema_valid=True,
                mapping_sha256=file_hash(mapping), inventory_sha256=quality["bom_sha256"],
                bom_sha256=digest(doc))
