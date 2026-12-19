"""Compose module documents and a product graph without crossing build boundaries."""
from __future__ import annotations

from collections import defaultdict, Counter
from copy import deepcopy
from dataclasses import replace
from pathlib import Path
import re
import tempfile

from ..artifacts.inventory import scan
from ..artifacts.relationships import libtool_paths, packages, resolve_files
from ..artifacts.static import archive_inventory, binding, check_inputs
from ..artifacts.workflow import project, validate
from ..importing.schema import errors
from ..ledger import canonical_bytes, read_json
from ..paths import sha256_file
from ..resolver.coordinates import parse_purl, SENTINELS, version_kind
from ..resolver.storage import read_jsonl
from .components import properties
from .reader import digest, inventory
from .reconcile import verify_export
from .validation import require

SAFE_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}")


def partition(groups):
    """Only equally scoped, fully identified analyzer records can share a release."""
    result, variants, seen = [], defaultdict(lambda: defaultdict(list)), set()
    for group in groups:
        version = group["version"]
        coord = group["coordinate"] or {}
        purl = parse_purl(coord["canonical"]) if coord.get("kind") == "purl" else None
        known = bool(version and version_kind(version) not in {"unknown","constraint"}
                     and version.strip().casefold() not in {"master","head","main","dev","trunk"})
        exact = (known and purl and purl.merge_eligible and purl.version == version
                 and not group["conflicts"] and group["domain"] == "software")
        scopes = defaultdict(list)
        for source in group["sources"]:
            oid = source["occurrence"]
            require(oid not in seen, "Duplicate analyzer occurrence")
            seen.add(oid)
            key = source["context"] if exact and source.get("context") else oid
            scopes[key].append(source)
        for scope, members in scopes.items():
            item = {"id":digest([group["resolver_component"],scope]),"resolver_component":group["resolver_component"],
                    "decision":group["decision"],"names":group["names"],"sources":members,
                    "version":version if known else None,"original_version":version,
                    "coordinate":coord,"conflicts":group["conflicts"],"domain":group["domain"],
                    "rule":"exact-coordinate-same-context" if exact else "separate-evidence"}
            result.append(item)
            if purl and known:
                family = replace(purl,version=None).canonical
                variants[family][version].append(item["id"])
    conflicts = [{"coordinate":key,"alternatives":dict(values),"status":"different-declarations"}
                 for key,values in sorted(variants.items()) if len(values)>1]
    return result, conflicts


def included(path, rules):
    return any(path.startswith(r) if r.endswith("/") else path == r for r in rules)


def bind_archive_matches(proofs, matches):
    """Connect unique full-function matches even when local symbols lack API prefixes."""
    by_input = {(m["target"], m["elf_sha256"], m["archive_sha256"]): m for m in matches}
    for proof in proofs:
        key = (proof["target"], proof["elf_sha256"], proof.get("archive_sha256"))
        match = by_input.get(key)
        if match and proof["status"] in {"insufficient", "object-bytes"}:
            # This establishes common bytes, not retention by a particular link command.
            proof["archive_match_id"] = match["id"]
            proof["prefix_status"] = proof["status"]
            proof["status"] = "object-bytes"


def source_module(base, name, spec, replay):
    run = (base/spec["export"]).resolve(strict=True)
    require(sha256_file(run/"export-report.json")==spec["report_sha256"],"Export report pin mismatch")
    report = read_json(run/"export-report.json")
    require(report["accepted"]["project"]==name and report["run_id"]==run.name,"Wrong module export")
    if replay:
        require(verify_export(run)["ok"],"Export replay failed")
    else:
        require(digest(inventory(run/"resolver"))==report["accepted"]["tree_sha256"],"Changed Resolver")
    contexts = [r for r in report["contexts"] if r["environment_id"]==spec["environment"]
                and r["policy"]=="resolver-post-build"]
    require(len(contexts)==1,"Select one post-build context per module")
    ctx = contexts[0]["build_context_id"]
    def pinned(relative):
        p = run/relative
        require(p.resolve(strict=True).is_relative_to(run) and not p.is_symlink()
                and sha256_file(p)==report["files"][relative], "Changed export file: "+relative)
        return p
    manifest = read_json(pinned(f"contexts/{ctx}/manifest.json"))
    validate(read_json(pinned(f"contexts/{ctx}/bom.json")),manifest)
    require(manifest["resolver"]["context"]==ctx and manifest["resolver"]["project"]==name,
            "Wrong export manifest")
    groups, conflicts = partition(read_jsonl(pinned("inventory-groups.jsonl")))
    rules = spec.get("include",["/"])
    require(isinstance(rules,list) and all(isinstance(p,str) and p.startswith("/") for p in rules),
            "Use exact virtual paths or folder prefixes ending in /")
    files = {path:row for path,row in manifest["files"].items() if included(path,rules)}
    require(files and all(any(included(path,[rule]) for path in files) for rule in rules),
            "Empty module selection or unmatched selector")
    root = (base/spec["root"]).resolve(strict=True)
    captured = {o["path"]["relative_path"]:o["sha256"]
                for o in read_jsonl(run/"resolver/raw/occurrences.jsonl")
                if o["domain"]=="artifact" and o["build_context_id"]==ctx and o.get("sha256")}
    for path, row in files.items():
        local = root/path.lstrip("/")
        require(local.resolve(strict=True).is_relative_to(root),"Path outside build")
        if row["kind"]=="symlink":
            require(local.is_symlink() and str(local.readlink())==row["target"] and row["resolved"] in files,
                    "Changed or out-of-scope symlink: "+path)
        else:
            require(not local.is_symlink() and sha256_file(local)==row["sha256"]==captured.get(path[1:]),
                    "Changed module file: "+path)
        if link := row.get("link"):
            command = (root/link["path"]).resolve(strict=True)
            require(command.is_relative_to(root) and sha256_file(command)==link["sha256"],"Changed link command")
    libtool_paths(root,files,spec.get("libtool_wrappers",{}))
    maps, external = {}, {}
    for path, info in spec.get("maps",{}).items():
        require(path in files and "sha256" in files[path],"Unknown map output")
        maps[path] = binding(base/info["capture"],base/info["map"],files[path]["sha256"])
        external[path] = [base/p for p in info.get("archives",[])]
    proofs = check_inputs(root,files,captured,maps,external)
    archives = archive_inventory(root,files,captured)
    for hit in archives["matches"]:
        hit["id"] = digest(hit)
        files[hit["target"]].setdefault("byte_matches",[]).append(hit["id"])
    bind_archive_matches(proofs, archives["matches"])
    for proof in proofs:
        for signal in files[proof["target"]].get("embedded",[]):
            if signal["name"]==proof["library"]:
                signal.setdefault("archive_checks",[]).append({"id":digest(proof),"status":proof["status"]})
    requirements = resolve_files(files,manifest["library_dirs"])
    for req in requirements:
        if req["relation"] == "DT_NEEDED":
            req["resolver_usage_id"] = files[req["source"]]["requirement_usages"][req["ordinal"]]
    require(not spec.get("version_file") or spec["version_file"] in files, "Missing version evidence path")
    return {"name":name,"context":ctx,"run":run.name,"report":spec["report_sha256"],"files":files,
            "excluded":sorted(manifest["files"].keys()-files.keys()),"groups":groups,"conflicts":conflicts,
            "requirements":requirements,"dirs":manifest["library_dirs"],
            "static":proofs,"archives":archives,"version_file":spec.get("version_file"),"source_errors":report["source_errors"]}


def target_tree(base, spec, modules):
    """Bind module files at their installed paths, only with exact content."""
    root = (base/spec["root"]).resolve(strict=True)
    require(root.is_dir() and root!=Path("/"),"Choose an unpacked target, never the host root")
    index = (base/spec["inventory"]).resolve(strict=True)
    require(sha256_file(index)==spec["inventory_sha256"],"Expected distribution manifest changed")
    expected = read_json(index)
    require(expected["release"]==spec["release"] and spec["release"].strip().casefold() not in SENTINELS,
            "Wrong release inventory")
    rows, db = scan(root)
    catalog = packages(rows,db)
    assigned, seen, gaps = defaultdict(set), set(), []
    for entry in expected["files"]:
        path = entry["path"]
        require(path.startswith("/") and path not in seen and not {"", ".", ".."}.intersection(path[1:].split("/")),"Invalid target path")
        seen.add(path)
        row = rows.get(path)
        if not row:
            gaps.append({"path":path,"issue":"missing"})
            continue
        kind = entry["kind"]
        require(kind in ("file","symlink","special","directory"),"Invalid file kind")
        if (row["kind"]!=kind or (kind=="file" and row["sha256"]!=entry.get("sha256"))
                or (kind=="symlink" and row["target"]!=entry.get("target"))):
            gaps.append({"path":path,"issue":"content-mismatch"})
            continue
        name = entry.get("module")
        if name is None:
            continue
        require(name in modules,"Unknown target module")
        if source := entry.get("source"):
            original = modules[name]["files"].get(source)
            if (not original or original["kind"]!="file" or kind!="file" or
                    row["sha256"] != original["sha256"]):
                gaps.append({"path":path,"issue":"build-mismatch"})
                continue
            for key in ("occurrence","resolver_component_id","decision_id","usage_id",
                        "source_run","embedded","self_version","link","byte_matches"):
                if key in original:
                    row[key] = original[key]
            row["build_path"] = source
        require(kind!="directory","Assign individual files to modules")
        assigned[name].add(path)
    gaps.extend({"path":path,"issue":"extra"} for path,r in rows.items()
                if path not in seen and r["kind"]!="directory")
    require(all(any(rows[p]["kind"]=="file" for p in assigned[n]) for n in modules),
            "Target inventory must identify at least one matched file for each module")
    req = resolve_files(rows,spec["library_dirs"])
    return rows, req, assigned, catalog, gaps


def closure(files, requirements, initial):
    todo, paths = list(initial), set()
    edges = defaultdict(set)
    for e in requirements:
        if e["target"]:
            edges[e["source"]].add(e["target"])
            for p in e["searched"]:
                if p in files and files[p]["kind"]=="symlink":
                    edges[e["source"]].add(p)
    while todo:
        path = todo.pop()
        if path in paths:
            continue
        paths.add(path)
        todo.extend(edges[path]-paths)
        if files[path].get("resolved") in files:
            todo.append(files[path]["resolved"])
    return paths


def values(node):
    return {p["name"].removeprefix("sbom_builder:"):p["value"] for p in node.get("properties",[])}


def root_node(boundary, name, version=None, **props):
    result = {"type":"application","name":name,"bom-ref":"sbom-builder:"+digest([boundary,name]),
              "properties":properties(**props)}
    if version:
        result["version"] = version
    return result


def document(root, nodes, deps, kind, scope):
    refs = {n["bom-ref"] for n in [root,*nodes]}
    require(len(refs)==len(nodes)+1,"Repeated component reference")
    graph = defaultdict(lambda:defaultdict(set))
    for edge in deps:
        source = edge["ref"]
        for relation in ("provides","dependsOn"):
            for target in edge.get(relation,[]):
                require(source in refs and target in refs and source!=target,"Invalid module graph")
                graph[source][relation].add(target)
    result = {"$schema":"https://cyclonedx.org/schema/bom-1.7.schema.json","bomFormat":"CycloneDX",
              "specVersion":"1.7","version":1,"metadata":{"component":root,"lifecycles":[{"phase":"post-build"}],
              "properties":properties(scope=scope,document_kind=kind,coverage="partial")},
              "components":sorted(nodes,key=lambda n:n["bom-ref"]),
              "dependencies":[{"ref":key,**{r:sorted(v) for r,v in graph[key].items()}} for key in sorted(graph)],
              "compositions":[{"aggregate":"incomplete","assemblies":[root["bom-ref"]],"dependencies":sorted(refs)}]}
    problems = errors(result,"bom-1.7.schema.json")
    require(not problems,"Invalid CycloneDX: "+str(problems[:1]))
    return result


def compose(profile, modules, target=None):
    """One graph for an installed tree. Preview builds stay in disjoint namespaces."""
    scope = "target-snapshot" if target else "build-preview"
    name = profile["name"]
    release = profile["target"]["release"] if target else None
    boundary = [scope,release,[(k,m["context"],m["report"]) for k,m in sorted(modules.items())],
                profile.get("target",{}).get("inventory_sha256")]
    root = root_node(boundary,name,release,product_presence="snapshot" if target else "unknown",scope=scope)
    all_nodes, all_edges, documents, traces = {}, [], {}, {}
    if target:
        rows, requirements, assigned, catalog, gaps = target
        shared = project(dict(profile=scope,files=rows,requirements=requirements,name=name,
                              library_dirs=profile["target"]["library_dirs"],packages=catalog))
        for node in shared["components"]:
            node["properties"].extend(properties(target_manifest=profile["target"]["inventory_sha256"]))
            all_nodes[node["bom-ref"]] = node
        all_edges.extend(shared["dependencies"])
    for key, module in modules.items():
        if target:
            paths = closure(rows,requirements,assigned[key])
            selected = {p:rows[p] for p in sorted(paths)}
            needed = [r for r in requirements if r["source"] in paths]
            base = shared
        else:
            selected, needed = module["files"],module["requirements"]
            base = project(dict(profile=scope,files=selected,requirements=needed,name=key,
                                context=module["context"],library_dirs=module["dirs"]))
        owned = assigned[key] if target else selected.keys()
        ids = {n["bom-ref"] for n in base["components"] if n["type"]=="file" and n["name"] in selected}
        # Retain shared providers, including package-to-file provides edges.
        for e in base["dependencies"]:
            if e["ref"] in ids:
                ids.update(e.get("dependsOn",[]))
            if ids.intersection(e.get("provides",[])):
                ids.add(e["ref"])
        nodes = [n for n in base["components"] if n["bom-ref"] in ids]
        edges = [{"ref":e["ref"],**{r:[v for v in e[r] if v in ids] for r in ("dependsOn","provides") if r in e}}
                 for e in base["dependencies"] if e["ref"] in ids]
        version_path = module["version_file"]
        source = next((r for p,r in selected.items() if (r.get("build_path") if target else p)==version_path
                       and version_path and p in owned),{})
        version = source.get("self_version",{}).get("version")
        mod = root_node([scope,release,module["context"],module["report"]],key,version,source_export=module["run"],build_context=module["context"],
                        version_evidence=version_path if version else None,source_report=module["report"])
        file_refs = {n["name"]:n["bom-ref"] for n in nodes if n["type"]=="file"}
        provided = sorted(file_refs[p] for p in owned if p in file_refs)
        edges.append({"ref":mod["bom-ref"],"provides":provided})
        all_nodes[mod["bom-ref"]] = mod
        all_edges.append({"ref":root["bom-ref"],"dependsOn":[mod["bom-ref"]]})
        evidence = defaultdict(list)
        for path,row in selected.items():
            for signal in row.get("embedded",[]):
                for record in signal.get("archive_checks",[]):
                    evidence[row["sha256"],signal["name"]].append(record)
        for n in nodes:
            if not target:
                n["properties"].extend(properties(module=key,build_context=module["context"],source_export=module["run"]))
            for record in evidence.get((values(n).get("binary_sha256"),n["name"]),[]):
                if not any(p["value"]==record["id"] for p in n["properties"]):
                    n["properties"].extend(properties(archive_evidence=record["id"],archive_status=record["status"]))
            all_nodes[n["bom-ref"]] = n
            traces.setdefault(n["bom-ref"],set()).add(key)
        documents[key] = document(mod,deepcopy(nodes),edges,"module",scope)
        all_edges.extend(edges)
    if target:
        unassigned = [ref for ref,node in all_nodes.items() if node["type"]=="file" and
                      not any(node["name"] in paths for paths in assigned.values())]
        all_edges.append({"ref":root["bom-ref"],"provides":unassigned})
        for ref,node in all_nodes.items():
            node["properties"].extend(properties(modules=",".join(sorted(traces.get(ref,[]))) or None))
    product = document(root,list(all_nodes.values()),all_edges,"product" if target else "product-preview",scope)
    return documents,product


def metrics(rows, requirements):
    needs = [r for r in requirements if r["relation"] == "DT_NEEDED"]
    return {
        "inventory": dict(Counter(r["kind"] for r in rows.values())),
        "elf": sum("elf" in r for r in rows.values()),
        "errors": [p for p,r in rows.items() if "analysis_error" in r],
        "needed": len(needs),
        "status": dict(Counter(r["status"] for r in needs)),
        "unresolved": sum(not r["target"] for r in needs),
        "missing_names": sorted({r["name"] for r in needs if not r["target"]}),
        "observed_versions": sum(bool(r.get("observed_version")) for r in needs),
        "package_versions": sum(bool(r.get("package_version")) for r in needs),
        "other_requirements": dict(Counter(r["status"] for r in requirements if r["relation"]!="DT_NEEDED")),
    }


def generate(base, profile, replay):
    specs = profile["modules"]
    name = profile["name"]
    require(isinstance(name, str) and name.strip(), "Expected a product name")
    require(isinstance(specs, dict) and specs and all(SAFE_ID.fullmatch(k) for k in specs),
            "Use non-empty modules with safe project identifiers")
    slug = name.lower() if SAFE_ID.fullmatch(name) else "product"
    modules = {k:source_module(base,k,specs[k],replay) for k in specs}
    target = target_tree(base,profile["target"],modules) if "target" in profile else None
    docs, product = compose(profile,modules,target)
    outputs = {f"modules/{k}.cdx.json":doc for k,doc in docs.items()}
    outputs[slug + (".cdx.json" if target else ".preview.cdx.json")] = product
    quality = {"scope":"target-snapshot" if target else "build-preview", "coverage":"incomplete",
               "components":len(product["components"]), "modules":{}, "distribution_gaps":None}
    provenance, requirements = {}, {}
    for key,m in modules.items():
        paths = closure(target[0],target[1],target[2][key]) if target else m["files"]
        rows = {p:target[0][p] for p in sorted(paths)} if target else m["files"]
        req = [e for e in target[1] if e["source"] in paths] if target else m["requirements"]
        requirements[key] = req
        provenance[key] = {k:m[k] for k in ("context","run","report","version_file","excluded","source_errors","dirs")}
        provenance[key]["files"] = rows
        quality["modules"][key] = {
            **metrics(rows,req), "declarations":len(m["groups"]),
            "occurrences":sum(len(g["sources"]) for g in m["groups"]),
            "version_alternatives":len(m["conflicts"]),
            "archive_byte_matches":len(m["archives"]["matches"]),
            "archive_checks":dict(Counter(p["status"] for p in m["static"])),
        }
    if target:
        quality["distribution_gaps"] = target[4]
        quality["target"] = metrics(target[0],target[1])
        outputs["target.json"] = {"files":target[0],"requirements":target[1],"packages":target[3]}
    outputs.update({"quality.json":quality, "requirements.json":requirements, "provenance.json":provenance,
                    "static.json":{k:[dict(id=digest(r),**r) for r in m["static"]] for k,m in modules.items()},
                    "archive-matches.json":{k:m["archives"] for k,m in modules.items()},
                    "claims.json":{k:m["groups"] for k,m in modules.items()},
                    "conflicts.json":{k:m["conflicts"] for k,m in modules.items()}})
    return outputs


def export_product(profile_path, output, verify=False):
    base = profile_path.resolve(strict=True).parent
    profile = read_json(profile_path)
    output = output.absolute()
    require(not output.exists() and not output.is_symlink(),"Choose a new output directory")
    try:
        protected = [base/s[k] for s in profile["modules"].values() for k in ("root","export")]
        if "target" in profile:
            protected.append(base/profile["target"]["root"])
        require(not any(output.resolve().is_relative_to(p.resolve()) for p in protected),
                "Output must be outside the input trees")
        outputs = generate(base,profile,verify)
        if verify:
            require(outputs==generate(base,profile,False),"Product replay mismatch")
    except KeyError as exc:
        raise ValueError(f"Missing field in product inputs: {exc}") from exc
    output.parent.mkdir(parents=True,exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        stage = Path(tmp)/"product"
        (stage/"modules").mkdir(parents=True)
        for name,value in outputs.items():
            (stage/name).write_bytes(canonical_bytes(value)+b"\n")
        report = {"scope":outputs["quality.json"]["scope"],"profile":profile,
                  "profile_sha256":digest(profile),"verified":verify,"files":inventory(stage)}
        (stage/"report.json").write_bytes(canonical_bytes(report)+b"\n")
        require(not output.exists(),"Output already exists")
        stage.rename(output)
    return {"directory":str(output),"scope":report["scope"],"verified":verify,
            "components":outputs["quality.json"]["components"],"coverage":"incomplete"}
