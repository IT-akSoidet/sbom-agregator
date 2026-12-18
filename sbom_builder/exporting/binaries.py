"""Post-build projection of sealed Resolver components, decisions and usage events."""
from collections import Counter, defaultdict
from copy import deepcopy
from pathlib import Path
import re

from ..artifacts.inventory import scan, selection
from ..artifacts.relationships import link_hints, resolve_files
from ..artifacts.workflow import project, validate
from ..ledger import read_json
from .reader import digest
from .validation import require


def capture(view, local, selected, profile_path):
    """Read only explicitly configured trees. Store observations, never a prebuilt BOM."""
    profiles = read_json(profile_path)
    require(isinstance(profiles, dict) and profiles, "Empty binary profile")
    snapshots = {}
    for env, spec in profiles.items():
        matches = [ctx for ctx in selected if view.contexts[ctx]["environment_id"] == env]
        require(len(matches) == 1, "Unknown or ambiguous binary environment: "+env)
        ctx = matches[0]
        require(isinstance(spec,dict) and set(spec) <= {"root","library_dirs","links"}
                and isinstance(spec.get("root"),str) and spec["root"]
                and all(isinstance(spec.get(k,[]),list) and all(isinstance(p,str) for p in spec.get(k,[]))
                        for k in ("library_dirs","links")), "Invalid binary profile")
        root = (Path(profile_path).parent/spec["root"]).resolve(strict=True)
        requested, source = selection(local, env)
        require(source["context"] == ctx and source["project"] == view.project, "Wrong projection context")
        files, _ = scan(root, requested)
        link_hints(files, root, [root/p for p in spec.get("links",[])])
        observations = {}
        for path, file in files.items():
            require(not file.get("analysis_error"), "Binary analysis failed: "+path)
            # Do not let the byte pass supply the dependency graph or file identities.
            observations[file["occurrence"]] = {k:file[k] for k in
                ("mode","sha256","embedded","self_version","link","target") if k in file}
        snapshots[ctx] = {"context":ctx, "environment":env, "library_dirs":spec.get("library_dirs",[]),
                          "observations":observations}
    return snapshots


def restore(directory, selected, pins):
    result = {}
    for ctx, expected in pins.items():
        require(ctx in selected and re.fullmatch(r"[a-zA-Z0-9._-]+",ctx) and ctx not in {".",".."},
                "Invalid binary evidence context")
        path = directory/"contexts"/ctx/"binary-input.json"
        require(not path.is_symlink() and path.resolve().is_relative_to(directory.resolve()),
                "Unsafe binary evidence path")
        record = read_json(path)
        require(digest(record)==expected, "Binary observation digest mismatch")
        result[ctx] = record
    return result


def inventory_groups(view):
    """Keep the original contexts and pointers, including records omitted from build BOMs."""
    origins = {}
    for oid, row in view.data["occurrences"].items():
        origin = row["reference"].get("source_origin") or {}
        if origin.get("role") == "inventory":
            origins[oid] = {"occurrence":oid, "context":row["build_context_id"],
                            "analyzer":origin["reported_by"], "input_sha256":origin["input_sha256"],
                            "pointer":origin["json_pointer"], "source_run":row["source_run_id"]}
    result, seen = [], set()
    for rid, release in sorted(view.data["components"].items()):
        ids = sorted(origins.keys() & set(release["occurrence_ids"]))
        if not ids:
            continue
        decision = view.data["decisions"][release["decision_id"]]
        require(not seen.intersection(ids) and set(ids) <= set(decision["subjects"]), "Invalid release partition")
        seen.update(ids)
        result.append({"resolver_component":rid, "decision":decision["id"], "rule":decision["rule"],
                       "domain":release["domain"], "names":release["names"], "version":release["version"],
                       "version_status":release["version_status"], "coordinate":release["coordinate"],
                       "conflicts":release["conflict_ids"], "sources":[origins[i] for i in ids]})
    require(seen == origins.keys(), "Incomplete analyzer inventory")
    return result


def _files(view, ctx, snapshot):
    require(snapshot["context"] == ctx and snapshot["environment"] == view.contexts[ctx]["environment_id"],
            "Mismatched binary context")
    primary, requirements = {}, defaultdict(list)
    for _, usage in view.scoped[ctx]["usages"]:
        oid = usage["occurrence_id"]
        if usage["category"] == "dynamic-requirement":
            requirements[oid].append(usage)
        if usage["details"]["rule"] == "independent-source-usage":
            require(oid not in primary, "Repeated primary usage")
            primary[oid] = usage
    observations = snapshot["observations"]
    files, seen = {}, set()
    for _, o in view.scoped[ctx]["occurrences"]:
        oid = o["id"]
        if o["domain"] != "artifact":
            continue
        metadata = [c["value"] for c in o["claims"] if c["predicate"] == "binary:metadata"
                    and c["value"]["kind"] in {"elf-pie","elf-shared-object","elf-executable"}]
        if not metadata:
            continue
        elf, = metadata
        require(oid in primary and oid in observations, "Missing binary usage or evidence")
        observed = observations[oid]
        u = primary[oid]
        release = view.data["components"][u["component_id"]]
        decision = view.data["decisions"][release["decision_id"]]
        require(oid in release["occurrence_ids"] and oid in decision["subjects"] and not release["conflict_ids"]
                and release["domain"] == "artifact-content" and release["coordinate"]["sha256"] == o["sha256"]
                and u["category"] == "artifact-discovered", "Unverified artifact identity")
        events = sorted(requirements[oid],key=lambda e:e["details"]["requirement"]["ordinal"])
        actual = [e["details"]["requirement"] for e in events]
        require(actual == [dict(n,ordinal=i) for i,n in enumerate(elf["needed"])]
                and all(e["component_id"]==release["id"] for e in events), "Resolver DT_NEEDED mismatch")
        path = "/"+o["path"]["relative_path"]
        require(path not in files, "Ambiguous binary path")
        row = {"path":path, "occurrence":oid, "mode":observed["mode"], "resolver_component_id":release["id"],
               "decision_id":decision["id"], "usage_id":u["id"], "source_run":o["source_run_id"],
               "requirement_usages":[e["id"] for e in events]}
        if o["path"]["symlink_chain"]:
            target = o["path"]["symlink_chain"][0]["target"]
            require(target == observed.get("target"), "Symlink mismatch")
            row.update(kind="symlink",target=target)
        else:
            require(observed.get("sha256") == o["sha256"], "File hash mismatch")
            row.update(kind="file",sha256=o["sha256"],elf={k:elf[k] for k in
                       ("kind","architecture","machine","class","byte_order","soname","runpath","rpath",
                        "interpreter","gnu_build_ids")})
            row["elf"]["needed"] = [{k:v for k,v in item.items() if k != "ordinal"} for item in actual]
            for k in ("self_version","embedded","link"):
                if k in observed:
                    row[k] = deepcopy(observed[k])
        files[path] = row
        seen.add(oid)
    require(seen and seen == observations.keys() and requirements.keys() <= seen, "Unexpected binary evidence")
    from ..artifacts.inventory import dereference
    for row in files.values():
        if row["kind"] == "symlink":
            target = row["resolved"] = dereference(row["path"],files)
            require(target in files and files[target]["resolver_component_id"] == row["resolver_component_id"],
                    "Symlink target does not have the recorded bytes")
    return dict(sorted(files.items())), seen


def aggregate(view, ctx, original, groups):
    """Convert an otherwise skipped binary context into a traceable post-build document."""
    require("bom.json" not in original, "Cannot replace a build inventory with a binary inventory")
    snapshot = view.binary_evidence[ctx]
    files, included = _files(view, ctx, snapshot)
    lookup = defaultdict(list)
    for group in groups:
        if group["domain"] == "software" and group["version"] and not group["conflicts"]:
            for name in set(n.casefold() for n in group["names"]):
                lookup[name,group["version"]].append(group["resolver_component"])
    for row in files.values():
        for signal in row.get("embedded",[]):
            matches = lookup.get((signal["name"].casefold(),signal["version"]),[])
            if matches:
                signal["inventory_candidates"] = sorted(matches)
    requirements = resolve_files(files,snapshot["library_dirs"])
    for req in requirements:
        if req["relation"]=="DT_NEEDED":
            req["resolver_usage_id"] = files[req["source"]]["requirement_usages"][req["ordinal"]]
    manifest = {"schema":1,"profile":"resolver-post-build","name":view.contexts[ctx]["label"],
                "resolver":{"project":view.project,"run_id":view.run_id,"context":ctx,
                            "environment":snapshot["environment"],"evidence_sha256":digest(snapshot)},
                "files":files,"library_dirs":snapshot["library_dirs"],"packages":[],"requirements":requirements}
    doc = project(manifest)
    validate(doc,manifest)
    proofs = []
    by_path = {n["name"]:n["bom-ref"] for n in doc["components"] if n["type"]=="file"}
    by_signal = {(next(p["value"] for p in n["properties"] if p["name"]=="sbom_builder:binary_sha256"),n["name"]):
                 n["bom-ref"] for n in doc["components"] if n["type"]=="library"}
    for path, row in files.items():
        proofs.append({"kind":"file","bom_ref":by_path[path],**{k:row[k] for k in
                       ("occurrence","resolver_component_id","decision_id","usage_id","source_run","requirement_usages")}})
        for signal in row.get("embedded",[]):
            proofs.append({"kind":"embedded","from":by_path[path],"to":by_signal[row["sha256"],signal["name"]],
                           "occurrence":row["occurrence"],"sha256":row["sha256"],**signal})
    for req in requirements:
        if req["target"]:
            proofs.append({"kind":"modelled","from":by_path[req["source"]],"to":by_path[req["target"]],
                           "usage_id":req.get("resolver_usage_id"),"relation":req["relation"],"name":req["name"]})
    edges = {(d["ref"],target) for d in doc["dependencies"] for target in d["dependsOn"]}
    require(edges == {(p["from"],p["to"]) for p in proofs if "from" in p}, "Unexplained binary edge")
    exclusions = [r for r in original["excluded.jsonl"] if r.get("occurrence_id") not in included]
    coverage = original["coverage.json"]
    counts = coverage["counts"]
    excluded = Counter(r["reason"] for r in exclusions if r["kind"]=="occurrence")
    require(sum(excluded.values())+len(included)==counts["occurrences"],"Missing occurrence")
    nodes = doc["components"]
    observed = sum("version" in n for n in nodes)
    counts.update(documents=1,components=len(nodes),included_occurrences=len(included),
                  excluded_occurrences=sum(excluded.values()),dependencies=len(edges),
                  observed_versions=observed,missing_versions=len(nodes)-observed,
                  embedded_indicators=sum(p["kind"]=="embedded" for p in proofs),
                  modelled_needed=sum(r["relation"]=="DT_NEEDED" and bool(r["target"]) for r in requirements))
    coverage.update(excluded_by_reason=dict(excluded),exported_roles={"artifact-file":len(by_path),
                    "embedded-code-indicator":len(by_signal)},missing=["delivery-boundary","complete-dependency-graph",
                    "verified-physical-build","verified-static-provenance"])
    summary = original["summary.json"]
    summary.update(policy="resolver-post-build",status="partial",counts=counts)
    diagnostics = [r for r in original["diagnostics.jsonl"] if r.get("code") not in
                   {"no-exportable-components","artifacts-only"}]
    diagnostics.append({"code":"resolver-post-build","message":"Modelled paths and embedded indicators are not proof of shipment."})
    return {**original,"bom.json":doc,"binary-input.json":snapshot,"manifest.json":manifest,
            "excluded.jsonl":exclusions,"diagnostics.jsonl":diagnostics,"provenance.jsonl":proofs,
            "validation.json":{"status":"ok","bom_sha256_canonical":digest(doc),
                               "components_checked":len(nodes),"edges_checked":len(edges)}}
