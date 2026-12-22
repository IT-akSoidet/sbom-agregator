"""Generate and validate an incomplete, scoped post-build CycloneDX 1.7 document."""
from __future__ import annotations

from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import tempfile
from urllib.parse import quote

from ..exporting.components import properties
from ..importing.schema import errors
from ..ledger import canonical_bytes
from ..resolver.coordinates import SENTINELS
from .inventory import scan, selection
from .relationships import link_hints, packages, resolve_files


def digest(value):
    return hashlib.sha256(canonical_bytes(value)).hexdigest()


def project(manifest):
    scope = digest(manifest)
    def ref(*key):
        return "sbom-builder:" + digest([scope, *key])

    nodes, edges, deps = {}, defaultdict(set), defaultdict(list)
    provides = defaultdict(set)
    for record in manifest["requirements"]:
        deps[record["source"]].append(record)
    for path, row in manifest["files"].items():
        if row["kind"] == "directory":
            continue
        key = ref("file", path)
        elf = row.get("elf", {})
        attrs = properties(path=path, kind=row["kind"], mode=row["mode"], target=row.get("target"),
                           resolved=row.get("resolved"), resolver_occurrence=row.get("occurrence"),
                           resolver_component_id=row.get("resolver_component_id"), decision_id=row.get("decision_id"),
                           resolver_usage=row.get("usage_id"),
                           architecture=elf.get("architecture"), soname=elf.get("soname"),
                           elf_type=elf.get("kind"), analysis_error=row.get("analysis_error"))
        node = {"type": "file", "name": path, "bom-ref": key, "properties": attrs}
        nodes[key] = node
        for match in row.get("byte_matches",[]):
            attrs.extend(properties(archive_byte_match=match))
        if wrapper := row.get("wrapper"):
            attrs.extend(properties(libtool_wrapper_sha256=wrapper["sha256"]))
        if row["kind"] == "file":
            node["hashes"] = [{"alg": "SHA-256", "content": row["sha256"]}]
        if own := row.get("self_version"):
            node["version"] = own["version"]
            attrs.extend(properties(version_status="observed-in-binary", version_source=own["method"],
                                    abi_version=own.get("abi_version")))
        owners = row.get("owner_claims", [])
        if len(owners) == 1:
            owner = owners[0]
            attrs.extend(properties(dpkg_owner=owner["name"], dpkg_architecture=owner["architecture"],
                                    dpkg_version=owner["version"], package_content=owner["content"]))
            if elf.get("kind") == "elf-shared-object" and owner["version"] and owner["content"] == "md5-match":
                package = ref("dpkg", owner["name"], owner["architecture"], owner["version"])
                nodes[package] = {"type": "library", "name": owner["name"], "version": owner["version"],
                                  "bom-ref": package, "properties": properties(
                                      architecture=owner["architecture"], version_status="declared",
                                      version_source="dpkg-status", content_check="local-dpkg-md5")}
                provides[package].add(key)
        elif owners:
            attrs.extend(properties(package_owner="ambiguous"))
        for dep in deps[path]:
            attrs.extend(properties(**{dep["relation"]: dep["name"]}))
            if dep["target"]:
                edges[key].add(ref("file", dep["target"]))
            else:
                attrs.extend(properties(unresolved=dep["name"]))
        for signal in row.get("embedded", []):
            name, version = signal["name"], signal["version"]
            # Preserve the producer bytes. Two builds with a shared library name
            # and different patches must not be collapsed into a single release.
            if manifest["profile"] in ("build-preview", "target-snapshot"):
                target = ref("embedded", path, row["sha256"], name)
            else:
                target = ref("embedded", row["sha256"], name)
            edges[key].add(target)
            item = {"type": "library", "name": name, "bom-ref": target,
                    "properties": properties(usage="embedded-code-indicator", binary_sha256=row["sha256"],
                                             functions=",".join(sorted(signal["functions"])),
                                             identification=signal.get("identification","defined-functions"),
                                             version_status="observed-in-code" if version else "unknown")}
            if signal.get("source_facts"):
                item["properties"].extend(properties(
                    source_evidence_sha256=digest(signal["source_facts"]),
                    source_revision=signal.get("revision"),
                    revision_basis=signal.get("basis"),
                    fork_base=signal.get("fork_base"),
                    multiple_sources=signal.get("multiple_sources"),
                ))
            if signal.get("version_evidence"):
                item["properties"].extend(properties(version_source="recorded-build-metadata",version_evidence_sha256=digest(signal["version_evidence"])))
                for prop in item["properties"]:
                    if prop["name"]=="sbom_builder:version_status":
                        prop["value"]="observed-in-build"
            for rid in signal.get("inventory_candidates", []):
                item["properties"].extend(properties(name_version_candidate=rid))
            if version:
                item.update(version=version, purl=f"pkg:generic/{quote(name, safe='')}@{quote(version, safe='')}")
            if target in nodes and nodes[target] != item:
                raise ValueError("Inconsistent evidence on identical executable bytes")
            nodes[target] = item
    if not nodes:
        raise ValueError("No inventory files in selected scope")
    refs = sorted(nodes)
    doc = {"$schema": "https://cyclonedx.org/schema/bom-1.7.schema.json", "bomFormat": "CycloneDX",
           "specVersion": "1.7", "version": 1,
           "metadata": {"lifecycles": [{"phase": "post-build"}],
                        "properties": properties(name=manifest["name"], profile=manifest["profile"],
                                                 coverage="partial", product_presence="unknown",
                                                 manifest_sha256=scope, loader="modelled-only",
                                                 library_dirs=json.dumps(manifest["library_dirs"]))},
           "components": [nodes[k] for k in refs],
           "dependencies": [{"ref": k, "dependsOn": sorted(edges[k])} for k in sorted(edges)] +
                           [{"ref": k, "provides": sorted(provides[k])} for k in sorted(provides)],
           "compositions": [{"aggregate": "incomplete", "assemblies": refs, "dependencies": refs}]}
    if manifest["profile"] == "resolver-post-build":
        identity = manifest["resolver"]
        doc["metadata"]["properties"].extend(properties(project=identity["project"], resolver_run_id=identity["run_id"],
            build_context_id=identity["context"], environment_id=identity["environment"]))
    return doc


def validate(doc, manifest):
    problems = errors(doc, "bom-1.7.schema.json")
    if problems:
        raise ValueError(f"Invalid CycloneDX: {problems[0]}")
    if doc != project(manifest):
        raise ValueError("BOM differs from manifest")
    nodes = doc["components"]
    refs = {node["bom-ref"] for node in nodes}
    if len(refs) != len(nodes) or any("version" in n and n["version"].strip().casefold() in SENTINELS for n in nodes):
        raise ValueError("Duplicate reference or invalid version")
    if any(d["ref"] not in refs or d["ref"] in targets or not set(targets) <= refs
           for d in doc["dependencies"] for targets in (d.get("dependsOn",[]), d.get("provides",[]))):
        raise ValueError("Invalid graph endpoints")
    files = manifest["files"]
    actual = Counter((d["source"], d["name"]) for d in manifest["requirements"] if d["relation"]=="DT_NEEDED")
    expected = Counter((path, item["name"]) for path, row in files.items() for item in row.get("elf",{}).get("needed",[]))
    if actual != expected:
        raise ValueError("DT_NEEDED coverage mismatch")
    requirements = resolve_files(files, manifest["library_dirs"])
    if manifest["profile"] == "resolver-post-build":
        for req in requirements:
            if req["relation"]=="DT_NEEDED":
                req["resolver_usage_id"] = files[req["source"]]["requirement_usages"][req["ordinal"]]
    if requirements != manifest["requirements"]:
        raise ValueError("Dependency resolution differs from manifest")
    for node in nodes:
        if node["type"] == "file" and "hashes" in node:
            if node["hashes"][0]["content"] != files[node["name"]]["sha256"]:
                raise ValueError("File digest mismatch")


def summarize(doc, manifest):
    rows = list(manifest["files"].values())
    needs = [r for r in manifest["requirements"] if r["relation"] == "DT_NEEDED"]
    signals = [s for row in rows for s in row.get("embedded", [])]
    return {"name": manifest["name"], "profile": manifest["profile"], "status": "partial",
            "schema": "CycloneDX 1.7", "manifest_sha256": digest(manifest), "bom_sha256": digest(doc),
            "entries": dict(Counter(r["kind"] for r in rows)), "elf": sum("elf" in r for r in rows),
            "self_versions": sum("self_version" in r for r in rows),
            "analysis_errors": sum("analysis_error" in r for r in rows),
            "unresolved_links": sum(r["kind"]=="symlink" and not r["resolved"] for r in rows),
            "needed": len(needs), "needed_status": dict(Counter(n["status"] for n in needs)),
            "needed_with_declared_package_version": sum(bool(n.get("declared_owner",{}).get("version")) for n in needs),
            "interpreters": dict(Counter(r["status"] for r in manifest["requirements"] if r["relation"]!="DT_NEEDED")),
            "installed_packages": len(manifest["packages"]), "embedded_indicators": len(signals),
            "embedded_with_version": sum(bool(s["version"]) for s in signals),
            "components": len(doc["components"]), "edges": sum(len(d.get("dependsOn",[])) for d in doc["dependencies"]),
            "provides": sum(len(d.get("provides",[])) for d in doc["dependencies"]),
            "needed_with_observed_file_version": sum("observed_version" in d for d in needs),
            "needed_with_matching_dpkg_checksum": sum(d.get("declared_owner",{}).get("content") == "md5-match" for d in needs)}


def build(root, name, *, run=None, environment=None, directories=(), links=()):
    root = Path(root).resolve(strict=True)
    if not root.is_dir() or not name.strip() or bool(run) != bool(environment):
        raise ValueError("Specify a directory, name and either both or neither of resolver run and environment")
    selected, provenance = selection(Path(run), environment) if run else (None, None)
    files, db = scan(root, selected)
    link_hints(files, root, links)
    catalog = packages(files, db)
    manifest = {"schema": 1, "name": name, "profile": "resolver-elf" if run else "filesystem",
                "resolver": provenance, "library_dirs": list(directories), "files": files, "packages": catalog,
                "requirements": resolve_files(files, directories)}
    doc = project(manifest)
    validate(doc, manifest)
    return {"bom.json": doc, "manifest.json": manifest, "coverage.json": summarize(doc, manifest)}


def export(root, name, output, *, verify=False, **options):
    output = Path(output).resolve()
    if output.is_relative_to(Path(root).resolve()) or (options.get("run") and output.is_relative_to(Path(options["run"]).resolve())):
        raise ValueError("Keep output separate from the input tree")
    if output.exists():
        raise FileExistsError(output)
    result = build(root, name, **options)
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as temp:
        staging = Path(temp)/"snapshot"
        staging.mkdir()
        for filename, obj in result.items():
            (staging/filename).write_bytes(canonical_bytes(obj))
        if verify:
            second = build(root, name, **options)
            if any((staging/file).read_bytes() != canonical_bytes(value) for file, value in second.items()):
                raise ValueError("Input or output changed during replay")
        staging.rename(output)
    return {**result["coverage.json"], "directory": str(output), "replayed": verify}
