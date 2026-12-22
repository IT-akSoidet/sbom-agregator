"""Offline attribution and diagnostic export, independent of inventory edges."""
import csv
import json

from .artifacts.workflow import digest
from .exporting.components import properties
from .importing.schema import errors


def write_csv(path, fields, rows):
    with path.open("x", encoding="utf-8", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=fields.split())
        writer.writeheader()
        writer.writerows(rows)


def diagnostic(build, spec, components):
    root = {"type": "application", "name": "DIAGNOSTIC-ancestors-" + build,
            "bom-ref": "diagnostic:" + build,
            "description": "Candidate search only. Not installed software or a delivery inventory."}
    doc = dict(bomFormat="CycloneDX", specVersion=spec, version=1,
               metadata=dict(component=root, properties=properties(
                   purpose="diagnostic-only", deb_sha256=build)),
               components=[components[k] for k in sorted(components)])
    problems = errors(doc, f"bom-{spec}.schema.json")
    if problems:
        raise ValueError(problems)
    return doc


def export_origins(folder, doc, static, delivery, manifest, enabled):
    build = manifest.get("deb_sha256")
    nodes = {n["bom-ref"]: n for n in doc["components"]}
    rows, search = [], {}
    for item in static["components"]:
        key = digest(item)
        node = nodes.get("static:" + key, {})
        ancestor = node.get("pedigree", {}).get("ancestors", [None])[0]
        fragment = item.get("fragment") or {}
        if not item["eligible"] or not (ancestor or fragment):
            continue
        origin = ancestor or {}
        revision = origin.get("pedigree", {}).get("commits", [{}])[0].get("uid")
        ref = ""
        if ancestor and ("purl" in origin or "cpe" in origin):
            identity = {k: v for k, v in origin.items() if k != "properties"}
            ref = "ancestor:" + digest([build, identity])
            search[ref] = {**identity, "bom-ref": ref,
                           "properties": properties(purpose="diagnostic-only")}
        for elf in sorted(set(item["files"])):
            proofs = [p for p in item["proof"] if p["binary"] == elf]
            sha = delivery[elf]["sha256"]
            if not proofs or any(p["delivery_sha256"] != sha for p in proofs):
                raise ValueError("Missing or inconsistent retained ELF proof")
            facts = {p["name"]: p["value"] for p in node.get("properties", [])}
            rows.append(dict(
                build=build, elf=elf, elf_sha256=sha, local=item["name"],
                local_ref=node.get("bom-ref"), local_version=node.get("version"),
                local_confidence="observed" if node.get("version") else "unknown",
                presence="retained", binding="|".join(sorted({p["binding"] for p in proofs})),
                upstream=origin.get("name", fragment.get("family")),
                confidence=("reviewed-revision" if revision else "reviewed-release")
                if ancestor else ("similarity" if fragment["status"] == "corroborated" else "candidate"),
                release=origin.get("version"), revision=revision,
                basis=facts.get("sbom_builder:upstream_basis", "source_matches"),
                evidence="evidence/link.json#sha256=" + key,
                sources="|".join(sorted({p["source_sha256"] for p in proofs})),
                search_ref=ref, cpe=origin.get("cpe"), purl=origin.get("purl"),
                applicability="unassessed"))
    write_csv(folder / "origins.csv",
              "build elf elf_sha256 local local_ref local_version local_confidence presence "
              "binding upstream confidence release revision basis evidence sources search_ref "
              "cpe purl applicability", rows)
    if enabled and search:
        data = diagnostic(build, doc["specVersion"], search)
        (folder / "diagnostic-ancestors.cdx.json").write_text(json.dumps(data, indent=2) + "\n")
