"""Apply a reviewed, offline identity pack to one immutable distribution."""
import json
import re
from .artifacts.workflow import digest
from .exporting.components import checked_purl, properties
from .resolver.coordinates import parse_cpe


def coordinates(node, rule):
    version = node.get("version")
    if not version or version != rule.get("version") or not rule.get("basis"):
        raise ValueError("Identity requires matching version and evidence")
    if "purl" in rule:
        raw = rule["purl"]
        p = checked_purl(raw)
        if (p.canonical != raw or p.type != "github" or p.version != version
                or p.qualifiers or p.subpath or p.name != node["name"].lower()):
            raise ValueError("Unexpected upstream PURL")
        node["purl"] = raw
    if "cpe" in rule:
        c = parse_cpe(rule["cpe"])
        if (not c["exact"] or c["version"] != version or c["fields"][0] != "a"
                or any(x != "*" for x in c["fields"][4:])):
            raise ValueError("Unexpected upstream CPE")
        node["cpe"] = c["raw"]
    node.setdefault("properties", []).extend(properties(identity_basis=rule["basis"]))


def verified_release(node, rule, proof):
    """The offline reviewer attests to the release URL and the exact build inputs."""
    if not proof or node.get("version") != rule.get("version") or not node.get("version"):
        return False
    if not isinstance(rule.get("basis"), str) or not rule["basis"].strip():
        return False
    for field in ("source_sha256", "header_sha256", "object_sha256"):
        value = proof.get(field)
        if not value or value != rule.get(field) or not re.fullmatch("[a-f0-9]{64}", value):
            return False
    try:
        p = checked_purl(rule.get("purl"))
    except ValueError:
        return False
    return (p.type == "github" and p.canonical == rule["purl"]
            and not p.qualifiers and not p.subpath
            and re.fullmatch("[a-z0-9]+(?:-[a-z0-9]+)*", p.namespace[0])
            and re.fullmatch("[a-z0-9._-]+", p.name)
            and p.name == node["name"].lower()
            and p.version in (node["version"], "v" + node["version"])
            and rule.get("release") == f"https://github.com/{p.namespace[0]}/{p.name}/releases/tag/{p.version}")


def apply_releases(nodes, static, rules):
    links = [link for link in static.get("links", []) if link.get("binding") == "gcc-recorded"]
    for node in nodes:
        candidates = [r for r in rules if r.get("name") == node["name"]]
        if not candidates or node["type"] != "library":
            continue
        props = {p["name"]: p["value"] for p in node.get("properties", [])}
        binary = props.get("sbom_builder:binary_sha256")
        if not binary:
            continue
        proofs = [p for link in links for p in link.get("header_sources", [])
                  if p["delivery_sha256"] == binary and p["name"] == node["name"]]
        matches = []
        if len(proofs) == 1 and node.get("purl", "").startswith("pkg:generic/"):
            proof = proofs[0]
            claims = [c for link in links for c in link.get("version_headers", [])
                      if c.get("delivery_sha256") == binary and c["name"] == node["name"]]
            if (len(claims) == 1 and digest(claims) == props.get("sbom_builder:version_evidence_sha256")
                    and claims[0]["version"] == proof["version"] == node.get("version")
                    and claims[0]["sha256"] == proof["header_sha256"]
                    and claims[0].get("object_sha256") == proof["object_sha256"]):
                matches = [r for r in candidates if verified_release(node, r, proof)]
        if len(matches) == 1:
            rule = matches[0]
            node["purl"] = rule["purl"]
            node["properties"] += properties(identity_basis=rule["basis"], release=rule["release"],
                                             identity_proof_sha256=digest(proof))
        else:
            node["properties"] += properties(identity_review="missing or ambiguous release evidence")


def apply(pack, manifest, root, nodes, edges, files, delivery, static):
    if not re.fullmatch("[0-9a-f]{64}", pack.get("deb_sha256", "")) or (
        pack["deb_sha256"] != manifest.get("deb_sha256")
        or pack["name"] != root["name"]
    ):
        raise ValueError("Identity pack does not match the project and DEB")
    root["properties"] += properties(identity_catalog_sha256=digest(pack))
    if "project" in pack:
        rule = pack["project"]
        if rule["type"] not in ("application", "library"):
            raise ValueError("Invalid project type")
        ref = "software:" + digest([root["bom-ref"], rule])
        node = {"type": rule["type"], "name": root["name"], "version": rule["version"],
                "bom-ref": ref, "properties": properties(scope="upstream-project")}
        if "release" in rule:
            from .upstream import validate
            validate(dict(name=node["name"], version=rule["version"],
                          repository=rule.get("repository", ""), purl=rule.get("purl"),
                          release=rule["release"]))
            coordinates(node, {k: v for k, v in rule.items() if k != "purl"})
            node["purl"] = rule["purl"]
            node["properties"] += properties(release=rule["release"])
        else:
            coordinates(node, rule)
        targets = {files[p]["bom-ref"] for p, f in delivery.items()
                   if f.get("elf", {}).get("kind") in ("elf-pie", "elf-executable", "elf-shared-object")}
        selected = {files[path]["bom-ref"] for path in rule["files"] if path in files}
        if not selected or len(selected) != len(rule["files"]) or not selected <= targets:
            raise ValueError("Unknown or duplicate project ELF")
        edges[root["bom-ref"]].add(ref)
        edges[ref].update(selected)
        nodes.append(node)
    releases = pack.get("releases", [])
    apply_releases(nodes, static, releases)
    seen = {r.get("name") for r in releases}
    for rule in pack.get("libraries", []):
        matches = [n for n in nodes if n["type"] == "library"
                   and n["name"] == rule["name"] and n.get("version") == rule["version"]
                   and n.get("purl", "").startswith("pkg:generic/")]
        if not matches or rule["name"] in seen:
            raise ValueError("Missing or repeated library identity")
        seen.add(rule["name"])
        for n in matches:
            binary = any(p["name"] == "sbom_builder:binary_sha256" for p in n.get("properties", []))
            restricted = len(matches) > 1 or "refs" in rule
            if (("purl" in rule and (binary or len(matches) > 1))
                    or (restricted and n["bom-ref"] not in rule.get("refs", []))):
                n["properties"] += properties(identity_review="source binding required")
                continue
            coordinates(n, rule)
    for rule in pack.get("origins", []):
        hashes = set(rule["sources"])
        matches = [i for i in static["components"] if i["eligible"] and i["name"] == rule["unit"]
                   and hashes and hashes == {p["source_sha256"] for p in i["proof"]}]
        if len(matches) != 1:
            raise ValueError("Origin does not match linked sources")
        item = matches[0]
        fragment = item.get("fragment", {})
        if fragment and (fragment["status"] != "corroborated" or fragment["family"] != rule["name"]):
            raise ValueError("Inconsistent source attribution")
        key = "static:" + digest(item)
        node, = [n for n in nodes if n["bom-ref"] == key]
        if "pedigree" in node:
            raise ValueError("Conflicting origin")
        if any(not re.fullmatch("[0-9a-f]{64}", h) for h in hashes):
            raise ValueError("Invalid source digest")
        ancestor = reviewed_ancestor(rule)
        node["pedigree"] = {"ancestors": [ancestor]}
        node["properties"] += properties(
            upstream_version=ancestor.get("version"), upstream_basis=rule["basis"],
            upstream_revision=ancestor.get("pedigree", {}).get("commits", [{}])[0].get("uid"),
            upstream_scope="derived-code", origin_confidence="reviewed",
        )


def reviewed_ancestor(rule):
    """Legacy catalogs also stored full Git object IDs in version."""
    version = rule.get("version")
    revision = rule.get("revision")
    commit = r"(?:[a-f0-9]{40}|[a-f0-9]{64})"
    if version and re.fullmatch(commit, version):
        if revision and revision != version:
            raise ValueError("Conflicting revisions")
        revision, version = version, None
    if not rule.get("basis") or not rule.get("name"):
        raise ValueError("Missing origin evidence")
    node = dict(type="library", name=rule["name"])
    if revision:
        if version or not re.fullmatch(commit, revision) or "cpe" in rule:
            raise ValueError("Expected a revision without release or CPE")
        node["pedigree"] = dict(commits=[dict(uid=revision)])
        if "purl" in rule:
            checked = dict(node, version=revision)
            coordinates(checked, dict(rule, version=revision))
            node["purl"] = checked["purl"]
        node["properties"] = properties(identity_basis=rule["basis"])
    else:
        if not version or version.lower() in ("unknown", "latest", "*"):
            raise ValueError("Missing upstream release")
        node["version"] = version
        coordinates(node, rule)
    return node
