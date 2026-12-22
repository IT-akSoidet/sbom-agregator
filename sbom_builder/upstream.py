"""Reviewed release fingerprints, matched independently for each build instance."""
import hashlib
import json
import re
from pathlib import Path

from jsonschema import Draft202012Validator

from .artifacts.workflow import digest
from .exporting.components import checked_purl, properties
from .resolver.coordinates import SENTINELS, parse_cpe


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("Duplicate catalog key")
    return result


def validate(rule):
    repo = rule["repository"]
    if not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*/[a-z0-9][a-z0-9._-]*", repo):
        raise ValueError("Invalid reviewed repository")
    name = rule["name"].lower()
    version = rule["version"]
    if not version or version.lower() in SENTINELS or (repo.split("/")[1] != name and not rule.get("alias_basis")):
        raise ValueError("Unknown version or unexplained repository alias")
    if "purl" in rule:
        p = checked_purl(rule["purl"])
        if (p.canonical != rule["purl"] or p.type != "github" or p.qualifiers or p.subpath
                or "/".join((*p.namespace, p.name)) != repo
                or p.version not in (version, "v" + version)
                or rule["release"] != f"https://github.com/{repo}/releases/tag/{p.version}"):
            raise ValueError("Inconsistent GitHub release")
    if "cpe" in rule:
        c = parse_cpe(rule["cpe"])
        entry = parse_cpe(rule["entry"])
        for value in (c, entry):
            fields = value["fields"]
            if (not value["exact"] or fields[0] != "a" or any(x != "*" for x in fields[5:])
                    or any(not re.fullmatch("[a-z0-9][a-z0-9._-]*", x) for x in fields[1:4])
                    or not re.fullmatch(r"\*|-|[a-z0-9][a-z0-9._-]*", fields[4])):
                raise ValueError("Unsupported CPE binding")
        if (c["family"] != entry["family"] or c["version"] != version
                or (c["fields"][2] != name and not rule.get("alias_basis"))
                or (c != entry and (c["fields"][4] != "*" or c["version"] == entry["version"]))):
            raise ValueError("Inconsistent dictionary family/version/update")


def load(path):
    data = path.read_bytes()
    catalog = json.loads(data, object_pairs_hook=unique)
    schema = Path(__file__).with_name("schemas") / "upstream.json"
    problem = next(Draft202012Validator(json.loads(schema.read_bytes())).iter_errors(catalog), None)
    if problem:
        raise ValueError(problem.message)
    seen, ids, origins = set(), set(), {}
    for r in catalog["rules"]:
        validate(r)
        key = (r["name"], r["architecture"], r["header"], tuple(sorted(r["sources"])))
        if r["id"] in ids or key in seen:
            raise ValueError("Duplicate or incompatible upstream rule")
        origin = (r["repository"], r["version"])
        if origins.setdefault((r["header"], key[-1]), origin) != origin:
            raise ValueError("Contradictory release attribution")
        seen.add(key)
        ids.add(r["id"])
    return dict(version=catalog["version"], sha256=hashlib.sha256(data).hexdigest(),
                rules=sorted(catalog["rules"], key=lambda r: r["id"]))


def facts(node, props, static, delivery):
    """Return the complete recorded set. Never match an arbitrary subset."""
    name, version = node["name"], node.get("version")
    links = [l for l in static["links"] if l["binding"] == "gcc-recorded"]
    binaries = {delivery[path]["sha256"] for l in links for path in l["delivery"]}
    binary = props.get("binary_sha256")
    if binary:
        def records(key):
            rows = [p for l in links if any(delivery[x]["sha256"] == binary for x in l["delivery"])
                    for p in l.get(key, []) if p["name"] == name and p["delivery_sha256"] == binary]
            return list({digest(p): p for p in rows}.values())

        proofs = records("header_sources")
        claims = records("version_headers")
        if (not claims or digest(claims) != props.get("version_evidence_sha256")
                or any(c["version"] != version or not any(
                    c["sha256"] == p["header_sha256"] and c.get("object_sha256") == p["object_sha256"]
                    for p in proofs) for c in claims)):
            return []
    else:
        items = [i for i in static["components"] if "static:" + digest(i) == node["bom-ref"]
                 and i["eligible"] and i["identified"] and not i.get("fragment")]
        if len(items) != 1:
            return []
        proofs = items[0]["proof"]
        if items[0].get("implementation") != "header":
            normalized = []
            for proof in proofs:
                claims = [c for c in proof["claims"] if c["name"] == name.lower()
                          and c["method"] == "active-macro" and c["version"] == version]
                if len(claims) != 1 or not claims[0].get("sha256"):
                    return []
                normalized.append(dict(proof, name=name, version=version,
                                       header_sha256=claims[0]["sha256"]))
            proofs = normalized
        elif any(not p.get("markers") for p in proofs):
            return []
        if any(p["binding"] != "gcc-recorded" or p["name"] != name
               or delivery[p["binary"]]["sha256"] != p["delivery_sha256"] for p in proofs):
            return []
    if any(p["version"] != version or p["delivery_sha256"] not in binaries or
           any(not re.fullmatch("[a-f0-9]{64}", p[k + "_sha256"])
               for k in ("source", "header", "object", "delivery")) for p in proofs):
        return []
    return proofs


def decide(node, props, rules, proofs, arch, conflicts):
    version = node.get("version")
    if not version or version.lower() in SENTINELS:
        return None, "unknown version"
    if (props.get("scope") == "derived" or "pedigree" in node
            or any(k in props for k in ("fork_base", "generator", "multiple_sources"))
            or any(c["name"] == node["name"] and "versions" in c for c in conflicts)):
        return None, "modified, generated or conflicting evidence"
    if not rules:
        return None, "no reviewed upstream rule"
    if not proofs:
        return None, "missing recorded version/source binding"
    headers = {p["header_sha256"] for p in proofs}
    sources = set() if props.get("implementation") == "header" else {p["source_sha256"] for p in proofs}
    matches = [r for r in rules if r["version"] == version and r["architecture"] == arch
               and headers == {r["header"]} and sources == set(r["sources"])]
    if any(p.get("repository", r["repository"]) != r["repository"]
           for r in matches for p in proofs):
        return None, "repository mismatch"
    if len(matches) != 1:
        return None, "source set, version or architecture mismatch"
    return matches[0], "recorded header and live code"


def apply(path, doc, manifest, static, delivery, arch, conflicts):
    if not re.fullmatch("[a-f0-9]{64}", manifest.get("deb_sha256", "")):
        raise ValueError("Missing build digest")
    catalog = load(path)
    rules = catalog.pop("rules")
    root = doc["metadata"]["component"]
    report = dict(catalog=catalog, deb_sha256=manifest["deb_sha256"], architecture=arch,
                  manifest_sha256=digest(manifest), link_sha256=digest(static), decisions=[])
    for node in [root, *doc["components"]]:
        if node["type"] == "file":
            continue
        props = {p["name"].removeprefix("sbom_builder:"): p["value"] for p in node.get("properties", [])}
        candidates = [r for r in rules if r["name"] == node["name"]]
        row = dict(ref=node["bom-ref"], name=node["name"], version=node.get("version"),
                   evidence=props, candidates=candidates, conflicts=[], review=True)
        report["decisions"].append(row)
        old = {k: node[k] for k in ("purl", "cpe") if k in node}
        row["original"] = old
        row["input_conflicts"] = [c for c in conflicts if c["name"] == node["name"]]
        if "cpe" in old:
            row["cpe_status"] = "legacy-reviewed"
        elif "scanner_cpe_candidate" in props:
            row["cpe_status"] = "candidate"
        if old.get("purl", "").startswith("pkg:deb/"):
            p = checked_purl(old["purl"])
            if (p.canonical != old["purl"] or p.name != props.get("deb_name", node["name"])
                    or p.version != node.get("version") or not re.fullmatch("[a-z0-9][a-z0-9.-]*", p.namespace[0])
                    or p.qualifiers != (("arch", props["architecture"]),)
                    or p.subpath or not re.fullmatch("[a-z0-9][a-z0-9-]*", props["architecture"])):
                raise ValueError("Invalid binary package coordinate")
            owners = [x for x in manifest["requirements"] if (o := x.get("declared_owner"))
                      and (o["name"], o["version"], o["architecture"]) == (p.name, p.version, props["architecture"])]
            row.update(owners=owners, reason="DEB control" if node is root else "dpkg ownership",
                       review=node is not root and (not owners or any(
                           x["declared_owner"].get("content") != "md5-match" or not x.get("sha256")
                           or manifest["files"].get(x["target"], {}).get("sha256") != x["sha256"]
                           for x in owners)))
        else:
            proofs = facts(node, props, static, delivery) if candidates else []
            row["proofs"] = proofs
            rule, row["reason"] = decide(node, props, candidates, proofs, arch, conflicts)
            if not candidates and props.get("identity_basis"):
                row["reason"] = "reviewed DEB rule, no reusable source binding"
            if rule:
                row.update(rule=rule["id"], review=False)
                for key in ("purl", "cpe"):
                    if key not in rule:
                        continue
                    previous = old.get(key)
                    if key == "purl" and previous and previous.startswith("pkg:generic/"):
                        previous = None
                    if (previous and previous != rule[key]) or (key == "cpe" and (
                            props.get("scanner_cpe_candidate", rule[key]) != rule[key]
                            or any(c["name"] == node["name"] and "cpes" in c for c in conflicts))):
                        row["conflicts"].append(key)
                        row["review"] = True
                        continue
                    node[key] = rule[key]
                    if key == "cpe":
                        row["cpe_status"] = "exact" if rule[key] == rule["entry"] else "family"
                        row["review"] |= row["cpe_status"] == "family"
                    else:
                        node["properties"] += properties(release=rule["release"], repository=rule["repository"])
                node["properties"] += properties(upstream_rule=rule["id"], upstream_catalog=catalog["sha256"])
        row["coordinates"] = {k: node[k] for k in ("purl", "cpe") if k in node}
    return report
