"""Join a diagnostic export to DT results without relying on stable bom-refs."""
import argparse
import csv
import hashlib
import json
from pathlib import Path

from .derived import write_csv


def index(doc):
    nodes = doc.get("components", [])
    result = {n["bom-ref"]: n for n in nodes}
    if len(result) != len(nodes) or not all(result):
        raise ValueError("Missing or repeated component reference")
    return result


def coordinate(node):
    return tuple(node.get(k) or "" for k in ("name", "version", "cpe", "purl"))


def observations(submitted, returned, vdr):
    """Resolve affects in the returned namespace, then find one input identity."""
    projects = {d["metadata"]["component"]["name"] for d in (submitted, returned, vdr)}
    dt_refs = {d["metadata"]["component"].get("bom-ref") for d in (returned, vdr)}
    if len(projects) != 1 or len(dt_refs) != 1:
        raise ValueError("Wrong project export")
    original, exported, reported = map(index, (submitted, returned, vdr))
    for issue in vdr.get("vulnerabilities", []):
        if not issue.get("affects"):
            raise ValueError("Missing affects")
        for affected in issue["affects"]:
            ref = affected["ref"]
            if ref not in exported or (reported and (
                    ref not in reported or coordinate(exported[ref]) != coordinate(reported[ref]))):
                raise ValueError("Unknown or conflicting DT reference")
            identity = coordinate(exported[ref])
            matches = [k for k, n in original.items() if coordinate(n) == identity]
            returned_count = sum(coordinate(n) == identity for n in exported.values())
            if len(matches) != 1 or returned_count != 1 or not any(identity[2:]):
                raise ValueError("Missing or ambiguous diagnostic identity")
            yield matches[0], ref, issue


def collect(groups, rows, submitted, returned, vdr, source):
    original = index(submitted)
    for key, ref, issue in observations(submitted, returned, vdr):
        matches = [r for r in rows if r["search_ref"] == key]
        if not matches:
            raise ValueError("Missing origin link")
        for row in matches:
            if coordinate(original[key]) != tuple(row[k] for k in ("upstream", "release", "cpe", "purl")):
                raise ValueError("Origin coordinate mismatch")
            group = (row["build"], row["local_ref"], row["upstream"],
                     row["release"], row["revision"], issue["id"])
            entry = groups.setdefault(group, dict(links=set(), sources=set(), descriptions=set()))
            entry["links"].add((row["elf"], row["elf_sha256"], row["evidence"]))
            entry["sources"].add((source, key, ref, issue.get("source", {}).get("name", ""),
                                  issue.get("bom-ref", ""), row["cpe"], row["purl"]))
            entry["descriptions"].add(issue.get("description", ""))


def report(path, groups, review=None):
    def records():
        for group, values in sorted(groups.items()):
            fields = "build local_ref upstream release revision id"
            row = dict(zip(fields.split(), group))
            row.update({k: json.dumps(sorted(v), ensure_ascii=False) for k, v in values.items()})
            check = (review or {}).get(row["id"], "Verify affected module in retained code")
            yield dict(**row, status="needs-review", confidence="unassessed",
                       required=check + " | Check build options, reachability and backports")
    write_csv(path, "build local_ref upstream release revision id links sources descriptions "
              "status confidence required", records())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--pair", nargs=2, type=Path, action="append", required=True,
                        metavar=("DT_BOM", "VDR"))
    args = parser.parse_args()
    with (args.export / "origins.csv").open(encoding="utf-8") as stream:
        rows = list(csv.DictReader(stream))
    data = (args.export / "diagnostic-ancestors.cdx.json").read_bytes()
    submitted = json.loads(data)
    if {r["build"] for r in rows} != {submitted["metadata"]["component"]["name"].removeprefix(
            "DIAGNOSTIC-ancestors-")}:
        raise ValueError("Wrong build")
    groups = {}
    for bom, vdr in args.pair:
        raw = [data, bom.read_bytes(), vdr.read_bytes()]
        source = "/".join(hashlib.sha256(b).hexdigest() for b in raw)
        collect(groups, rows, submitted, json.loads(raw[1]), json.loads(raw[2]), source)
    report(args.output, groups)


if __name__ == "__main__":
    main()
