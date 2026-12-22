"""Offline comparison with reviewed upstream source snapshots. Similarity is not release identity."""

import hashlib
import json
import re
from collections import defaultdict


def windows(data):
    # Preserve identifiers and literals. Comments, formatting and license text are not evidence.
    tokens = re.findall(
        rb"""//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|\w+|[^\s]""",
        data,
        re.S,
    )
    tokens = [x for x in tokens if not x.startswith((b"//", b"/*"))]
    return {
        hashlib.sha256(b"\x00".join(tokens[i : i + 12])).hexdigest()[:24]
        for i in range(len(tokens) - 11)
    }


def compare(left, right):
    shared = len(left & right)
    return (
        shared,
        round(100 * shared / max(1, len(left)), 2),
        round(100 * shared / max(1, len(right)), 2),
    )


class SourceCatalog:
    """Compare each input to public snapshots. Never assign a package or version."""

    def __init__(self, path):
        data = path.read_bytes()
        self.sha256 = hashlib.sha256(data).hexdigest()
        self.entries = []
        entries = json.loads(data)
        if not isinstance(entries, list) or not entries:
            raise ValueError("Expected a non-empty source catalog")
        for record in entries:
            if (
                not isinstance(record, dict)
                or not all(
                    isinstance(record.get(k), str) and record[k].strip()
                    for k in ("project", "ref", "path", "sha256", "kind")
                )
                or not re.fullmatch("[a-f0-9]{64}", record["sha256"])
                or (
                    record.get("credit") is not None
                    and (
                        not isinstance(record["credit"], str)
                        or len(record["credit"].strip()) < 8
                    )
                )
                or not isinstance(record.get("windows"), list)
                or not all(
                    isinstance(x, str) and re.fullmatch("[a-f0-9]{24}", x)
                    for x in record["windows"]
                )
            ):
                raise ValueError("Invalid source catalog entry")
            self.entries.append(
                (
                    {
                        k: record.get(k)
                        for k in ("project", "ref", "path", "sha256", "kind", "credit")
                    },
                    set(record["windows"]),
                )
            )
        self.cache = {}

    def match(self, source):
        data = source.read_bytes()
        h = hashlib.sha256(data).hexdigest()
        if h in self.cache:
            return self.cache[h]
        local = windows(data)
        matches = defaultdict(list)
        comments = re.match(rb"(?:\s*(?:/\*.*?\*/|//[^\n]*))+", data[:8192], re.S)
        notice = comments[0] if comments else b""
        for record, reference in self.entries:
            shared, a, b = compare(local, reference)
            if shared < 100 or a < 40 or b < 8:
                continue
            matches[record["project"]].append(
                dict(
                    **record,
                    credit_match=bool(
                        record["credit"] and record["credit"].encode() in notice
                    ),
                    exact_file=h == record["sha256"],
                    source_sha256=h,
                    shared=shared,
                    local_pct=a,
                    reference_pct=b,
                )
            )
        # A family must be unambiguous. Even an identical file can span releases.
        result = None
        if len(matches) == 1:
            candidates = next(iter(matches.values()))
            best = max(
                candidates,
                key=lambda x: (x["exact_file"], x["local_pct"] + x["reference_pct"]),
            )
            result = dict(**best, matching_references=len(candidates))
        self.cache[h] = result
        return result

    def evidence(self, src, files, root):
        hits = []
        for p in sorted(set(files) | {src}):
            if p.suffix.lower() not in (".c", ".cc", ".cpp", ".cxx"):
                continue
            hit = self.match(p)
            if hit:
                hits.append(
                    dict(**hit, source=str(p.relative_to(root)), direct=p == src)
                )
        return hits


def fragment(item):
    if item["identified"] or not item["eligible"]:
        return None
    hits = {x["source"]: x for g in item["proof"] for x in g.get("source_matches", [])}
    if len({x["project"] for x in hits.values()}) != 1:
        return None
    # A wrapper must include several matching source units, not just a header.
    if not any(x["direct"] for x in hits.values()) and len(hits) < 2:
        return None
    credited = all(x["credit_match"] or x["exact_file"] for x in hits.values())
    return dict(
        status="corroborated" if credited else "candidate",
        name=item["name"],
        family=next(iter(hits.values()))["project"],
        files=item["files"],
        matches=list(hits.values()),
    )
