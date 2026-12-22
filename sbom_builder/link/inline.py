"""Conservative signatures for header implementations, independent of path layout."""
import re
from collections import defaultdict
from .driver import digest

# Each profile requires both API patterns and every machine-code marker.
PROFILES = {
    "uthash.h": (r"HASH_ADD\w*", r"HASH_FIND\w*", (0xa0111fe1, 0xfeedbeef)),
    "binaryfusefilter.h": (
        r"binary_fuse(?:8|16)_allocate", r"binary_fuse(?:8|16)_populate",
        (0xff51afd7ed558ccd, 0xc4ceb9fe1a85ec53, 0xbf58476d1ce4e5b9, 0x94d049bb133111eb),
    ),
}


def clean(path):
    text = path.read_text(errors="replace")
    return re.sub(r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"', ' ', text, flags=re.S)


def signatures(src, files, root, active):
    candidates = defaultdict(set)
    for path in files:
        if path.name in PROFILES:
            candidates[path.name].add(path)
    for filename, paths in sorted(candidates.items()):
        if len(paths) != 1:
            continue
        header, = paths
        first, second, markers = PROFILES[filename]
        body, calls = clean(header), clean(src)
        if not all(re.search(r'\b' + hex(m) + r'[ul]*\b', body, re.I) for m in markers):
            continue
        api = []
        for pattern in (first, second):
            names = set(re.findall(r'\b(' + pattern + r')\s*\(', calls))
            api.append(sorted(n for n in names if re.search(
                r'(?:#\s*define\s+|static\s+inline\s+\w+\s+)' + n + r'\s*\(', body)))
        if not all(api):
            continue
        versions = set(re.findall(r'(?m)^\s*#\s*define\s+' + header.stem.upper()
                                  + r'_VERSION\s+(\d+(?:\.\d+)+)\s*$', body))
        versions = {v for v in versions if f"#define {header.stem.upper()}_VERSION {v}" in active}
        yield dict(header=str(header.relative_to(root)), header_sha256=digest(header),
                   name=header.stem, calls=api, markers=list(markers),
                   version=next(iter(versions)) if len(versions) == 1 else None)


def retained(hint, obj, section, linked):
    start = section["offset"]
    raw = obj[start:start + section["size"]]
    for m in hint["markers"]:
        token = m.to_bytes(4 if m < 2**32 else 8, "little" if obj[5] == 1 else "big")
        pos = raw.find(token)
        while pos >= 0 and not linked.startswith(token, pos):
            pos = raw.find(token, pos + 1)
        if pos < 0:
            return False
    return True


def components(proofs):
    grouped = defaultdict(list)
    for p in proofs:
        grouped[p["header"], p["header_sha256"], p["version"]].append(p)
    for (header, _, version), group in sorted(grouped.items()):
        yield dict(name=group[0]["name"], base=header, citation=None, version=version,
                   versions=[version] if version else [], files=sorted({p["binary"] for p in group}),
                   proof=group, identified=True, eligible=True, implementation="header")


def candidates(src, files, root, cache):
    """Generic discoveries for review only. A call may be compiled out."""
    calls = None
    for header in sorted(set(files)):
        if (header.name in PROFILES or header.suffix not in {".h", ".hpp", ".hxx"}
                or not {"third_party", "third-party", "vendor", "vendored", "external"}
                .intersection(header.relative_to(root).parts)):
            continue
        if header not in cache:
            body = clean(header)
            cache[header] = set(re.findall(
                r"(?m)^[ \t]*(?:#\s*define[ \t]+|static[ \t]+inline[ \t]+[\w *]+?[ \t*])"
                r"([a-zA-Z_]\w{3,})\(", body))
        if cache[header]:
            if calls is None:
                calls = set(re.findall(r"\b([a-zA-Z_]\w+)\s*\(", clean(src)))
            used = calls & cache[header]
            if used:
                yield dict(header=str(header.relative_to(root)), header_sha256=digest(header),
                           calls=sorted(used), source=str(src.relative_to(root)))
