"""Version evidence confined to the compilation of a retained archive member."""

import re

from .driver import digest
from .provenance import attach_facts

# Archive, source credential, signal, macro prefix, patch suffix.
PROFILES = {
    "libcprofiles.a": ("cprof_version.h","cprofiles","CPROF","PATCH"),
    "libmonkey.a": ("mk_info.h","monkey","MK","PATCH"),
    "libchunkio-static.a": ("cio_version.h","chunkio","CIO","PATCH"),
    "libcfl.a": ("cfl_version.h", "cfl", "CFL", "PATCH"),
    "libcmetrics.a": ("cmt_version.h", "cmetrics", "CMT", "PATCH"),
    "libctraces.a": ("ctr_version.h", "ctraces", "CTR", "PATCH"),
    "libcares.a": ("ares_version.h", "c-ares", "ARES", "PATCH"),
    "libonigmo-static.a": ("onigmo.h", "onigmo", "ONIGMO", "TEENY"),
    "libnghttp2.a": ("nghttp2ver.h", "nghttp2", "NGHTTP2", None),
    "libmpack-static.a": ("mpack.h", "mpack", "MPACK", "PATCH"),
    "libsimdutf-static.a": ("simdutf.h", "simdutf", "SIMDUTF", None),
    "libminiz.a": ("CMakeLists.txt", "miniz", "MINIZ", "CMAKE"),
    "libmsgpack-c-static.a": ("version_master.h", "msgpack-c", "MSGPACK", "REVISION"),
}


def read_version(text, prefix, suffix):
    if suffix is None:
        values = set(
            re.findall(
                r"^\s*#\s*define\s+" + prefix + r'_VERSION\s+"(\d+\.\d+\.\d+)"',
                text,
                re.M,
            )
        )
        return next(iter(values)) if len(values) == 1 else None
    parts = []
    for field in ("MAJOR", "MINOR", "PATCH" if suffix == "CMAKE" else suffix):
        if suffix == "CMAKE":
            key = "API" if field == "MAJOR" else field
            pattern = r"^\s*set\(" + prefix + "_" + key + r"_VERSION\s+([0-9]+)\s*\)"
        else:
            pattern = (
                r"^[ \t]*#[ \t]*define[ \t]+"
                + prefix
                + "_VERSION_"
                + field
                + r"[ \t]+([0-9]+)[ \t]*(?:/\*.*?\*/|//.*)?[ \t]*$"
            )
        values = set(re.findall(pattern, text, re.M))
        if len(values) != 1:
            return None
        parts.append(next(iter(values)))
    return ".".join(parts)


def hints(files, root):
    result = []
    for archive, (filename, name, prefix, suffix) in PROFILES.items():
        for p in set(files):
            if p.name != filename or (suffix == "CMAKE" and p.parent.name != "miniz"):
                continue
            version = read_version(p.read_text(errors="replace"), prefix, suffix)
            if version:
                result.append(
                    dict(
                        archive=archive,
                        name=name,
                        version=version,
                        path=str(p.relative_to(root)),
                        sha256=digest(p),
                    )
                )
    return sorted(result, key=lambda r: r["path"])


def enrich(manifest, static):
    for link in static.get("links", []):
        if link.get("binding") != "gcc-recorded":
            continue
        for path in link["delivery"]:
            row = manifest["files"][path]
            for signal in row.get("embedded", []):
                attach_facts(signal, link, row)
                name = signal["name"]
                if name == "oniguruma-compatible":
                    name = "onigmo"
                claims = [
                    x for x in link.get("version_headers", []) if x["name"] == name
                ]
                values = {x["version"] for x in claims}
                if len(values) == 1 and not signal.get("version"):
                    signal.update(
                        name=name,
                        version=next(iter(values)),
                        identification="defined-functions-and-recorded-build",
                        version_evidence=claims,
                    )
