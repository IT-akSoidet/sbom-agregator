"""Offline, conservative coordinate profiles. Raw input is always retained.

Unknown ecosystem profiles and ambiguous CPE bindings are candidates only.
This is deliberately not a replacement for packageurl/CPE specification suites.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, replace
from urllib.parse import quote, unquote


def _decode(value):
    if re.search(r"%(?![0-9a-fA-F]{2})", value):
        raise ValueError("Invalid percent escape")
    value = unquote(value, errors="strict")
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Control character in coordinate")
    return value


@dataclass(frozen=True)
class Purl:
    raw: str
    type: str
    namespace: tuple[str, ...]
    name: str
    version: str | None
    qualifiers: tuple[tuple[str, str], ...]
    subpath: tuple[str, ...]

    @property
    def family(self):
        # A custom repository can supply a different package with the same name.
        origin = tuple((k, v) for k, v in self.qualifiers if k in {"repository_url", "vcs_url", "download_url"})
        return (self.type, self.namespace, self.name, origin)

    @property
    def canonical(self):
        enc = lambda s: quote(s, safe="-._~")
        path = "/".join(enc(p) for p in (*self.namespace, self.name))
        result = "pkg:" + self.type + "/" + path
        if self.version is not None:
            result += "@" + enc(self.version)
        if self.qualifiers:
            result += "?" + "&".join(k + "=" + enc(v) for k, v in self.qualifiers)
        if self.subpath:
            result += "#" + "/".join(enc(p) for p in self.subpath)
        return result

    @property
    def merge_eligible(self):
        supported = {"deb", "rpm", "github", "gitlab", "npm", "maven", "pypi", "golang", "nuget", "cargo", "conan", "generic"}
        if self.type not in supported:
            return False
        if self.type == "generic":
            # pkg:generic/foo@1 alone is only a spelling of name + version.
            return bool(self.namespace or any(k in {"repository_url", "vcs_url"} for k, _ in self.qualifiers))
        if self.type in {"deb", "rpm", "github", "gitlab", "maven", "golang"}:
            return bool(self.namespace)
        return True


def parse_purl(raw: str) -> Purl:
    if not isinstance(raw, str) or not raw.startswith("pkg:") or raw != raw.strip():
        raise ValueError("Expected an exact pkg: coordinate")
    body = raw[4:]
    if body.count("#") > 1 or body.count("?") > 1:
        raise ValueError("Ambiguous PURL delimiters")
    body, mark, sub = body.partition("#")
    body, query_mark, query = body.partition("?")
    ecosystem, slash, path = body.partition("/")
    ecosystem = ecosystem.lower()
    if not slash or not re.fullmatch(r"[a-z][a-z0-9.+-]*", ecosystem):
        raise ValueError("Invalid package type")
    path, at, version = path.rpartition("@") if "@" in path else (path, "", "")
    parts = tuple(_decode(p) for p in path.split("/"))
    if not parts or any(not p or "/" in p or p in {".", ".."} for p in parts):
        raise ValueError("Invalid package path")
    namespace, name = parts[:-1], parts[-1]
    if ecosystem == "pypi":
        name = re.sub(r"[-_.]+", "-", name).lower()
    elif ecosystem in {"github", "nuget"}:
        namespace, name = tuple(p.lower() for p in namespace), name.lower()
    qualifiers = {}
    if query_mark:
        if not query:
            raise ValueError("Empty qualifier query")
        for item in query.split("&"):
            key, eq, value = item.partition("=")
            key = _decode(key).lower()
            if not eq or not re.fullmatch(r"[a-z][a-z0-9._-]*", key) or key in qualifiers or not value:
                raise ValueError("Invalid or repeated qualifier")
            qualifiers[key] = _decode(value)
    subpath = tuple(_decode(p) for p in sub.split("/") if p and p != ".") if mark else ()
    if any(p == ".." or "/" in p for p in subpath):
        raise ValueError("Unsafe subpath")
    if at and not version:
        raise ValueError("Empty version")
    return Purl(raw, ecosystem, namespace, name, _decode(version) if at else None,
                tuple(sorted(qualifiers.items())), subpath)


def parse_cpe(raw: str):
    """Accept exact CPE 2.3 formatted strings; preserve case/escape distinctions."""
    if not isinstance(raw, str) or not raw.startswith("cpe:2.3:"):
        raise ValueError("Only CPE 2.3 formatted strings have a comparison profile")
    parts = re.split(r"(?<!\\):", raw)
    if len(parts) != 13 or parts[2] not in {"a", "o", "h"} or any(not p for p in parts[2:]):
        raise ValueError("Invalid CPE 2.3 field count or part")
    # Wildcards/escapes have complex matching semantics: never silently equate.
    exact = all(not any(c in value for c in "*?\\") and value != "-" for value in parts[3:6])
    return {"raw": raw, "family": tuple(parts[2:5]), "version": parts[5], "exact": exact,
            "fields": tuple(parts[2:])}


SENTINELS = frozenset({"unknown", "undefined", "noassertion", "unspecified", "n/a", "latest", "none", "null", ""})


def version_kind(text: str, purl_type: str | None = None, properties=(), *, legacy=False):
    if not legacy and text.strip().casefold() in SENTINELS:
        return "unknown"
    props = [(str(p.get("name", "")).lower(), str(p.get("value", ""))) for p in properties if isinstance(p, dict)]
    if re.match(r"^\s*(?:[<>=~^*]|(?:v?\d+\.)*[xX*](?:\.|$))", text) or any(
            ("versionspecifier" in k and v.strip()) or ("minimum" in k and v == text) for k, v in props):
        return "constraint"
    if any(("abi" in k or "api" in k) and v == text for k, v in props):
        return "abi-api"
    if purl_type in {"deb", "rpm"}:
        return "distro-binary"
    if purl_type in {"github", "gitlab"}:
        return "git-reference"
    return "upstream-declared" if purl_type and purl_type != "generic" else "tool-reported"


def deb_version(value: str, qualifier: str | None = None) -> str:
    """Compare explicit Debian epochs numerically without losing the revision."""
    epoch, sep, body = value.partition(":")
    if not sep:
        epoch, body = qualifier or "0", value
    if not re.fullmatch(r"[0-9]+", epoch) or not body:
        raise ValueError("Invalid Debian epoch or version")
    epoch = epoch.lstrip("0") or "0"
    if qualifier is not None and (not re.fullmatch(r"[0-9]+", qualifier)
                                  or (qualifier.lstrip("0") or "0") != epoch):
        raise ValueError("Invalid or contradictory Debian epoch qualifier")
    if body.strip().casefold() in SENTINELS:
        raise ValueError("Missing Debian release")
    return body if epoch == "0" and ":" not in body else epoch + ":" + body


def normalize_deb(purl: Purl) -> Purl:
    """Use one full version in the coordinate. Preserve the source in raw."""
    if purl.type != "deb":
        return purl
    qualifier = dict(purl.qualifiers).get("epoch")
    if not purl.version or version_kind(purl.version, "deb") != "distro-binary":
        if qualifier is not None:
            raise ValueError("Debian epoch without concrete version")
        return purl
    return replace(purl, version=deb_version(purl.version, qualifier),
                   qualifiers=tuple(q for q in purl.qualifiers if q[0] != "epoch"))
