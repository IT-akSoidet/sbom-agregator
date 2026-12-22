"""Reconcile GNU ld input sections, GCC depfiles and delivered ELF bytes."""

import hashlib
from . import inline
import json
import os
import re
import struct
from collections import defaultdict
from pathlib import Path

from ..binary.formats import parse_archive, parse_elf
from .driver import dependencies, digest, option
from .gnu_ld import GNUMapParser
from .headers import hints
from .provenance import source_fact, source_annotations
from .source_match import SourceCatalog, fragment


def sha(data):
    return hashlib.sha256(data).hexdigest()


def sections(data, *, by_size=False):
    elf = parse_elf(data)
    order = "<" if elf["byte_order"] == "little" else ">"
    wide = elf["class"] == 64
    header = struct.unpack_from(
        order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"), data, 16
    )
    fmt = struct.Struct(order + ("IIQQQQIIQQ" if wide else "IIIIIIIIII"))
    count = elf["section_headers"]
    if not count or count > 65536:
        raise ValueError("Missing or excessive ELF sections")
    rows = [fmt.unpack_from(data, header[5] + i * header[10]) for i in range(count)]
    index = rows[0][6] if header[12] == 65535 else header[12]
    if index >= count:
        raise ValueError("Invalid string table")
    off, size = rows[index][4:6]
    strings = data[off : off + size]
    result = {}
    for start, typ, flags, addr, offset, length, *_ in rows:
        stop = strings.find(b"\0", start)
        if stop < 0 or (typ != 8 and offset + length > len(data)):
            raise ValueError("Invalid ELF section")
        name = strings[start:stop].decode(errors="replace")
        if by_size:
            # GNU ld identifies an input section by name and byte count.
            # Equal-size duplicates must remain ambiguous even if flags differ.
            name = (name, length)
        if name in result:
            result[name] = None
            continue
        result[name] = dict(
            name=name[0] if by_size else name,
            section_type="PROGBITS" if typ == 1 else str(typ),
            allocation_flags=[
                n
                for mask, n in (
                    (1, "SHF_WRITE"),
                    (2, "SHF_ALLOC"),
                    (4, "SHF_EXECINSTR"),
                )
                if flags & mask
            ],
            address=addr,
            size=length,
            offset=offset,
        )
    return result


def code(s):
    return (
        s
        and s["section_type"] == "PROGBITS"
        and s["size"]
        and {"SHF_ALLOC", "SHF_EXECINSTR"} <= set(s["allocation_flags"])
    )


def slice_at(data, table, addr, length):
    matches = [
        s
        for s in table.values()
        if code(s)
        and s["address"] <= addr
        and addr + length <= s["address"] + s["size"]
    ]
    if len(matches) == 1:
        offset = matches[0]["offset"] + addr - matches[0]["address"]
        return data[offset : offset + length]


def local(root, path):
    p = (root / path).resolve()
    if not p.is_relative_to(root):
        raise ValueError(f"Outside evidence root: {path}")
    return p


def mapped(root, original, cwd, name):
    p = Path(os.path.normpath(Path(cwd) / name))
    if p.is_relative_to(original):
        return local(root, p.relative_to(original))


def attribution(stem, text):
    """Use explicit source credits in the leading comment, never arbitrary links."""
    header = re.match(r"\s*/\*(.*?)(?:\*/|\Z)", text, re.S)
    if not header:
        return None, None
    lines = [x.strip(" *\t") for x in header[1].splitlines() if x.strip(" *\t")]
    found = {}
    for i, line in enumerate(lines[:12]):
        repo = re.fullmatch(
            r"(Code taken from )?https://github\.com/([\w.-]+)/([\w.-]+)(?:/tree/[\w.-]+|/blob/[\w.-]+/([\w./-]+))?/?",
            line,
        )
        if repo and (not i or repo[1]):
            if repo[4] and not repo[4].endswith((".c", ".cc", ".cpp", ".h")):
                continue
            name = repo[3].removesuffix(".git")
            if name.strip(".-") and name not in ("LICENSE", "COPYRIGHT"):
                if name.casefold() in found and found[name.casefold()][1] != line:
                    return None, None
                found[name.casefold()] = (name, line)
        part = re.fullmatch(
            r"This file is part of [`']*([\w.+-]+?)['`]*(?:\.|, .*)", line
        )
        if part:
            found.setdefault(part[1].casefold(), (part[1], line))
        credit = re.fullmatch(r"([\w.-]+) was written by ([\w .-]+),.*", line)
        if credit and credit[1].casefold() == stem.casefold():
            found[stem.casefold()] = (credit[1], line.split(",")[0])
    return next(iter(found.values())) if len(found) == 1 else (None, None)


def version_info(src, files, active, root):
    parts = src.relative_to(root).parts
    markers = {
        "third_party",
        "third-party",
        "vendor",
        "vendored",
        "external",
        "deps",
        "contrib",
    }
    indices = [i for i, x in enumerate(parts[:-1]) if x.lower() in markers]
    if not indices:
        return
    i = indices[-1] + 1
    base = root.joinpath(*parts[:i])
    owner = (
        parts[i]
        if i < len(parts) - 1 and parts[i] not in ("src", "source", "lib", "include")
        else None
    )
    if owner:
        base = base / owner
    names = [src.stem.lower()]
    if owner:
        names.append(owner.lower())
    claims = []
    for p in files:
        if not p.is_relative_to(base) or p.suffix.lower() not in (
            ".h",
            ".c",
            ".cc",
            ".cpp",
            ".hpp",
            ".hh",
        ):
            continue
        lines = p.read_text(errors="replace").splitlines()
        for line_no, line in enumerate(lines, 1):
            m = re.fullmatch(
                r'\s*#\s*define\s+([A-Za-z0-9_]+)_VERSION\s+"([0-9][^"\s]*)"\s*(?://.*|/\*.*\*/)?',
                line,
            )
            if not m:
                continue
            name = m[1].lower()
            if not any(
                n == name or n.startswith(name + "_") or n.startswith(name + "-")
                for n in names
            ):
                continue
            spelling = f'#define {m[1]}_VERSION "{m[2]}"'
            if active is not None and spelling not in active:
                continue
            claims.append(
                dict(
                    name=name,
                    version=m[2],
                    origin=str(p.relative_to(root)),
                    line=line_no,
                    method="active-macro" if active is not None else "source-macro",
                )
            )
    if owner:
        for p in files:
            if p.parent != base:
                continue
            val = ""
            if p.name == "VERSION":
                val = p.read_text().strip()
            elif p.name == "package.json":
                try:
                    meta = json.loads(p.read_bytes())
                    if isinstance(meta, dict) and meta.get("name") == owner:
                        val = meta.get("version", "")
                except ValueError:
                    pass
            elif p.name in ("CMakeLists.txt", "configure.ac"):
                match = re.search(
                    r"(?im)^\s*(?:project\(\s*"
                    + re.escape(owner)
                    + r"\s+VERSION\s+|AC_INIT\(\s*\[?"
                    + re.escape(owner)
                    + r"\]?\s*,\s*\[?)([0-9][a-zA-Z0-9.+~-]*)[\s)\],]",
                    p.read_text(errors="replace"),
                )
                if match:
                    val = match[1]
            if isinstance(val, str) and re.fullmatch(r"[0-9][a-zA-Z0-9.+~-]*", val):
                claims.append(
                    dict(
                        name=owner.lower(),
                        version=val,
                        origin=str(p.relative_to(root)),
                        method="metadata",
                    )
                )
    origin, citation = attribution(src.stem, src.read_text(errors="replace")[:2048])
    return dict(
        origin=origin,
        citation=citation,
        base=str(base.relative_to(root)),
        stem=src.stem.lower(),
        owner=owner,
        claims=claims,
    )


def analyze(
    root, trace, payload, paths, allow_reconstructed=False, source_catalog=None, upstream=False
):
    catalog = SourceCatalog(source_catalog) if source_catalog else None
    root, trace, payload = root.resolve(), trace.resolve(), payload.resolve()
    captured = (trace / "checksums.json").is_file()
    if captured:
        checks = json.loads(local(trace, "checksums.json").read_text())
        actual = {
            str(p.relative_to(trace)): digest(local(trace, p))
            for d in ("commands", "maps", "originals")
            for p in (trace / d).iterdir()
        }
        actual["root"] = digest(local(trace, "root"))
        if checks != actual:
            raise ValueError("Build evidence changed")
        original = Path(local(trace, "root").read_text())
    else:
        original = Path(
            os.path.commonpath(
                [local(trace, p).read_text().strip() for p in trace.glob("*.cwd")]
            )
        )
        # Common link working directory may be below the project root.
        for parent in (original, *original.parents):
            if parent.name == root.name:
                original = parent
                break
    commands = [
        json.loads(local(trace, p).read_text())
        for p in sorted((trace / "commands").glob("*.json"))
    ]
    aliases = defaultdict(list)
    units = defaultdict(list)
    skipped = []

    def path(c, n):
        return mapped(root, original, c["cwd"], n)

    for c in commands:
        a = c["argv"]
        out = option(a, "-o") or c.get("output")
        if "-c" not in a or not out:
            continue
        obj = path(c, out)
        if not obj or not obj.is_file():
            continue
        units[obj].append(c)
        aliases[digest(obj)].append(obj)

    header_cache = {}
    candidates = {}

    def unit(obj):
        if len(units[obj]) != 1:
            return
        c = units[obj][0]
        dep = c.get("dep") or option(c["argv"], "-MF")
        d = path(c, dep) if dep else None
        if not d or not d.is_file():
            return
        names = dependencies(d)
        if not names:
            return
        src = path(c, names[0])
        if (
            not src
            or not src.is_file()
            or not any(
                path(c, n) == src
                for n in c["argv"]
                if n.endswith((".c", ".cc", ".cpp", ".C", ".cxx"))
            )
        ):
            return
        files = [p for n in names if (p := path(c, n)) and p.is_file()]
        if captured:

            def key(p):
                return str(original / p.relative_to(root))

            if (
                c.get("outputs", {}).get(key(obj)) != digest(obj)
                or c.get("dep_hash") != digest(d)
                or c.get("inputs", {}).get(key(src)) != digest(src)
                or any(c.get("files", {}).get(key(p)) != digest(p) for p in files)
            ):
                raise ValueError("Changed compilation inputs: " + str(obj))
            for n, h in c.get("files", {}).items():
                p = path(c, n)
                if p and p.name in (
                    "VERSION",
                    "README.md",
                    "CMakeLists.txt",
                    "configure.ac",
                    "package.json",
                ):
                    if digest(p) != h:
                        raise ValueError("Changed version metadata")
                    files.append(p)
        ident = version_info(
            src, files, c.get("active", []) if captured else None, root
        )
        if upstream and captured and ident:
            for claim in ident["claims"]:
                if claim["method"] == "active-macro":
                    claim["sha256"] = digest(root / claim["origin"])
            if "source_repository" in c:
                ident["repository"] = c["source_repository"]
        header_hints = hints(files, root) if captured else []
        fact = source_fact(src, files, root) if captured else None
        signatures = list(inline.signatures(src, files, root, c.get("active", []))) if captured else []
        hints_for_review = list(inline.candidates(src, files, root, header_cache)) if captured else []
        if hints_for_review:
            ident = ident or {"headers_only": True}
            ident["header_candidates"] = hints_for_review
        for signature in signatures if upstream else ():
            owner = c.get("input_repositories", {}).get(key(root / signature["header"]))
            if owner:
                signature["repository"] = owner
        if signatures:
            ident = ident or {"headers_only": True}
            ident["inline_signatures"] = signatures
        if fact:
            ident = ident or {"headers_only": True}
            ident["source_fact"] = fact
        if not ident and header_hints:
            ident = {"headers_only": True}
        if ident:
            if upstream and header_hints and "source_repository" in c:
                ident["source_repository"] = c["source_repository"]
            if header_hints:
                ident["version_headers"] = header_hints
            if captured and not ident.get("headers_only"):
                base = root / ident["base"]
                co = c.get("checkout")
                ident["source_annotations"] = source_annotations(
                    src, files, base, co if co and path(c, co["folder"]) == base else None
                )
            if catalog and captured and not ident.get("headers_only"):
                ident["source_matches"] = catalog.evidence(src, files, root)
            checkout = c.get("checkout")
            if (
                captured
                and checkout
                and ident.get("owner")
                and path(c, checkout["folder"]) == root / ident["base"]
            ):
                for tag in checkout["tags"]:
                    if re.fullmatch(
                        r"v?[0-9]+(?:[.][0-9]+)+(?:[-+~][a-zA-Z0-9.+~-]+)?", tag
                    ):
                        ident["claims"].append(
                            dict(
                                name=ident["owner"].lower(),
                                version=tag.removeprefix("v"),
                                method="clean-tag",
                                origin=checkout["commit"],
                                tag=tag,
                            )
                        )
            return dict(
                **ident,
                source=str(src.relative_to(root)),
                source_sha256=digest(src),
                depfile=str(d.relative_to(root)),
                depfile_sha256=digest(d),
                object=str(obj.relative_to(root)),
                object_sha256=digest(obj),
            )

    proofs = []
    groups = []
    links = []
    archives = {}
    if not captured and (trace / "objects.sha256").is_file():
        for line in local(trace, "objects.sha256").read_text().splitlines():
            h, n = line.split("  ", 1)
            if digest(local(root, n)) != h:
                raise ValueError("Changed imported input " + n)
    delivered_hashes = {digest(local(payload, n.lstrip("/"))) for n in paths}
    related = delivered_hashes | {
        x
        for c in commands
        if c.get("kind") == "strip"
        and delivered_hashes.intersection(c["outputs"].values())
        for x in c["inputs"].values()
    }
    for c in commands:
        args = c["argv"]
        mp = next(
            (x.split("-Map,", 1)[1].split(",")[0] for x in args if "-Map," in x), None
        )
        if captured:
            mp = c.get("map")
        if not mp or not option(args, "-o"):
            continue
        m = local(trace, ("maps/" if captured else "") + Path(mp).name)
        if not m.is_file():
            skipped.append(dict(file=m.name, reason="missing map"))
            continue
        out = path(c, option(args, "-o"))
        if out is None:
            skipped.append(dict(file=m.name, reason="unmapped output"))
            continue
        raw = m.read_bytes()
        dest_key = str(original / out.relative_to(root))
        inputs = c.get("inputs", {})
        prehash = c.get("outputs", {}).get(dest_key)
        if captured:
            if prehash not in related:
                skipped.append(
                    dict(
                        file=m.name,
                        output=out.name,
                        output_sha256=prehash,
                        reason="no delivered output with this hash or recorded strip",
                    )
                )
                continue
            if c.get("map_sha256") != sha(raw) or not prehash:
                raise ValueError("Missing GCC map binding")
            for n, h in inputs.items():
                p = path(c, n)
                if not p or digest(p) != h:
                    raise ValueError("Changed link input " + n)
            saved = local(trace, "originals/" + prehash)
            if saved.is_file():
                out = saved
        if not out.is_file():
            skipped.append(dict(file=str(m.name), reason="missing link output"))
            continue
        pre = out.read_bytes()
        if captured and sha(pre) != prehash:
            raise ValueError("Changed linker output")
        ts = sections(pre)
        stripped = {
            h
            for e in commands
            if e.get("kind") == "strip" and sha(pre) in e["inputs"].values()
            for k, h in e["outputs"].items()
            if e["inputs"].get(k) == sha(pre)
            or (e.get("output") and len(e["inputs"]) == 1)
        }
        deliveries = []
        for n in paths:
            after = local(payload, n.lstrip("/")).read_bytes()
            if captured and sha(after) not in stripped | {sha(pre)}:
                continue
            st = sections(after)
            if not code(ts.get(".text")) or not code(st.get(".text")):
                continue
            if any(
                slice_at(pre, ts, s["address"], s["size"])
                != slice_at(after, st, s["address"], s["size"])
                or slice_at(after, st, s["address"], s["size"]) is None
                for s in ts.values()
                if code(s)
            ):
                continue
            deliveries.append((n, after, st))
        if not deliveries:
            skipped.append(dict(file=m.name, reason="no matching delivery"))
            continue
        if not captured and len(deliveries) != 1:
            skipped.append(dict(file=m.name, reason="ambiguous delivery"))
            continue
        links.append(
            dict(
                delivery=[n for n, _, _ in deliveries],
                input_sha256=inputs,
                map=m.name,
                sha256=sha(raw),
                binary_sha256=sha(pre),
                argv=args,
                cwd=c["cwd"],
                binding="gcc-recorded" if captured else "reconstructed",
            )
        )
        found = {}
        checked_metadata = set()
        for record in GNUMapParser().parse(raw).records:
            d = record.data
            if (
                record.kind != "input-section"
                or d["disposition"] != "retained"
                or not d["size"]
            ):
                continue
            f = d["file"]
            container = path(c, f.get("archive", f.get("path")))
            if not container or not container.is_file():
                continue
            if captured and str(original / container.relative_to(root)) not in inputs:
                continue
            obj = container
            if "member" in f:
                if container not in archives:
                    members = defaultdict(list)
                    for item in parse_archive(container.read_bytes())["members"]:
                        members[item["name"]].append(item["sha256"])
                    archives[container] = members
                hashes = archives[container][f["member"]]
                if len(hashes) != 1 or len(aliases[hashes[0]]) != 1:
                    continue
                obj = aliases[hashes[0]][0]
            if obj not in units:
                continue
            if obj not in found:
                found[obj] = (unit(obj), sections(obj.read_bytes(), by_size=True))
            info, table = found[obj]
            s = table.get((d["section"], d["size"]))
            metadata_archive = (
                captured and container.name == "libmsgpack-c-static.a" and "member" in f
            )
            if (
                (not info and not metadata_archive)
                or not code(s)
                or s["size"] != d["size"]
            ):
                continue
            chunk = slice_at(pre, ts, d["address"], d["size"])
            if chunk is None:
                continue
            for n, after, st in deliveries:
                if chunk != slice_at(after, st, d["address"], d["size"]):
                    continue
                # msgpack records its version in a separate archive member.
                # Require retained code from this exact archive, but never
                # report version.c.o itself as a retained object.
                if metadata_archive and container not in checked_metadata:
                    checked_metadata.add(container)
                    refs = archives[container].get("version.c.o", [])
                    if len(refs) == 1 and len(aliases[refs[0]]) == 1:
                        version_obj = aliases[refs[0]][0]
                        vinfo = unit(version_obj) or {}
                        for hint in vinfo.get("version_headers", []):
                            if hint["archive"] == container.name:
                                links[-1].setdefault("version_headers", []).append(
                                    dict(
                                        **hint,
                                        member=f["member"],
                                        line=record.line_start,
                                        metadata_member="version.c.o",
                                        metadata_object_sha256=refs[0],
                                        archive_sha256=digest(container),
                                        delivery_sha256=sha(after),
                                    )
                                )
                if not info:
                    continue
                for hint in info.get("version_headers", []):
                    if "member" in f and hint["archive"] == container.name:
                        proof = dict(name=hint["name"], version=hint["version"],
                                     header_sha256=hint["sha256"], source_sha256=info["source_sha256"],
                                     object_sha256=digest(obj), delivery_sha256=sha(after))
                        if "source_repository" in info:
                            proof["repository"] = info["source_repository"]
                        header_proofs = links[-1].setdefault("header_sources", [])
                        if proof not in header_proofs:
                            header_proofs.append(proof)
                        evidence = links[-1].setdefault("version_headers", [])
                        if not any(
                            all(old[k] == v for k, v in hint.items())
                            for old in evidence
                        ):
                            evidence.append(
                                dict(
                                    **hint,
                                    member=f["member"],
                                    line=record.line_start,
                                    object_sha256=digest(obj),
                                    delivery_sha256=sha(after),
                                )
                            )
                fact = info.get("source_fact")
                if fact and "member" in f and fact["archive"] == container.name:
                    facts = links[-1].setdefault("source_facts", [])
                    proof = dict(**fact, member=f["member"], object_sha256=digest(obj),
                                 delivery_sha256=sha(after))
                    if proof not in facts:
                        facts.append(proof)
                for hint in info.get("header_candidates", []):
                    candidates[n, info["object"], hint["header"]] = dict(
                        **hint, binary=n, object_sha256=info["object_sha256"])
                for hint in info.get("inline_signatures", []):
                    if inline.retained(hint, obj.read_bytes(), s, chunk):
                        proofs.append(dict(
                            **hint, binary=n, source=info["source"], source_sha256=info["source_sha256"],
                            object=info["object"], object_sha256=info["object_sha256"],
                            depfile=info["depfile"], depfile_sha256=info["depfile_sha256"],
                            link=links[-1]["sha256"], member=f["raw"], line=record.line_start,
                            section=s, linked_address=d["address"], linked_sha256=sha(chunk),
                            delivery_sha256=sha(after), binding=links[-1]["binding"],
                        ))
                if info.get("headers_only"):
                    continue
                groups.append(
                    dict(
                        **info,
                        binary=n,
                        link=links[-1]["sha256"],
                        member=f["raw"],
                        line=record.line_start,
                        section=s,
                        linked_address=d["address"],
                        linked_sha256=sha(chunk),
                        delivery_sha256=sha(after),
                        binding=links[-1]["binding"],
                    )
                )
    # A family may span multiple units. Group only within the same source copy.
    bundles = defaultdict(list)
    for g in groups:
        family = {
            x["name"]
            for other in groups
            if other["base"] == g["base"] and other["binary"] == g["binary"]
            for x in other["claims"]
            if g["stem"] == x["name"] or g["stem"].startswith(x["name"] + "_")
        }
        name = (
            next(iter(family))
            if len(family) == 1
            else g["origin"] or g["owner"] or g["stem"]
        )
        bundles[g["base"], name, g["citation"] if not family else None].append(g)
    results = []
    for (base, name, citation), items in sorted(
        bundles.items(), key=lambda x: (x[0][0], x[0][1], x[0][2] or "")
    ):
        # Distinct copies and disjoint builds must not inherit each other's claims.
        builds = defaultdict(list)
        for g in items:
            builds[g["binary"]].append(g)
        partitions = defaultdict(list)
        for subset in builds.values():
            vs = tuple(
                sorted(
                    {
                        x["version"]
                        for g in subset
                        for x in g["claims"]
                        if x["name"] == name.lower()
                    }
                )
            )
            copy = tuple(
                sorted(
                    (g["source"], g["source_sha256"], g["object_sha256"])
                    for g in subset
                )
            )
            partitions[vs, copy].extend(subset)
        for (vs, _), items in partitions.items():
            versions = list(vs)
            results.append(
                dict(
                    name=name,
                    base=base,
                    citation=citation,
                    version=versions[0] if len(versions) == 1 else None,
                    versions=versions,
                    files=sorted({g["binary"] for g in items}),
                    proof=items,
                    identified=bool(
                        versions or any(g["owner"] or g["origin"] for g in items)
                    ),
                    eligible=captured or allow_reconstructed,
                )
            )
    if catalog:
        for item in results:
            candidate = fragment(item)
            if candidate:
                item["fragment"] = candidate
    for item in results:
        if item["eligible"] and not item["identified"]:
            origins = set()
            for source in {x["source"] for x in item["proof"]}:
                text = local(root, source).read_text(errors="replace")[:512]
                match = re.match(
                    r"/\* Generated by the protocol buffer compiler.*?\*/\s*/\* Generated from: ([\w./-]+\.proto) \*/",
                    text,
                )
                if match:
                    origins.add(match[1])
            if len(origins) == 1 and len({x["source"] for x in item["proof"]}) == 1:
                item["generated_from"] = next(iter(origins))
    results.extend(inline.components(proofs))
    covered = {n for link in links for n in link["delivery"]}
    for entry in skipped:
        entry["classification"] = (
            "excluded"
            if (
                captured
                and entry.get("output_sha256")
                and set(paths) == covered
                and entry["output"] not in {Path(n).name for n in paths}
            )
            else "review"
        )
    transforms = [
        e
        for e in commands
        if e.get("kind") == "strip" or Path(e["argv"][0]).name == "strip"
    ]
    return dict(
        **({"catalog_sha256": catalog.sha256} if catalog else {}),
        header_candidates=list(candidates.values()),
        transformations=transforms,
        links=links,
        skipped=skipped,
        components=results,
        commands=len(commands),
        recorded=captured,
    )
