"""Linker retention and exact whole-function matches. Never infer a provider from -l alone."""
from __future__ import annotations

from collections import defaultdict
import hashlib
from pathlib import Path, PurePosixPath
import posixpath

from ..binary.formats import parse_archive, parse_elf
from ..ledger import read_json
from ..link.capture import load_capture
from ..link.gnu_ld import GNUMapParser
from .embedded import _functions


def sha(data):
    return hashlib.sha256(data).hexdigest()


class Names:
    def __init__(self, prefixes):
        self.prefixes = tuple(p.encode("ascii") for p in prefixes)

    def __contains__(self, name):
        return name.isascii() and name.startswith(self.prefixes)


def binding(capture, map_path, output_hash):
    """Reuse the sealed direct GNU ld capture, including identities of its inputs."""
    data = load_capture(capture)["data"]
    raw = Path(map_path).read_bytes()
    if (not data["inputs_unchanged"] or data["output"]["sha256"] != output_hash
            or data["map"]["sha256"] != sha(raw)):
        raise ValueError("Map, capture or ELF hash mismatch")
    inputs = read_json(Path(capture)/"run.json")["inputs"]
    by_path = {i["path"]["resolved_path"]:i["sha256"] for i in inputs}
    retained = defaultdict(list)
    map_sha = sha(raw)
    for record in GNUMapParser().parse(raw).records:
        d = record.data
        if record.kind != "input-section" or d["disposition"] != "retained" or not d["size"]:
            continue
        origin = d["file"]
        if "archive" not in origin or not d["section"].startswith(".text"):
            continue
        path = posixpath.normpath(posixpath.join(data["logical_cwd"],origin["archive"]))
        if path in by_path:
            retained[by_path[path],origin["member"]].append({
                "address":d["address"],"size":d["size"],"section":d["section"],
                "line":record.line_start,"map_sha256":map_sha,"command_id":data["command_id"]})
    return retained


def compare(binary, archive, prefixes, objects, retained=None):
    """Check defined functions against the exact bytes of an unambiguous archive member."""
    names = Names(prefixes)
    final, _ = _functions(binary,parse_elf(binary),names)
    ahash = sha(archive)
    info = parse_archive(archive)
    if info["thin"]:
        raise ValueError("Static proof requires a captured, non-thin archive")
    matches = []
    for member in info["members"]:
        if member["format"] != "ELF" or member["name"] in info["duplicate_member_names"]:
            continue
        start = member["data_byte_offset"]
        obj = archive[start:start+member["size"]]
        elf = parse_elf(obj)
        if elf["elf_type"] != 1:
            continue
        functions, sections = _functions(obj,elf,names)
        parts = []
        for fn, locations in sorted(functions.items()):
            if len(locations)!=1 or len(final.get(fn,()))!=1:
                continue
            (_, off, length), = locations
            (addr, pos, size), = final[fn]
            if length != size or length < 32 or obj[off:off+length] != binary[pos:pos+length]:
                continue
            proof = {"function":fn,"size":size,"object_offset":off,"elf_offset":pos,
                     "sha256":sha(binary[pos:pos+size])}
            for section in (retained or {}).get((ahash,member["name"]),[]):
                delta = addr-section["address"]
                # Require the mapped executable input section at this offset to
                # match the recorded length, not just a similarly named symbol.
                if 0 <= delta <= section["size"]-size and any(
                        kind == 1 and flags & 6 == 6 and section["size"] == n and offset+delta == off
                        for _,kind,flags,_,offset,n,*_ in sections):
                    proof["retained"] = section
            parts.append(proof)
        if parts:
            matches.append({"member":member["name"],"member_sha256":member["sha256"],
                            "archive_offset":start,"objects":sorted(objects.get(member["sha256"],[])),
                            "functions":parts})
    strong = [f for m in matches if m["objects"] for f in m["functions"]]
    if any("retained" in f for m in matches for f in m["functions"]):
        status = "map-and-bytes"
    elif len({p["sha256"] for p in strong}) >= 2 and max(p["size"] for p in strong) >= 64:
        status = "object-bytes"
    else:
        status = "insufficient"
    return {"archive_sha256":ahash,"elf_sha256":sha(binary),"status":status,"members":matches}


# Recognition rules, not a component list. A rule is active only if the corresponding
# archive was on the recorded linker command and its ELF has defined functions.
RULES = {"libmaxminddb.a":("libmaxminddb",["MMDB_"]),
         "libsqlite3.a":("sqlite",["sqlite3_"]), "librdkafka.a":("librdkafka",["rd_kafka_"]),
         "libssl.a":("openssl",["SSL_","TLS_"]),"libcrypto.a":("openssl",["EVP_","OPENSSL_","OpenSSL_"]),
         "libz.a":("zlib",["inflate","deflate","zlib","gz"]), "libcares.a":("c-ares",["ares_"]),
         "libonigmo-static.a":("onigmo",["onig_"]), "libxxhash.a":("xxhash",["XXH"]),
         "libstemmer.a":("libstemmer",["sb_stemmer_"])}


def check_inputs(root, files, captured, bindings, external=None):
    """Match only paths and hashes inside the selected binary build context."""
    objects = defaultdict(list)
    for path, digest in captured.items():
        if path.endswith(".o"):
            objects[digest].append(path)
    results = []
    for path, row in files.items():
        link = row.get("link")
        if not link:
            continue
        cwd = PurePosixPath(link["path"]).parents[2]
        binary = None
        for arg in link["archive_arguments"]:
            rule = RULES.get(PurePosixPath(arg).name)
            if not rule:
                continue
            library, prefixes = rule
            record = {"target":path,"library":library,"argument":arg,"status":"archive-unavailable",
                      "elf_sha256":row["sha256"],"link_sha256":link["sha256"]}
            results.append(record)
            if arg.startswith("/"):
                continue
            relative = posixpath.normpath(str(cwd/arg))
            if relative.startswith("../") or relative not in captured:
                continue
            archive_path = (root/relative).resolve(strict=True)
            archive_path.relative_to(root)
            archive = archive_path.read_bytes()
            if sha(archive) != captured[relative]:
                raise ValueError("Changed archive: "+relative)
            if binary is None:
                binary = (root/path.lstrip("/")).resolve(strict=True)
                binary.relative_to(root)
                binary = binary.read_bytes()
                if sha(binary) != row["sha256"]:
                    raise ValueError("Changed ELF: "+path)
            record.update(compare(binary,archive,prefixes,objects,bindings.get(path)))
            for member in record["members"]:
                for obj in member["objects"]:
                    local = (root/obj).resolve(strict=True)
                    local.relative_to(root)
                    if sha(local.read_bytes()) != member["member_sha256"]:
                        raise ValueError("Changed object: "+obj)
    # Direct linker captures are also usable without a CMake command. The
    # capture, not the current filesystem basename, pins each external input.
    for path, retained in bindings.items():
        available = {digest:root/p for p,digest in captured.items() if p.endswith(".a")}
        external_paths = (external or {}).get(path,[])
        digests = {key[0] for key in retained}
        for local in external_paths:
            digest = sha(local.read_bytes())
            if digest not in digests or local.suffix != ".a":
                raise ValueError("Archive not retained in supplied link capture")
            available[digest] = local
        binary = (root/path.lstrip("/")).read_bytes()
        if sha(binary) != files[path]["sha256"]:
            raise ValueError("Changed capture output")
        for digest in sorted(digests):
            if any(r["target"]==path and r.get("archive_sha256")==digest
                   and r["status"]=="map-and-bytes" for r in results):
                continue
            if digest not in available:
                results.append(dict(target=path,archive_sha256=digest,elf_sha256=sha(binary),
                                    status="mapped-archive-unavailable",library=None))
                continue
            local = available[digest]
            if local not in external_paths:
                local.resolve(strict=True).relative_to(root)
            data = local.read_bytes()
            if sha(data)!=digest:
                raise ValueError("Changed captured archive")
            library,prefixes = RULES.get(local.name,(None,[""]))
            proof = compare(binary,data,prefixes,{},retained)
            results.append(dict(target=path,library=library,argument=local.name,**proof))
    return results


def archive_inventory(root, files, captured):
    """Index all non-thin archives once, including inputs without a CMake command.

    This proves identical machine code, not which archive the linker selected.
    Report only names and byte ranges unique to one captured archive member.
    """
    objects = defaultdict(list)
    for path, digest in captured.items():
        if path.endswith(".o"):
            objects[digest].append(path)

    def contents(path, expected):
        local = (root/path).resolve(strict=True)
        local.relative_to(root)
        data = local.read_bytes()
        if sha(data) != expected:
            raise ValueError("Changed static input: "+path)
        return data

    def fingerprints(data, elf):
        functions, _ = _functions(data,elf,Names([""]))
        for name, entries in functions.items():
            if len(entries) != 1 or not name:
                continue
            (_,offset,size), = entries
            if size >= 32:
                yield (name,size,sha(data[offset:offset+size])),offset

    archives, index, checked = {}, {}, set()
    for path, digest in sorted(captured.items()):
        if not path.endswith(".a"):
            continue
        data = contents(path,digest)
        info = parse_archive(data)
        archives[path] = {"sha256":digest,"thin":info["thin"],"indexed_members":0}
        if info["thin"]:
            continue
        for member in info["members"]:
            if member["format"]!="ELF" or member["name"] in info["duplicate_member_names"]:
                continue
            offset = member["data_byte_offset"]
            obj = data[offset:offset+member["size"]]
            elf = parse_elf(obj)
            if elf["elf_type"] != 1:
                continue
            archives[path]["indexed_members"] += 1
            for key, pos in fingerprints(obj,elf):
                if key in index:
                    index[key] = None
                else:
                    index[key] = (path,member["name"],member["sha256"],offset,pos)
    matches = []
    for path, row in sorted(files.items()):
        if not row.get("elf"):
            continue
        data = contents(path[1:], row["sha256"])
        found = defaultdict(list)
        for key, pos in fingerprints(data,parse_elf(data)):
            if entry := index.get(key):
                archive,member,digest,start,offset = entry
                if digest not in objects:
                    continue
                found[archive].append(dict(function=key[0],size=key[1],sha256=key[2],elf_offset=pos,
                                           archive_offset=start,member=member,member_sha256=digest,
                                           object_offset=offset,objects=sorted(objects[digest])))
        for archive, hits in sorted(found.items()):
            # Keep two independently reproducible witnesses, including the longest.
            unique = {}
            for hit in sorted(hits,key=lambda h:(-h["size"],h["function"])):
                unique.setdefault(hit["sha256"],hit)
            if len(unique)<2 or max(h["size"] for h in hits)<64:
                continue
            witnesses = list(unique.values())[:2]
            for witness in witnesses:
                for obj in witness["objects"]:
                    if obj not in checked:
                        contents(obj,witness["member_sha256"])
                        checked.add(obj)
            matches.append(dict(target=path,elf_sha256=row["sha256"],archive=archive,
                                archive_sha256=archives[archive]["sha256"],status="object-bytes",
                                distinct_functions=len(unique),witnesses=witnesses))
    return {"archives":archives,"matches":matches}
