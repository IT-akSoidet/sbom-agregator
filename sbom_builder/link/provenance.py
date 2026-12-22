"""Source facts for retained archive members. Revision hints are not releases."""
import re
from pathlib import Path
from .driver import digest


def source_fact(src, files, root):
    name = src.stem
    parent = src.parent.name
    profiles = {
        "lwrb": ("liblwrb.a", "lwrb"),
        "jsmn": ("libjsmn.a", "jsmn"),
        "libco": ("libco.a", "libco"),
        "snappy": ("libsnappy-c.a", "snappy-c"),
    }
    directory = re.fullmatch(r"(libbacktrace|snappy)-([a-f0-9]{7,40})", parent)
    if directory and directory[1] == "libbacktrace":
        archive, family = "libbacktrace.a", "libbacktrace"
    elif name in profiles:
        archive, family = profiles[name]
    else:
        return
    fact = dict(name=family, archive=archive, path=str(src.relative_to(root)),
                sha256=digest(src))
    if directory and family in ("snappy-c", "libbacktrace"):
        fact.update(revision=directory[2], basis="directory-hint")
    if name == "lwrb" and parent == "lwrb":
        versions = set(re.findall(r"^\s*\*\s*Version:\s*v?(\d+\.\d+\.\d+)\s*$",
                                  src.read_text(errors="replace")[:4096], re.M))
        if len(versions) == 1:
            fact["version"] = versions.pop()
    for f in files:
        if f.parent != src.parent:
            continue
        if f.name == "VERSION":
            text = f.read_text(errors="replace")
            ids = set(re.findall(r"^commit ([a-f0-9]{40})[ \t]*$", text, re.M))
            if len(ids) == 1:
                fact.update(revision=ids.pop(), basis="recorded-version-file",
                            metadata_sha256=digest(f))
        if name == "libco" and parent == "flb_libco" and f.name == "libco.h":
            text = f.read_text(errors="replace")[:4096]
            base = re.search(r"^\s*libco v([0-9]+) ", text, re.M)
            if base and re.search(r"co_create\(unsigned int, void \(\*\)\(void\), size_t \*\)", text):
                fact.update(fork_base=base[1], header_sha256=digest(f))
        if name == "libco" and f.name == "README.md":
            match = re.search(r"fork of the original library \[libco\]\([^)]+\) v(\d+)\b",
                              f.read_text(errors="replace")[:2048])
            if match:
                fact.update(fork_base=match[1], metadata_sha256=digest(f))
    return fact


def source_annotations(src, files, base, checkout=None):
    """Keep local modifications, generator and revision separate from version."""
    text = src.read_text(errors="replace")[:4096]
    result = {}
    generated = re.search(r"Generated on [^\n]+\n\s*\* by pycrc v([\d.]+),", text)
    if generated:
        result["generator"] = "pycrc " + generated[1]
    if checkout and re.fullmatch(r"(?:[a-f0-9]{40}|[a-f0-9]{64})", checkout["commit"]):
        result.update(revision=checkout["commit"], basis="clean-checkout")
    for f in files:
        if f.parent != base or f.name != "VERSION":
            continue
        ids = set(re.findall(r"^commit ([a-f0-9]{40})[ \t]*$",
                             f.read_text(errors="replace"), re.M))
        if len(ids) == 1 and not result.get("revision"):
            result.update(revision=ids.pop(), basis="recorded-version-file")
    return result


def attach_facts(signal, link, row):
    facts = [f for f in link.get("source_facts", [])
             if f["name"] == signal["name"] and f["delivery_sha256"] == row["sha256"]]
    if not facts:
        return
    signal["source_facts"] = facts
    # More than one source copy may contribute to an ELF.
    if len({str(Path(f["path"]).parent) for f in facts}) != 1:
        signal["multiple_sources"] = True
        return
    for field in ("revision", "basis", "fork_base"):
        values = {f.get(field) for f in facts}
        if len(values) == 1 and None not in values:
            signal[field] = values.pop()
    versions = {f.get("version") for f in facts}
    if signal.get("version"):
        versions.add(signal["version"])
    if len(versions) == 1 and None not in versions and not signal.get("version"):
        signal.update(version=versions.pop(), identification="defined-functions-and-recorded-build",
                      version_evidence=facts)
    elif len(versions - {None}) > 1:
        signal["version_conflict"] = sorted(versions - {None})
        signal["version"] = None


def covered_by_signals(item, delivery):
    """Suppress a redundant source label only for exactly the same retained objects."""
    if not item["eligible"] or item["versions"] or not item.get("proof"):
        return False
    if {x["binary"] for x in item["proof"]} != set(item["files"]):
        return False
    for proof in item["proof"]:
        fact = proof.get("source_fact")
        if not fact or not fact.get("fork_base") or proof["binding"] != "gcc-recorded":
            return False
        row = delivery[proof["binary"]]
        matches = [
            s for s in row.get("embedded", [])
            if s["name"] == fact["name"] and s.get("fork_base") == fact["fork_base"]
            and not s.get("multiple_sources")
            and any(
                f["sha256"] == proof["source_sha256"]
                and f["path"] == proof["source"]
                and f["object_sha256"] == proof["object_sha256"]
                and f["delivery_sha256"] == row["sha256"] == proof["delivery_sha256"]
                for f in s.get("source_facts", [])
            )
        ]
        if len(matches) != 1:
            return False
    return True
