"""Filesystem inventory. Only files reached by an in-tree directory walk are opened."""
from __future__ import annotations

import hashlib
import json
import mmap
import os
from pathlib import Path, PurePosixPath
import re
import stat
import struct

from ..binary.formats import parse_elf
from ..ledger import read_json
from ..resolver import SUPPORTED_POLICIES
from .embedded import inspect


def selection(run, environment):
    """Select one binary context by its archived relative paths, never host paths."""
    report = read_json(run/"resolver-report.json")
    metadata = read_json(run/"run.json")
    if (report["run_id"] != metadata["run_id"] or report["policy_version"] not in SUPPORTED_POLICIES
            or report["status"] not in ("ok", "partial")):
        raise ValueError("Invalid resolver report")
    expected, = [item["sha256"] for item in metadata["inputs"]
                 if item["path"]["relative_path"] == "occurrences.jsonl"]
    selected, contexts = {}, set()
    digest = hashlib.sha256()
    with (run/"raw/occurrences.jsonl").open("rb") as stream:
        for line in stream:
            digest.update(line)
            row = json.loads(line)
            if row["environment_id"] != environment or row["domain"] != "artifact":
                continue
            for claim in row["claims"]:
                if claim["predicate"] != "binary:metadata":
                    continue
                binary = claim["value"]
                if binary["kind"] not in ("elf-pie", "elf-executable", "elf-shared-object"):
                    continue
                relative = row["path"]["relative_path"]
                key = "/"+relative
                if not relative or key in selected or ".." in PurePosixPath(relative).parts or relative.startswith("/"):
                    raise ValueError("Ambiguous resolver path")
                contexts.add(row["build_context_id"])
                selected[key] = {"sha256": row["sha256"], "occurrence": row["id"],
                                 "needed": binary["needed_names"], "links": row["path"]["symlink_chain"]}
    if digest.hexdigest() != expected or len(contexts) != 1:
        raise ValueError("Missing or ambiguous binary context, or altered resolver data")
    return selected, {"run_id": report["run_id"], "project": report["project"], "environment": environment,
                      "context": contexts.pop(), "policy": report["policy_version"], "occurrences_sha256": expected}


def dereference(path, rows):
    """Resolve absolute and relative symlinks in a virtual root, never on this host."""
    pending = list(reversed(path.split("/")))
    parts, hops = [], 0
    while pending:
        part = pending.pop()
        if part in ("", "."):
            continue
        if part == "..":
            if not parts:
                return None
            parts.pop()
            continue
        candidate = "/" + "/".join([*parts, part])
        entry = rows.get(candidate)
        if entry and entry["kind"] == "symlink":
            hops += 1
            if hops > 40:
                return None
            target = entry["target"]
            if target.startswith("/"):
                parts.clear()
            pending.extend(reversed(target.split("/")))
        else:
            if pending and entry and entry["kind"] != "directory":
                return None
            parts.append(part)
    final = "/" + "/".join(parts)
    return final if final in rows or final == "/" else None


def _regular(fd, name, row, db, *, package_checks, shared=False):
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
    with os.fdopen(os.open(name, flags, dir_fd=fd), "rb") as file:
        before = os.fstat(file.fileno())
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("File changed during scan")
        data = mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ) if before.st_size else b""
        try:
            row.update(sha256=hashlib.sha256(data).hexdigest(), size=len(data))
            if package_checks and data[:4] == b"\x7fELF":
                # Used solely to compare against the target's dpkg metadata.
                row["dpkg_md5"] = hashlib.md5(data, usedforsecurity=False).hexdigest()
            if row["path"] == "/var/lib/dpkg/status" or re.fullmatch(r"/var/lib/dpkg/info/[^/]+\.(list|md5sums)", row["path"]):
                db[row["path"]] = data[:]
            if data[:4] == b"\x7fELF":
                try:
                    elf = parse_elf(data)
                    row["elf"] = {k: elf[k] for k in ("kind","architecture","machine","class","byte_order",
                                                       "soname","needed","runpath","rpath","interpreter","gnu_build_ids")}
                    row["embedded"], own = inspect(data, elf, row["path"], shared=shared)
                    if own:
                        row["self_version"] = own
                except (ValueError, struct.error) as error:
                    row["analysis_error"] = str(error)
            elif data[:2] == b"#!":
                token = data[2:258].split(b"\n", 1)[0].split()
                if token and token[0].startswith(b"/"):
                    row["shebang"] = token[0].decode("utf-8", "replace")
            after = os.fstat(file.fileno())
            if (before.st_size, before.st_ctime_ns) != (after.st_size, after.st_ctime_ns):
                raise ValueError("File changed during scan")
        finally:
            if data:
                data.close()


def scan(root: Path, selected=None, *, shared=False):
    rows, db = {}, {}
    def fail(error):
        raise error
    for directory, dirs, names, fd in os.fwalk(root, follow_symlinks=False, onerror=fail):
        for name in sorted(dirs+names):
            key = "/" + (Path(directory)/name).relative_to(root).as_posix()
            if selected is not None and key not in selected:
                continue
            info = os.stat(name, dir_fd=fd, follow_symlinks=False)
            row = {"path": key, "mode": oct(stat.S_IMODE(info.st_mode))}
            if stat.S_ISLNK(info.st_mode):
                row.update(kind="symlink", target=os.readlink(name, dir_fd=fd))
            elif stat.S_ISREG(info.st_mode):
                row["kind"] = "file"
                _regular(fd, name, row, db, package_checks=selected is None, shared=shared)
            elif stat.S_ISDIR(info.st_mode):
                row["kind"] = "directory"
            else:
                row.update(kind="special", file_type=stat.filemode(info.st_mode)[0])
            rows[key] = row
    if selected is not None and selected.keys() != rows.keys():
        raise ValueError(f"Missing selected paths: {sorted(selected.keys()-rows.keys())[:5]}")
    for key, row in rows.items():
        dest = key
        if row["kind"] == "symlink":
            dest = row["resolved"] = dereference(key, rows)
        if selected is not None:
            original = selected[key]
            actual = rows.get(dest, {})
            if (actual.get("sha256") != original["sha256"] or "elf" not in actual or
                    [i["name"] for i in actual["elf"]["needed"]] != original["needed"] or
                    bool(original["links"]) != (row["kind"] == "symlink") or
                    (original["links"] and original["links"][0]["target"] != row["target"])):
                raise ValueError("ELF differs from archived resolver evidence: " + key)
            row["occurrence"] = original["occurrence"]
    return dict(sorted(rows.items())), db
