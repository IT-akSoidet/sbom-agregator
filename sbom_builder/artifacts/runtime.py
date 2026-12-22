"""Lazy reads confined to an explicit root. No execution of ELF or target tools."""

import os
import stat
from contextlib import contextmanager

from .inventory import _regular, dereference
from .relationships import _paths, packages, resolve_files

DIR = os.O_DIRECTORY | os.O_NOFOLLOW | os.O_RDONLY


@contextmanager
def directory(root, parts):
    fd = os.open(root, DIR)
    try:
        for part in parts:
            if part in ("", ".", "..") or "/" in part:
                raise ValueError("Unsafe directory component")
            child = os.open(part, DIR, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


class Runtime(dict):
    """Populate only paths requested by the virtual symlink resolver."""

    def __init__(self, root):
        super().__init__()
        self.root = root
        self.absent = set()

    def get(self, key, default=None):
        if key in self or key in self.absent:
            return super().get(key, default)
        parts = key.lstrip("/").split("/")
        name = parts.pop()
        try:
            with directory(self.root, parts) as fd:
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                row = dict(path=key, mode=oct(stat.S_IMODE(info.st_mode)))
                if stat.S_ISDIR(info.st_mode):
                    row.update(kind="directory")
                elif stat.S_ISLNK(info.st_mode):
                    row.update(
                        kind="symlink",
                        target=os.readlink(name, dir_fd=fd),
                        resolved=None,
                    )
                elif stat.S_ISREG(info.st_mode):
                    row.update(kind="file")
                    _regular(fd, name, row, {}, package_checks=True)
                else:
                    row.update(kind="special")
                self[key] = row
                return row
        except (FileNotFoundError, NotADirectoryError):
            self.absent.add(key)
            return default


def metadata(root):
    db = {}

    def take(fd, name, key):
        if not stat.S_ISREG(os.stat(name, dir_fd=fd, follow_symlinks=False).st_mode):
            return
        with os.fdopen(
            os.open(name, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=fd), "rb"
        ) as f:
            db[key] = f.read()

    try:
        with directory(root, ["var", "lib", "dpkg"]) as fd:
            take(fd, "status", "/var/lib/dpkg/status")
        with directory(root, ["var", "lib", "dpkg", "info"]) as fd:
            for n in sorted(os.listdir(fd)):
                if n.endswith((".md5sums", ".list")):
                    take(fd, n, "/var/lib/dpkg/info/" + n)
    except (FileNotFoundError, NotADirectoryError):
        pass
    return db


def closure(delivery, root, dirs):
    rows = Runtime(root) if root else {}
    # A DEB directory is merged into an existing directory. On usr-merged
    # targets /lib/systemd must not replace the target's /lib -> usr/lib.
    aliases = {}
    for p in sorted(delivery, key=lambda x: x.count("/")):
        r = delivery[p]
        parent, _, leaf = p.rpartition("/")
        physical = aliases.get(parent, parent) + "/" + leaf
        if root and r["kind"] == "directory":
            target = rows.get(physical)
            if target and target["kind"] == "symlink":
                dest = dereference(physical, rows)
                if dest and rows[dest]["kind"] == "directory":
                    aliases[p] = dest
                    continue
        if physical != p:
            aliases[p] = physical
            if physical in delivery and r["kind"] != "directory":
                raise ValueError("Ambiguous paths in merged target: " + p)
            rows[physical] = r
        rows[p] = r
    pending = list(delivery)
    selected = {}
    while pending:
        p = pending.pop()
        if p in selected:
            continue
        row = rows[p]
        selected[p] = row
        elf = row.get("elf", {})
        names = [x["name"] for x in elf.get("needed", [])] + elf.get("interpreter", [])
        if row.get("shebang"):
            names.append(row["shebang"])
        for name in names:
            for candidate in _paths(row, name, dirs):
                if candidate is None:
                    break
                dest = dereference(candidate, rows)
                if dest and dest in rows:
                    pending.append(dest)
                    break
    # Use only paths actually reached above for ownership; do not open files
    # just because they were named in a dpkg list.
    fixed = dict(rows)
    if root:
        packages(fixed, metadata(root))
        for p in delivery:
            fixed[p].pop("owner_claims", None)
    for k, v in fixed.items():
        if v["kind"] == "symlink":
            v["resolved"] = dereference(k, fixed)
    # Keep logical paths from the package in the SBOM even when the
    # target loader follows a merged directory to a physical alias.
    reverse = {v: k for k, v in aliases.items() if delivery[k]["kind"] != "directory"}
    reqs = resolve_files(fixed, dirs)
    reqs = [r for r in reqs if r["source"] not in reverse]
    for r in reqs:
        if r["target"] in reverse:
            r["target"] = reverse[r["target"]]
    for p in aliases:
        fixed[p] = delivery[p]
    keep = set(delivery)
    while True:
        targets = {r["target"] for r in reqs if r["source"] in keep and r["target"]}
        if targets <= keep:
            break
        keep.update(targets)
    return {p: fixed[p] for p in sorted(keep)}, [r for r in reqs if r["source"] in keep]
