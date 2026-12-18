"""Explicit-root artifact discovery, with independent path occurrences."""
from __future__ import annotations

import hashlib
import os
import re
import stat
from pathlib import Path

from ..ledger import canonical_bytes
from ..model import PathRoot
from ..paths import PathResolver, sha256_file


def classify(prefix: bytes, name: str) -> str | None:
    if prefix.startswith(b"\x7fELF"):
        if len(prefix) >= 20 and prefix[5] in (1, 2):
            typ = int.from_bytes(prefix[16:18], "little" if prefix[5] == 1 else "big")
            return {1: "elf-relocatable", 2: "elf-executable", 3: "elf-dynamic", 4: "elf-core"}.get(typ, "elf-other")
        return "elf-candidate"
    if prefix.startswith(b"!<arch>\n"):
        return "static-archive"
    if prefix.startswith(b"!<thin>\n"):
        return "thin-archive"
    if prefix[:4] in (b"BC\xc0\xde", b"\xde\xc0\x17\x0b"):
        return "llvm-bitcode"
    if name.endswith((".a", ".o")) or re.search(r"\.so(?:\..*)?$", name):
        if any(token in prefix for token in (b"INPUT", b"GROUP", b"OUTPUT_FORMAT")):
            return "linker-script"
        return "binary-candidate"
    return None


def discover(root: PathRoot, local_environment_id: str, *, exclude=()) -> dict:
    """Never follows directory symlinks or resolves paths on another host."""
    resolver = PathResolver((root,), local_environment_id)
    reference = resolver.resolve(".", root.id)
    if reference.error or reference.exists is not True or not reference.resolved_path:
        return {"root": root.to_dict(), "status": "unavailable", "entries": [], "errors": [reference.to_dict()]}
    base = Path(reference.resolved_path)
    if not base.is_dir():
        return {"root": root.to_dict(), "status": "failed", "entries": [], "errors": [{"error": "Scan root is not a directory"}]}
    entries, errors, skipped_links = [], [], []
    exclusions = tuple(Path(p).as_posix().strip("/") for p in exclude)
    visited_files = 0

    def excluded(relative):
        return any(relative == value or relative.startswith(value + "/") for value in exclusions)

    def visit(path):
        nonlocal visited_files
        relative = path.relative_to(base).as_posix()
        if excluded(relative):
            return
        visited_files += 1
        try:
            info = path.lstat()
            link = stat.S_ISLNK(info.st_mode)
            ref = resolver.resolve(relative, root.id)
            target, digest, size, kind, error = None, None, None, None, ref.error
            if link:
                target = os.readlink(path)
            if ref.error is None and ref.exists is True and ref.resolved_path:
                actual = Path(ref.resolved_path)
                if actual.is_file():
                    with actual.open("rb") as stream:
                        prefix = stream.read(256)
                    kind = classify(prefix, path.name)
                    if link and kind is None:
                        skipped_links.append({"path": ref.to_dict(), "target": target, "reason": "Non-binary regular target"})
                        return
                    if kind is not None:
                        before = actual.stat()
                        digest, size = sha256_file(actual), before.st_size
                        after = actual.stat()
                        if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
                            raise ValueError("File changed during discovery hashing")
                elif link:
                    skipped_links.append({"path": ref.to_dict(), "target": target, "reason": "Directory symlink is not traversed"})
                    return
            if kind is None and not link:
                return
            if link:
                kind = "symlink" if kind != "symlink-directory" else kind
            identity = hashlib.sha256(canonical_bytes({"root_id": root.id, "path": relative})).hexdigest()
            entries.append({"key": identity, "path": ref.to_dict(), "kind": kind,
                            "sha256": digest, "size": size, "symlink_target": target,
                            "symlink_text_sha256": hashlib.sha256(os.fsencode(target)).hexdigest() if target is not None else None,
                            "error": error})
        except (OSError, ValueError) as error:
            errors.append({"path": relative, "error": str(error)})

    def walk_error(error):
        errors.append({"path": str(error.filename), "error": str(error)})

    for directory, dirs, files in os.walk(base, followlinks=False, onerror=walk_error):
        dirs.sort(); files.sort()
        for name in tuple(dirs):
            path = Path(directory) / name
            relative = path.relative_to(base).as_posix()
            if name in {".git", ".hg", ".svn"} or excluded(relative):
                dirs.remove(name)
            elif path.is_symlink():
                visit(path)
                dirs.remove(name)
        for name in files:
            visit(Path(directory) / name)
    return {"root": root.to_dict(), "status": "partial" if errors else "ok", "entries": entries,
            "errors": errors, "skipped_links": skipped_links, "visited_files": visited_files, "exclude": list(exclusions)}
