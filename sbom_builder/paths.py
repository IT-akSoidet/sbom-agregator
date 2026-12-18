"""Environment-bound path resolution without guessing a compiler working directory.

A PathRoot describes the environment in which a path was recorded. Its optional
``local_path`` is an explicit mapping to a root in the current environment. Merely
having the same absolute filename on this host never authorizes foreign lookup.
Only declared local roots are inspected. Paths escaping a root, including through
symlinks, remain unresolved rather than falling back to another directory.
"""
from __future__ import annotations

import hashlib
import os
import stat
from collections import deque
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import Iterable

from .model import PathRef, PathRoot, SymlinkStep

_MAX_SYMLINKS = 40


def sha256_file(path: Path | str) -> str:
    """Hash regular-file bytes in chunks; report missing/unreadable inputs to caller.

    Like the existing research runner's hash helper, this does not load an entire
    input into memory. It deliberately performs no path/environment inference.
    Resolve a PathRef first when hashing a recorded path from another environment.
    """
    path = Path(path)
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError(f"Not a regular file: {path}")
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
            raise ValueError(f"Not a regular file: {path}")
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def _pure(value: str, style: str) -> PurePath:
    return PureWindowsPath(value) if style == "windows" else PurePosixPath(value)


def _relative_parts(raw: str, root: PathRoot) -> tuple[str, ...]:
    """Obtain source-root-relative components without touching any filesystem."""
    pure = _pure(raw, root.path_style)
    origin = _pure(root.original_path, root.path_style)
    if root.path_style == "windows" and pure.anchor and not pure.is_absolute():
        raise ValueError("ambiguous-windows-path: drive-relative/root-relative paths require a full root")
    if pure.is_absolute():
        try:
            return pure.relative_to(origin).parts
        except ValueError as exc:
            raise ValueError("outside-root: absolute path is outside its declared source root") from exc
    return pure.parts


def _normalized_relative(parts: tuple[str, ...]) -> str:
    normalized: list[str] = []
    for part in parts:
        if part in {"", "."}:
            continue
        if part == "..":
            if not normalized:
                raise ValueError("outside-root: parent traversal escapes the declared source root")
            normalized.pop()
        else:
            normalized.append(part)
    return PurePosixPath(*normalized).as_posix()


def _requires_directory(raw: str, style: str) -> bool:
    normalized = raw.replace("\\", "/") if style == "windows" else raw
    return normalized in {".", ".."} or normalized.endswith(("/", "/.", "/.."))


def _inside(path: Path, boundary: Path) -> bool:
    try:
        path.relative_to(boundary)
        return True
    except ValueError:
        return False


def _remaining_candidate(current: Path, pending: deque[tuple[str, bool]]) -> Path:
    """A lexical candidate only, never evidence that a missing path exists."""
    for part, _ in pending:
        if part == "..":
            current = current.parent
        elif part not in {"", "."}:
            current /= part
    return current


def _walk(
    current: Path,
    parts: tuple[str, ...],
    *,
    boundary: Path | None,
    initial_chain: tuple[SymlinkStep, ...] = (),
) -> tuple[Path | None, tuple[SymlinkStep, ...], bool | None, str | None]:
    """Resolve symlinks component by component, preserving their spelling.

    Parent components are processed *after* symlink expansion. Collapsing
    ``link/../file`` first could select a different file from native resolution.
    Absolute symlink targets outside the boundary are never inspected.
    """
    pending = deque((part, False) for part in parts)
    chain = list(initial_chain)
    expansions = 0
    seen: set[tuple[str, tuple[str, ...]]] = set()
    while pending:
        part, from_symlink = pending.popleft()
        if part in {"", "."}:
            continue
        if part == "..":
            parent = current.parent
            if boundary is not None and not _inside(parent, boundary):
                return None, tuple(chain), None, "outside-root: resolved parent escapes the local root"
            current = parent
            continue
        candidate = current / part
        if boundary is not None and not _inside(candidate, boundary):
            return None, tuple(chain), None, "outside-root: resolved path escapes the local root"
        try:
            info = candidate.lstat()
        except (FileNotFoundError, NotADirectoryError) as exc:
            error = "broken-symlink" if from_symlink else "missing-path"
            if isinstance(exc, NotADirectoryError):
                error = "not-a-directory"
            result = _remaining_candidate(candidate, pending)
            if boundary is not None and not _inside(result, boundary):
                return None, tuple(chain), None, "outside-root: unresolved tail escapes the local root"
            return result, tuple(chain), False, f"{error}: {candidate}"
        except OSError as exc:
            return None, tuple(chain), None, f"filesystem-error: {type(exc).__name__}: {exc}"
        if not stat.S_ISLNK(info.st_mode):
            current = candidate
            if pending and not stat.S_ISDIR(info.st_mode):
                return _remaining_candidate(current, pending), tuple(chain), False, f"not-a-directory: {current}"
            continue
        key = (str(candidate), tuple(p for p, _ in pending))
        if key in seen:
            return None, tuple(chain), None, f"symlink-loop: {candidate}"
        seen.add(key)
        expansions += 1
        if expansions > _MAX_SYMLINKS:
            return None, tuple(chain), None, f"symlink-depth-exceeded: {candidate}"
        try:
            target_text = os.readlink(candidate)
        except OSError as exc:
            return None, tuple(chain), None, f"filesystem-error: {type(exc).__name__}: {exc}"
        chain.append(SymlinkStep(path=str(candidate), target=target_text))
        target = Path(target_text)
        if target.is_absolute():
            if boundary is None:
                current = Path(target.anchor)
                target_parts = target.parts[1:]
            else:
                try:
                    target_parts = target.relative_to(boundary).parts
                except ValueError:
                    return None, tuple(chain), None, "outside-root: absolute symlink target escapes the local root"
                current = boundary
        else:
            # A rooted/drive-relative target on Windows is not safely relative.
            if target.anchor or target.drive:
                return None, tuple(chain), None, "ambiguous-symlink-target"
            target_parts = target.parts
        pending.extendleft(reversed([(p, True) for p in target_parts]))
    # An empty relative path refers to the declared root itself.
    try:
        current.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return current, tuple(chain), False, f"missing-path: {current}"
    except OSError as exc:
        return None, tuple(chain), None, f"filesystem-error: {type(exc).__name__}: {exc}"
    return current, tuple(chain), True, None


class PathResolver:
    """Resolve paths only in their declared environment or an explicit mapping.

    ``relative_path`` uses slash-separated lexical normalization for storage on
    any host. ``resolved_path`` is native to ``resolution_environment_id`` and
    may be a non-existing candidate when ``exists`` is False. Always check both
    ``exists`` and ``error`` before reading content.
    """

    def __init__(self, roots: Iterable[PathRoot], local_environment_id: str):
        if not isinstance(local_environment_id, str) or not local_environment_id:
            raise ValueError("local_environment_id must be a non-empty string")
        self.local_environment_id = local_environment_id
        self._roots: dict[str, PathRoot] = {}
        for root in roots:
            if not isinstance(root, PathRoot):
                raise TypeError("roots must contain PathRoot instances")
            if not root.id or not root.environment_id:
                raise ValueError("Root and environment identifiers must be non-empty")
            if root.id in self._roots:
                raise ValueError(f"Duplicate path root: {root.id}")
            if root.path_style not in {"posix", "windows"}:
                raise ValueError(f"Unsupported path style: {root.path_style}")
            origin = _pure(root.original_path, root.path_style)
            if "\0" in root.original_path or not origin.is_absolute() or ".." in origin.parts:
                raise ValueError("original_path must be absolute and contain no parent traversal")
            if root.local_path is not None:
                local = Path(root.local_path)
                if "\0" in root.local_path or not local.is_absolute() or ".." in local.parts:
                    raise ValueError("local_path must be native absolute and contain no parent traversal")
            self._roots[root.id] = root

    def resolve(self, raw_path: str, root_id: str) -> PathRef:
        if root_id not in self._roots:
            raise ValueError(f"Unknown path root: {root_id}")
        if not isinstance(raw_path, str) or not raw_path or "\0" in raw_path:
            raise ValueError("raw_path must be a non-empty path string without NUL")
        root = self._roots[root_id]
        base = {"raw_path": raw_path, "root_id": root.id, "environment_id": root.environment_id}
        try:
            parts = _relative_parts(raw_path, root)
            relative = _normalized_relative(parts)
        except ValueError as exc:
            return PathRef(**base, error=str(exc))
        base["relative_path"] = relative
        if root.environment_id != self.local_environment_id and root.local_path is None:
            return PathRef(**base, resolution_method="foreign-environment",
                           error="foreign-environment: explicit local root mapping required")
        native_style = "windows" if os.name == "nt" else "posix"
        if root.local_path is None and root.path_style != native_style:
            return PathRef(**base, resolution_method="unsupported-path-style",
                           error="unsupported-path-style: explicit native local root mapping required")
        mapped = root.local_path is not None
        local = Path(root.local_path if mapped else root.original_path)
        absolute = _pure(raw_path, root.path_style).is_absolute()
        method = ("mapped-" if mapped else "local-") + ("absolute" if absolute else "relative")
        if not mapped and not absolute:
            method = "relative"
        base.update(resolution_environment_id=self.local_environment_id, resolution_method=method)
        real_root, chain, root_exists, root_error = _walk(
            Path(local.anchor), local.parts[1:], boundary=None,
        )
        if root_error is not None:
            candidate = None if real_root is None else _remaining_candidate(real_root, deque((p, False) for p in parts))
            return PathRef(**base, resolved_path=str(candidate) if candidate is not None else None,
                           symlink_chain=chain, exists=root_exists, error=root_error)
        resolved, chain, exists, error = _walk(real_root, parts, boundary=real_root, initial_chain=chain)
        if exists is True and _requires_directory(raw_path, root.path_style):
            try:
                if not stat.S_ISDIR(resolved.lstat().st_mode):
                    exists, error = False, f"not-a-directory: {resolved}"
            except OSError as exc:
                exists, error = None, f"filesystem-error: {type(exc).__name__}: {exc}"
        return PathRef(**base, resolved_path=str(resolved) if resolved is not None else None,
                       symlink_chain=chain, exists=exists, error=error)
