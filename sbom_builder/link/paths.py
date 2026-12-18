"""Join map paths to explicit link cwd, then use the existing PathResolver."""
from __future__ import annotations

from pathlib import PurePosixPath, PureWindowsPath

from ..paths import PathResolver


class LinkPaths:
    def __init__(self, roots, local_environment_id, source_environment_id, link_cwd):
        self.roots = tuple(r for r in roots if r.environment_id == source_environment_id)
        self.resolver = PathResolver(roots, local_environment_id)
        self.source_environment_id, self.link_cwd = source_environment_id, link_cwd
        if not self.roots:
            raise ValueError("Link environment has no registered source roots")
        self.style = self.roots[0].path_style
        self.pure = PureWindowsPath if self.style == "windows" else PurePosixPath
        if not self.pure(link_cwd).is_absolute():
            raise ValueError("link_cwd must be an absolute path in the recorded source environment")

    def logical(self, raw):
        path = self.pure(raw)
        if self.style == "windows" and (path.drive or path.anchor) and not path.is_absolute():
            return str(path)
        return str(path if path.is_absolute() else self.pure(self.link_cwd) / path)

    def resolve(self, raw):
        logical = self.pure(self.logical(raw))
        candidates = []
        for root in self.roots:
            try:
                logical.relative_to(self.pure(root.original_path))
                candidates.append(root)
            except ValueError:
                continue
        if not candidates:
            # Keep unregistered Windows drives/UNC roots and ambiguous rooted
            # paths as unresolved PathRefs, rather than looking on this host.
            root = min(self.roots, key=lambda r: len(self.pure(r.original_path).parts))
            return self.resolver.resolve(str(logical), root.id)
        root = max(candidates, key=lambda r: len(self.pure(r.original_path).parts))
        # Do not normalize '..' before symlink traversal. raw map token and cwd
        # are retained separately; PathRef.raw_path is the actual resolver input.
        return self.resolver.resolve(str(logical), root.id)

    def describe(self, raw):
        return {"raw_path": raw, "link_cwd": self.link_cwd, "path_ref": self.resolve(raw).to_dict()}
