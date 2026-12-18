"""Explicit input rechecking, separate from historical ledger restoration."""
from __future__ import annotations

from pathlib import Path

from .model import RunContext, Status
from .paths import PathResolver, sha256_file


def verify_inputs(context: RunContext, *, local_environment_id: str) -> dict:
    """Rehash only declared local/mapped inputs, never a foreign host fallback.

    Loading a ledger does not require the original files to remain available.
    This explicit check answers whether the captured input bytes are still here.
    It does not update the manifest, original evidence or assertion statuses.
    """
    if local_environment_id != context.environment.id:
        raise ValueError("Input rechecking requires an explicit matching local environment binding")
    resolver = PathResolver(context.roots, local_environment_id)
    rows = []
    for item in context.inputs:
        current = resolver.resolve(item.path.raw_path, item.path.root_id)
        digest, size, error = None, None, current.error
        if current.exists is True and current.resolved_path is not None and error is None:
            try:
                path = Path(current.resolved_path)
                before = path.stat()
                digest = sha256_file(path)
                after = path.stat()
                if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
                    raise ValueError("Input changed while hashing")
                size = after.st_size
            except (OSError, ValueError) as exception:
                digest, size, error = None, None, str(exception)
        matched = (item.status == Status.OK and item.sha256 is not None and
                   digest == item.sha256 and size == item.size)
        rows.append({"input_id": item.id, "path": item.path.to_dict(),
                     "expected_sha256": item.sha256, "actual_sha256": digest,
                     "expected_size": item.size, "actual_size": size,
                     "resolution_matches": current == item.path,
                     "matches": matched, "error": error})
    return {"run_id": context.run_id, "checked": len(rows),
            "ok": all(row["matches"] for row in rows), "inputs": rows}
