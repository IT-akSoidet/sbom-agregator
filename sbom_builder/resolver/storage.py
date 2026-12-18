"""Exclusive JSONL projection storage and pinned local validation."""
from __future__ import annotations

import os
from functools import lru_cache
from pathlib import Path

import jsonschema

from ..ledger import canonical_bytes, decode_json, read_json
from ..model import Model
from ..validation import _validate


@lru_cache(maxsize=1)
def schema():
    value = read_json(Path(__file__).parent / "schemas/resolver.schema.json")
    jsonschema.Draft202012Validator.check_schema(value)
    return value


def validate(value, kind):
    root = schema()
    _validate(value.to_dict() if isinstance(value, Model) else value,
              {"$defs": root["$defs"], "$ref": "#/$defs/" + kind})


def read_jsonl(path):
    with Path(path).open("rb") as stream:
        for line in stream:
            if not line.endswith(b"\n"):
                raise ValueError("Truncated resolver JSONL")
            yield decode_json(line)


def write_jsonl(path, rows, kind=None):
    with Path(path).open("xb") as stream:
        count = 0
        for row in rows:
            value = row.to_dict() if isinstance(row, Model) else row
            if kind:
                validate(value, kind)
            stream.write(canonical_bytes(value) + b"\n")
            count += 1
        stream.flush()
        os.fsync(stream.fileno())
    return count
