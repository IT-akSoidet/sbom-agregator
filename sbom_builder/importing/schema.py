"""Pinned input schemas reused from the research audit, with network denied."""
from __future__ import annotations

import json
import hashlib
from functools import lru_cache
from pathlib import Path

import jsonschema
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource

from .common import pointer
from ..validation import format_checker


def _deny(uri):
    raise NoSuchResource(ref=uri)


@lru_cache(maxsize=1)
def registry():
    schemas, resources = {}, []
    folder = Path(__file__).parent / "schemas"
    for row in json.loads((folder / "schema-manifest.json").read_text(encoding="utf-8")):
        if hashlib.sha256((folder / row["file"]).read_bytes()).hexdigest() != row["sha256"]:
            raise ValueError("Pinned input schema digest mismatch: " + row["file"])
    for path in sorted(folder.glob("*.json")):
        if path.name == "schema-manifest.json":
            continue
        schema = json.loads(path.read_text(encoding="utf-8"))
        if "$id" not in schema:
            continue
        schemas[path.name] = schema
        for uri in {schema["$id"], schema["$id"].replace("http:", "https:")}:
            resources.append((uri, Resource.from_contents(schema)))
    return schemas, Registry(retrieve=_deny).with_resources(resources)


def schema_digests():
    return {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
            for path in sorted((Path(__file__).parent / "schemas").glob("*.json"))}


def errors(document, filename: str) -> list[dict]:
    validator = input_validator(filename)
    found = []
    for error in validator.iter_errors(document):
        locator = ""
        for segment in error.absolute_path:
            locator = pointer(locator, segment)
        found.append({"pointer": locator, "message": error.message, "validator": error.validator})
    return sorted(found, key=lambda x: (x["pointer"], x["message"]))


@lru_cache(maxsize=None)
def input_validator(filename):
    schemas, resources = registry()
    schema = schemas[filename]
    cls = jsonschema.validators.validator_for(schema)
    cls.check_schema(schema)
    return cls(schema, registry=resources, format_checker=format_checker())
