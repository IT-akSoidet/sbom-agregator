"""Offline JSON Schema and small cross-field checks for the stage-one core."""
from __future__ import annotations

import json
import re
from datetime import datetime
from functools import lru_cache
from pathlib import Path
from typing import Any, Mapping

import jsonschema
from referencing import Registry, Resource
from referencing.exceptions import NoSuchResource

from .model import ALL_MODELS, MODEL_TYPES, BuildContext, Model, RunContext, SourceLocator, freeze_json, to_json_value


class ValidationError(ValueError):
    """The document does not conform to the pinned local schema or model rules."""


def _deny_network(uri: str) -> Resource:
    raise NoSuchResource(ref=uri)


@lru_cache(maxsize=1)
def _schemas() -> tuple[dict[str, dict[str, Any]], Registry]:
    schemas = {}
    resources = []
    for path in sorted((Path(__file__).parent / 'schemas').glob('*.schema.json')):
        data = json.loads(path.read_text(encoding='utf-8'))
        jsonschema.Draft202012Validator.check_schema(data)
        schemas[path.name] = data
        resources.append((data['$id'], Resource.from_contents(data)))
    return schemas, Registry(retrieve=_deny_network).with_resources(resources)


def _validate(data: Any, schema: Mapping[str, Any]) -> None:
    _, registry = _schemas()
    try:
        payload = to_json_value(freeze_json(to_json_value(data)))
    except ValueError as error:
        raise ValidationError(f'Not JSON data: {error}') from error
    checker = format_checker()
    validator = jsonschema.Draft202012Validator(schema, registry=registry,
                                              format_checker=checker)
    try:
        errors = sorted(validator.iter_errors(payload), key=lambda e: str(list(e.absolute_path)))
    except Exception as error:
        raise ValidationError(f'Cannot validate with local schemas: {error}') from error
    if errors:
        first = errors[0]
        pointer = '/' + '/'.join(str(part) for part in first.absolute_path)
        raise ValidationError(f'{pointer}: {first.message}')


def format_checker():
    """Use the same offline format checks for core and imported documents."""
    checker = jsonschema.FormatChecker()

    @checker.checks('date-time')
    def date_time(value: Any) -> bool:
        # jsonschema's optional RFC3339 dependency is not required by this core.
        if not isinstance(value, str):
            return True
        if not re.fullmatch(r'\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[Zz]|[+-]\d{2}:\d{2})', value):
            return False
        try:
            datetime.fromisoformat(value.upper().replace('Z', '+00:00'))
            return True
        except ValueError:
            return False

    return checker


def validate_document(data: Any, schema_name: str) -> None:
    """Validate against a bundled schema; unknown refs never access the network."""
    filename = schema_name if schema_name.endswith('.schema.json') else schema_name + '.schema.json'
    schemas, _ = _schemas()
    if filename not in schemas:
        raise ValidationError(f'Unknown local schema: {schema_name}')
    _validate(data, schemas[filename])


def _walk_models(model: Model):
    yield model
    for value in model.__dict__.values():
        if isinstance(value, Model):
            yield from _walk_models(value)
        elif isinstance(value, (tuple, list)):
            for item in value:
                if isinstance(item, Model):
                    yield from _walk_models(item)


def validate_model(model: Model) -> None:
    if type(model).__name__ not in ALL_MODELS or not isinstance(model, Model):
        raise ValidationError('Unknown model type')
    schemas, _ = _schemas()
    _validate(model.to_dict(), {'$ref': schemas['model.schema.json']['$id'] + '#/$defs/' + type(model).__name__})
    for nested in _walk_models(model):
        if isinstance(nested, SourceLocator) and nested.line_end is not None and (
                nested.line_start is None or nested.line_end < nested.line_start):
            raise ValidationError('line_end must follow line_start')
        if isinstance(nested, BuildContext):
            for path in (*nested.build_roots, *nested.artifact_roots):
                if path.environment_id != nested.environment_id:
                    raise ValidationError('Build paths must originate in their build environment')
    if isinstance(model, RunContext):
        for name in ('roots', 'build_contexts', 'analyzers'):
            values = getattr(model, name)
            ids = [item.id for item in values]
            if len(ids) != len(set(ids)):
                raise ValidationError(f'Duplicate {name} IDs')
        inputs = {}
        for item in model.inputs:
            digest_size = (item.sha256, item.size)
            if item.id in inputs and inputs[item.id] != digest_size:
                raise ValidationError('Input ID has conflicting content hash/size')
            inputs[item.id] = digest_size
        roots = {item.id: item for item in model.roots}
        from .model import PathRef
        for path in (nested for nested in _walk_models(model) if isinstance(nested, PathRef)):
            if path.root_id not in roots:
                raise ValidationError(f'Unknown path root {path.root_id}')
            if roots[path.root_id].environment_id != path.environment_id:
                raise ValidationError('Path environment differs from its original root')


def validate_record(record_type: str, payload: Mapping[str, Any]) -> None:
    cls = MODEL_TYPES.get(record_type)
    if cls is None:
        raise ValidationError(f'Unknown ledger record type: {record_type}')
    try:
        model = cls.from_dict(payload)
    except (TypeError, ValueError) as error:
        raise ValidationError(f'{record_type}: {error}') from error
    validate_model(model)
