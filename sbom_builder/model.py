"""Immutable, project-independent facts and run metadata for the SBOM core.

Versions are assertions, not a mutable field on Component. Identity is explicit;
constructing two equally named components never merges their records.
"""
from __future__ import annotations

import collections.abc
import math
import types
from dataclasses import MISSING, dataclass, fields
from enum import Enum
from types import MappingProxyType
from typing import Any, Mapping, Union, get_args, get_origin, get_type_hints

JSON = Any


class Status(str, Enum):
    OK = "ok"
    PARTIAL = "partial"
    UNSUPPORTED = "unsupported"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"
    SKIPPED = "skipped"


class AssertionStatus(str, Enum):
    OBSERVED = "observed"
    DECLARED = "declared"
    RESOLVED = "resolved"
    CONFLICTING = "conflicting"
    UNVERIFIED = "unverified"


def freeze_json(value: Any) -> Any:
    """Copy JSON data into recursively immutable containers; reject non-JSON."""
    if value is None or isinstance(value, (str, bool, int)):
        return value
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("JSON numbers must be finite")
        return value
    if isinstance(value, Mapping):
        if any(not isinstance(key, str) for key in value):
            raise ValueError("JSON object keys must be strings")
        return MappingProxyType({key: freeze_json(item) for key, item in value.items()})
    if isinstance(value, (tuple, list)):
        return tuple(freeze_json(item) for item in value)
    raise ValueError(f"Not a JSON value: {type(value).__name__}")


def to_json_value(value: Any) -> Any:
    """Return a detached, JSON-serializable representation."""
    if isinstance(value, Enum):
        return value.value
    if isinstance(value, Model):
        return value.to_dict()
    if isinstance(value, Mapping):
        return {key: to_json_value(item) for key, item in value.items()}
    if isinstance(value, (tuple, list)):
        return [to_json_value(item) for item in value]
    return value


def _decode(annotation: Any, value: Any, location: str) -> Any:
    if annotation is Any:
        return freeze_json(value)
    origin, args = get_origin(annotation), get_args(annotation)
    if origin in (Union, types.UnionType):
        for candidate in args:
            try:
                return _decode(candidate, value, location)
            except (TypeError, ValueError):
                pass
        raise ValueError(f"{location}: incompatible value")
    if annotation is type(None):
        if value is not None:
            raise ValueError(f"{location}: expected null")
        return None
    if origin is tuple:
        if not isinstance(value, (tuple, list)):
            raise ValueError(f"{location}: expected array")
        if len(args) == 2 and args[1] is Ellipsis:
            return tuple(_decode(args[0], item, location) for item in value)
        if len(args) != len(value):
            raise ValueError(f"{location}: incompatible tuple length")
        return tuple(_decode(t, item, location) for t, item in zip(args, value))
    if origin in (dict, Mapping, collections.abc.Mapping):
        if not isinstance(value, Mapping):
            raise ValueError(f"{location}: expected object")
        key_type, item_type = args
        return MappingProxyType({_decode(key_type, key, location): _decode(item_type, item, location)
                                 for key, item in value.items()})
    if isinstance(annotation, type) and issubclass(annotation, Model):
        if isinstance(value, annotation):
            return value
        if isinstance(value, Mapping):
            return annotation.from_dict(value)
        raise ValueError(f"{location}: expected {annotation.__name__}")
    if isinstance(annotation, type) and issubclass(annotation, Enum):
        try:
            return annotation(value)
        except (ValueError, TypeError) as error:
            raise ValueError(f"{location}: invalid {annotation.__name__}") from error
    if annotation is bool:
        if type(value) is not bool:
            raise ValueError(f"{location}: expected boolean")
    elif annotation is int:
        if type(value) is not int:
            raise ValueError(f"{location}: expected integer")
    elif annotation is float:
        if type(value) not in (int, float) or not math.isfinite(value):
            raise ValueError(f"{location}: expected finite number")
        return float(value)
    elif annotation is str:
        if not isinstance(value, str):
            raise ValueError(f"{location}: expected string")
    else:
        raise TypeError(f"Unsupported model annotation {annotation}")
    return value


@dataclass(frozen=True)
class Model:
    def __post_init__(self) -> None:
        hints = get_type_hints(type(self))
        for field in fields(self):
            value = _decode(hints[field.name], getattr(self, field.name), field.name)
            object.__setattr__(self, field.name, value)

    def to_dict(self) -> dict[str, Any]:
        return {field.name: to_json_value(getattr(self, field.name)) for field in fields(self)}

    @classmethod
    def from_dict(cls, data: Mapping[str, Any]) -> Model:
        if not isinstance(data, Mapping):
            raise ValueError(f"{cls.__name__}: expected object")
        if any(not isinstance(key, str) for key in data):
            raise ValueError(f"{cls.__name__}: object keys must be strings")
        expected = {field.name for field in fields(cls)}
        unknown = set(data) - expected
        if unknown:
            raise ValueError(f"{cls.__name__}: unknown fields {sorted(unknown)}")
        missing = [field.name for field in fields(cls)
                   if field.name not in data and field.default is MISSING and field.default_factory is MISSING]
        if missing:
            raise ValueError(f"{cls.__name__}: missing fields {missing}")
        return cls(**dict(data))


@dataclass(frozen=True)
class PathRoot(Model):
    id: str
    environment_id: str
    original_path: str
    local_path: str | None = None
    path_style: str = "posix"


@dataclass(frozen=True)
class SymlinkStep(Model):
    path: str
    target: str


@dataclass(frozen=True)
class PathRef(Model):
    raw_path: str
    root_id: str
    environment_id: str
    relative_path: str | None = None
    resolved_path: str | None = None
    symlink_chain: tuple[SymlinkStep, ...] = ()
    resolution_environment_id: str | None = None
    resolution_method: str = "unresolved"
    exists: bool | None = None
    error: str | None = None


@dataclass(frozen=True)
class SourceLocator(Model):
    json_pointer: str | None = None
    line_start: int | None = None
    line_end: int | None = None
    csv_row: int | None = None
    byte_offset: int | None = None


@dataclass(frozen=True)
class EnvironmentInfo(Model):
    id: str
    os_name: str | None = None
    architecture: str | None = None
    description: str | None = None


@dataclass(frozen=True)
class ToolInfo(Model):
    name: str
    version: str | None = None
    path: str | None = None


@dataclass(frozen=True)
class AnalyzerInfo(Model):
    id: str
    name: str
    version: str | None = None
    status: Status = Status.UNAVAILABLE


@dataclass(frozen=True)
class SourceState(Model):
    commit: str | None = None
    dirty: bool | None = None
    status_text: str | None = None
    status_sha256: str | None = None
    status: Status = Status.UNAVAILABLE
    error: str | None = None


@dataclass(frozen=True)
class InputFile(Model):
    id: str
    path: PathRef
    sha256: str | None
    size: int | None
    status: Status
    error: str | None = None


@dataclass(frozen=True)
class BuildContext(Model):
    id: str
    label: str
    environment_id: str
    build_system: str | None = None
    compiler: ToolInfo | None = None
    linker: ToolInfo | None = None
    architecture: str | None = None
    configuration: JSON = None
    build_roots: tuple[PathRef, ...] = ()
    artifact_roots: tuple[PathRef, ...] = ()

    def __post_init__(self) -> None:
        if self.configuration is None:
            object.__setattr__(self, "configuration", {})
        super().__post_init__()


@dataclass(frozen=True)
class RunContext(Model):
    run_id: str
    created_at: str
    project_root: PathRef
    environment: EnvironmentInfo
    roots: tuple[PathRoot, ...] = ()
    source: SourceState | None = None
    build_contexts: tuple[BuildContext, ...] = ()
    inputs: tuple[InputFile, ...] = ()
    analyzers: tuple[AnalyzerInfo, ...] = ()
    schema_version: int = 1
    policy_version: str = "1"


@dataclass(frozen=True)
class Component(Model):
    id: str
    name: str
    kind: str = "library"
    origin: JSON = None


@dataclass(frozen=True)
class Artifact(Model):
    id: str
    path: PathRef
    kind: str = "unknown"
    sha256: str | None = None
    architecture: str | None = None
    build_context_id: str | None = None


@dataclass(frozen=True)
class Evidence(Model):
    id: str
    type: str
    source: str
    input_id: str
    path: PathRef
    input_sha256: str
    locator: SourceLocator = SourceLocator()
    build_context_id: str | None = None
    status: AssertionStatus = AssertionStatus.OBSERVED


@dataclass(frozen=True)
class Assertion(Model):
    id: str
    subject_id: str
    predicate: str
    value: JSON
    evidence_ids: tuple[str, ...]
    build_context_id: str | None = None
    status: AssertionStatus = AssertionStatus.UNVERIFIED


@dataclass(frozen=True)
class Relationship(Model):
    id: str
    subject_id: str
    object_id: str
    kind: str
    evidence_ids: tuple[str, ...] = ()
    build_context_id: str | None = None
    status: AssertionStatus = AssertionStatus.UNVERIFIED


@dataclass(frozen=True)
class Diagnostic(Model):
    id: str
    code: str
    message: str
    severity: str = "error"
    status: Status = Status.FAILED
    subject_id: str | None = None
    build_context_id: str | None = None
    details: JSON = None

    def __post_init__(self) -> None:
        if self.details is None:
            object.__setattr__(self, "details", {})
        super().__post_init__()


@dataclass(frozen=True)
class Coverage(Model):
    id: str
    scope: str
    status: Status
    build_context_id: str | None = None
    counters: Mapping[str, int] = None
    notes: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.counters is None:
            object.__setattr__(self, "counters", {})
        super().__post_init__()


@dataclass(frozen=True)
class CommandExecution(Model):
    id: str
    argv: tuple[str, ...]
    cwd: PathRef
    environment_id: str
    started_at: str
    ended_at: str
    duration_seconds: float
    status: Status
    exit_code: int | None = None
    error: str | None = None
    stdout_path: str | None = None
    stderr_path: str | None = None
    stdout_sha256: str | None = None
    stderr_sha256: str | None = None
    analyzer_id: str | None = None
    build_context_id: str | None = None


MODEL_TYPES = MappingProxyType({
    "component": Component,
    "artifact": Artifact,
    "evidence": Evidence,
    "assertion": Assertion,
    "relationship": Relationship,
    "diagnostic": Diagnostic,
    "coverage": Coverage,
    "command": CommandExecution,
})

ALL_MODELS = MappingProxyType({cls.__name__: cls for cls in (
    PathRoot, SymlinkStep, PathRef, SourceLocator, EnvironmentInfo, ToolInfo,
    AnalyzerInfo, SourceState, InputFile, BuildContext, RunContext, Component,
    Artifact, Evidence, Assertion, Relationship, Diagnostic, Coverage, CommandExecution,
)})
