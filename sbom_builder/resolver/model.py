"""Resolution is a projection: source identities, releases and uses stay distinct."""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

from ..ledger import canonical_bytes
from ..model import Model, to_json_value


def identifier(kind: str, *parts: Any) -> str:
    return "resolve-" + kind + "-" + hashlib.sha256(canonical_bytes(to_json_value(parts))).hexdigest()


@dataclass(frozen=True)
class Claim(Model):
    predicate: str
    value: Any
    status: str
    reference: Any


@dataclass(frozen=True)
class Occurrence(Model):
    id: str
    name: str
    domain: str
    project: str
    source_run_id: str
    source_record_id: str
    build_context_id: str | None
    environment_id: str
    reference: Any
    claims: tuple[Claim, ...] = ()
    path: Any = None
    sha256: str | None = None
    role: str = "inventory"
    source_status: str = "partial"


@dataclass(frozen=True)
class Decision(Model):
    id: str
    outcome: str
    rule: str
    explanation: str
    subjects: tuple[str, ...]
    references: tuple[Any, ...]
    details: Any


@dataclass(frozen=True)
class ResolvedComponent(Model):
    """One release/variant or unresolved singleton, never a deployment instance."""
    id: str
    upstream_id: str | None
    domain: str
    names: tuple[str, ...]
    version: str | None
    version_kind: str | None
    version_status: str
    coordinate: Any
    occurrence_ids: tuple[str, ...]
    decision_id: str
    conflict_ids: tuple[str, ...] = ()
    product_presence: str = "unknown"
    identity_id: str | None = None


@dataclass(frozen=True)
class Usage(Model):
    id: str
    occurrence_id: str | None
    component_id: str | None
    project: str
    build_context_id: str | None
    environment_id: str
    category: str
    status: str
    reference: Any
    details: Any
    shipped: str = "unknown"

