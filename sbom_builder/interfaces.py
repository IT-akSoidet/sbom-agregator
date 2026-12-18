"""Contracts for future adapters. This module connects no analyzers."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol

from .model import BuildContext, Coverage, Diagnostic, Model, RunContext, Status


@dataclass(frozen=True)
class Availability:
    status: Status
    reason: str | None = None
    version: str | None = None


@dataclass(frozen=True)
class AnalysisResult:
    status: Status
    records: tuple[Model, ...] = ()
    diagnostics: tuple[Diagnostic, ...] = ()
    coverage: tuple[Coverage, ...] = ()

    def __post_init__(self):
        object.__setattr__(self, "status", Status(self.status))
        for field in ("records", "diagnostics", "coverage"):
            object.__setattr__(self, field, tuple(getattr(self, field)))


class Analyzer(Protocol):
    """An adapter observes explicit immutable inputs and returns facts/status.

    Implementations must not merge identities, rewrite evidence, invoke builds
    implicitly, or infer missing target environments from the current host.
    """
    def probe(self, context: RunContext) -> Availability: ...

    def analyze(self, context: RunContext,
                build: BuildContext | None = None) -> AnalysisResult: ...
