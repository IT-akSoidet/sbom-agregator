"""Transport records for map parsers; these do not replace ledger models."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True)
class MapRecord:
    kind: str
    data: dict
    line_start: int
    line_end: int
    byte_offset: int
    raw_lines: tuple[str, ...]

    def to_dict(self):
        return {"kind": self.kind, "data": self.data, "line_start": self.line_start,
                "line_end": self.line_end, "byte_offset": self.byte_offset, "raw_lines": list(self.raw_lines)}


@dataclass(frozen=True)
class MapResult:
    dialect: str
    records: tuple[MapRecord, ...]
    diagnostics: tuple[dict, ...]
    sections: tuple[str, ...]


class MapParser(Protocol):
    def parse(self, raw: bytes) -> MapResult: ...


class UnsupportedMap(ValueError):
    pass
