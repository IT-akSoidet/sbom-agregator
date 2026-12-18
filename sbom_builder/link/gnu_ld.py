"""GNU ld (BFD) map parsing. No filesystem access or command execution."""
from __future__ import annotations

import re

from .formats import MapRecord, MapResult, UnsupportedMap


def groups(text):
    """Top-level balanced parentheses, including nested C++ symbol arguments."""
    depth, start = 0, None
    result = []
    for i, char in enumerate(text):
        if char == "(":
            if depth == 0:
                start = i
            depth += 1
        elif char == ")":
            depth -= 1
            if depth < 0:
                return []
            if depth == 0:
                result.append((start, i + 1))
    return result if depth == 0 else []


def entity(text):
    """Archive member notation is a container reference, never a native path."""
    text = text.strip()
    pairs = groups(text)
    if pairs and pairs[-1][1] == len(text) and pairs[-1][0] > 0:
        start, end = pairs[-1]
        return {"raw": text, "archive": text[:start], "member": text[start + 1:end - 1]}
    return {"raw": text, "path": text}


def _archive_prefix(text):
    for start, end in groups(text):
        if start > 0 and (end == len(text) or text[end].isspace()):
            return text[:end], text[end:].strip()
    return None, None


def _reason(text):
    text = text.strip()
    pairs = groups(text)
    if not pairs or pairs[-1][1] != len(text):
        return None
    start, end = pairs[-1]
    referrer, symbol = text[:start].strip(), text[start + 1:end - 1]
    if not referrer and symbol == "--whole-archive":
        return {"reason": "whole-archive", "referrer": None, "symbol": None}
    if not referrer:
        return None
    return {"reason": "symbol", "referrer": entity(referrer), "symbol": symbol}


class GNUMapParser:
    def parse(self, raw: bytes) -> MapResult:
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as error:
            raise UnsupportedMap("Non-UTF8 map bytes are preserved but not decoded with replacement") from error
        if "\0" in text:
            raise UnsupportedMap("NUL bytes are not valid text map paths; raw input is preserved")
        lines, offsets, offset = [], [], 0
        for line in text.splitlines(keepends=True):
            offsets.append(offset)
            offset += len(line.encode("utf-8"))
            lines.append(line.rstrip("\r\n"))
        if any(re.match(r"\s*VMA\s+LMA\s+Size\s+Align", s) for s in lines[:20]):
            raise UnsupportedMap("LLD map layout is unsupported by the GNU ld adapter")
        markers = ("Archive member included to satisfy reference", "As-needed library included to satisfy reference",
                   "Linker script and memory map", "Memory Configuration")
        if not any(any(s.startswith(m) for m in markers) for s in lines):
            raise UnsupportedMap("No recognized GNU ld map structure")
        records, diagnostics, sections, known_files = [], [], [], set()

        def add(kind, data, first, last=None):
            last = first if last is None else last
            records.append(MapRecord(kind, data, first + 1, last + 1, offsets[first], tuple(lines[first:last + 1])))

        def problem(code, line, message):
            diagnostics.append({"code": code, "line_start": line + 1, "message": message})

        def remember(value):
            known_files.add(value)

        section, pending, section_name, cref = None, None, None, None

        def flush_pending():
            nonlocal pending
            if pending is not None:
                if pending["kind"] == "archive":
                    add("archive-selected", {**entity(pending["value"]), "reason": "unknown", "referrer": None, "symbol": None}, pending["line"])
                problem("map-incomplete-record", pending["line"], "Inclusion record has no recognized reason; raw record retained")
                pending = None

        def flush_cref():
            nonlocal cref
            if cref is not None:
                add("cross-reference", {"symbol": cref["symbol"], "entries": cref["entries"],
                                        "definition_status": "unverified", "entry_order": "as-reported"}, cref["start"], cref["end"])
                if not cref["entries"]:
                    problem("map-incomplete-cross-reference", cref["start"], "Symbol has no file entries")
                cref = None

        headings = {"Discarded input sections": "discarded", "There are no discarded input sections": "discarded", "Memory Configuration": "memory",
                    "Linker script and memory map": "map", "Cross Reference Table": "cref",
                    "Merging program properties": "properties", "Merging object attributes": "properties"}
        for i, line in enumerate(lines):
            stripped = line.strip()
            heading = ("archive" if line.startswith(markers[0]) else "as-needed" if line.startswith(markers[1]) else headings.get(stripped))
            if heading is not None:
                flush_pending(); flush_cref()
                section, section_name = heading, None
                sections.append(heading)
                continue
            if not stripped:
                continue
            if section == "cref":
                if re.fullmatch(r"Symbol\s+File", stripped):
                    continue
                if line[0].isspace():
                    if cref is None:
                        problem("map-orphan-cross-reference", i, "File continuation without a symbol")
                    else:
                        cref["entries"].append({"file": entity(stripped), "line": i + 1,
                                                "role": "first-listed" if not cref["entries"] else "subsequent-listed"})
                        cref["end"] = i
                    continue
                flush_cref()
                # GNU ld uses a minimum column width. Long/demangled symbols can
                # spill beyond it; prefer exact known file suffixes then spacing.
                candidates = [s for s in known_files if line.endswith(" " + s)]
                if candidates:
                    filename = max(candidates, key=len)
                    symbol = line[:-len(filename)].rstrip()
                else:
                    split = re.match(r"^(.*?)\s{2,}(\S.*)$", line)
                    symbol, filename = (split.group(1), split.group(2)) if split else (line, None)
                cref = {"symbol": symbol, "start": i, "end": i, "entries": []}
                if filename is not None:
                    cref["entries"].append({"file": entity(filename), "line": i + 1, "role": "first-listed"})
                continue
            if section in {"archive", "as-needed"}:
                if pending:
                    reason = _reason(stripped)
                    if reason is not None:
                        if pending["kind"] == "archive":
                            add("archive-selected", {**entity(pending["value"]), **reason}, pending["line"], i)
                        else:
                            add("as-needed", {"library": pending["value"], **reason}, pending["line"], i)
                        pending = None
                        continue
                    flush_pending()
                if section == "archive":
                    name, suffix = _archive_prefix(stripped)
                    if name is not None:
                        remember(name)
                        if not suffix:
                            pending = {"kind": "archive", "value": name, "line": i}
                            continue
                        reason = _reason(suffix)
                        if reason is not None:
                            add("archive-selected", {**entity(name), **reason}, i)
                        else:
                            add("archive-selected", {**entity(name), "reason": "unknown", "referrer": None, "symbol": None}, i)
                            problem("map-unknown-inclusion-reason", i, "Archive extraction reason is unsupported")
                        continue
                else:
                    split = re.match(r"^(\S+)\s+(.*)$", stripped)
                    if split and _reason(split.group(2)):
                        add("as-needed", {"library": split.group(1), **_reason(split.group(2))}, i)
                        continue
                    if not split:
                        pending = {"kind": "as-needed", "value": stripped, "line": i}
                        continue
                problem("map-unparsed-inclusion", i, "Unrecognized inclusion table line")
                continue
            load = re.match(r"^\s*LOAD\s+(.+?)\s*$", line)
            if load:
                value = load.group(1); remember(value)
                add("link-input", {"file": entity(value)}, i)
                continue
            if stripped in {"START GROUP", "END GROUP"}:
                add("input-group", {"event": stripped}, i)
                continue
            output = re.match(r"^OUTPUT\((.*)\s+(\S+)\)\s*$", stripped)
            if output:
                add("output", {"path": output.group(1), "bfd_format": output.group(2)}, i)
                continue
            if section in {"discarded", "map"}:
                # Input contributions are indented; unindented lines describe
                # output sections/linker-script expressions, not input files.
                if line[0].isspace():
                    match = re.match(r"^\s+(\.\S+|COMMON)\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+|[0-9]+)\s+(.+)$", line)
                    wrapped = re.match(r"^\s+(0x[0-9a-fA-F]+)\s+(0x[0-9a-fA-F]+|[0-9]+)\s+(.+)$", line)
                    if match:
                        name, address, size, origin = match.groups(); first = i
                    elif wrapped and section_name is not None:
                        name, first = section_name
                        address, size, origin = wrapped.groups()
                    else:
                        standalone = re.fullmatch(r"\s+(\.\S+|COMMON)\s*", line)
                        section_name = (standalone.group(1), i) if standalone else None
                        continue
                    section_name = None
                    if origin.startswith(("*", "load address", "size before relaxing")) or origin == "linker stubs":
                        continue
                    remember(origin)
                    add("input-section", {"section": name, "address": int(address, 16),
                                          "size": int(size, 16) if size.startswith("0x") else int(size),
                                          "file": entity(origin), "disposition": "discarded" if section == "discarded" else "retained",
                                          "allocation_flags": "unknown"}, first, i)
                else:
                    section_name = None
        flush_pending(); flush_cref()
        if "map" not in sections:
            diagnostics.append({"code": "map-main-section-unavailable", "line_start": 1, "message": "Only a GNU map fragment was supplied"})
        if "cref" not in sections:
            diagnostics.append({"code": "map-cross-reference-unavailable", "line_start": 1, "message": "Map has no Cross Reference Table"})
        if not any(r.kind == "output" for r in records):
            diagnostics.append({"code": "map-output-unavailable", "line_start": 1, "message": "Map OUTPUT identity is unavailable"})
        return MapResult("gnu-ld", tuple(records), tuple(diagnostics), tuple(sections))
