"""Bounded ELF and Unix ar parsing using only bytes; no loader invocation."""
from __future__ import annotations

import hashlib
import re
import struct
from collections import Counter


class BinaryFormatError(ValueError):
    pass


class UnsupportedBinaryFormat(BinaryFormatError):
    pass


MACHINES = {2: "sparc", 3: "x86", 8: "mips", 20: "ppc", 21: "ppc64", 22: "s390",
            40: "arm", 62: "x86_64", 183: "aarch64", 243: "riscv", 258: "loongarch"}
ELF_TYPES = {0: "ET_NONE", 1: "ET_REL", 2: "ET_EXEC", 3: "ET_DYN", 4: "ET_CORE"}


def _range(data, offset, size):
    if offset < 0 or size < 0 or offset > len(data) or size > len(data) - offset:
        raise BinaryFormatError(f"Byte range outside file: offset={offset}, size={size}")
    return offset + size


def _unpack(data, fmt, offset):
    _range(data, offset, struct.calcsize(fmt))
    return struct.unpack_from(fmt, data, offset)


def _string(data, start, end):
    _range(data, start, end - start)
    raw = bytes(data[start:end])
    terminator = raw.find(b"\0")
    if terminator < 0:
        raise BinaryFormatError("Unterminated ELF string")
    try:
        return raw[:terminator].decode("utf-8")
    except UnicodeDecodeError as error:
        raise UnsupportedBinaryFormat("Non-UTF8 ELF names are not silently replaced") from error


def parse_elf(data) -> dict:
    if bytes(data[:4]) != b"\x7fELF":
        raise UnsupportedBinaryFormat("Not ELF magic")
    _range(data, 0, 16)
    elf_class, encoding, ident_version = data[4], data[5], data[6]
    if elf_class not in (1, 2) or encoding not in (1, 2) or ident_version != 1:
        raise UnsupportedBinaryFormat("Unsupported ELF class, byte order or identification version")
    prefix = "<" if encoding == 1 else ">"
    bits = 32 if elf_class == 1 else 64
    header_fmt = prefix + ("HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH")
    values = _unpack(data, header_fmt, 16)
    typ, machine, version, entry, phoff, shoff, flags, ehsize, phentsize, phnum, shentsize, shnum, shstrndx = values
    if version != 1:
        raise UnsupportedBinaryFormat("Unsupported ELF version")
    header_size = 16 + struct.calcsize(header_fmt)
    if ehsize < header_size:
        raise BinaryFormatError("ELF header size is too small")
    _range(data, 0, ehsize)
    section_fmt = prefix + ("IIIIIIIIII" if bits == 32 else "IIQQQQIIQQ")
    section_size = struct.calcsize(section_fmt)
    if phnum == 0xffff or (shoff and (shnum == 0 or shstrndx == 0xffff)):
        if not shoff or shentsize < section_size:
            raise BinaryFormatError("Missing section zero for extended ELF numbering")
        section_zero = _unpack(data, section_fmt, shoff)
        if phnum == 0xffff:
            phnum = section_zero[7]
        if shnum == 0:
            shnum = section_zero[5]
        if shstrndx == 0xffff:
            shstrndx = section_zero[6]
    if shnum:
        if shentsize < section_size:
            raise BinaryFormatError("ELF section entry size is too small")
        _range(data, shoff, shnum * shentsize)
    program_fmt = prefix + ("IIIIIIII" if bits == 32 else "IIQQQQQQ")
    program_size = struct.calcsize(program_fmt)
    if phnum and phentsize < program_size:
        raise BinaryFormatError("ELF program header entry size is too small")
    _range(data, phoff, phnum * phentsize)
    programs = []
    for i in range(phnum):
        raw = _unpack(data, program_fmt, phoff + i * phentsize)
        if bits == 32:
            ptype, off, va, pa, filesz, memsz, pflags, align = raw
        else:
            ptype, pflags, off, va, pa, filesz, memsz, align = raw
        _range(data, off, filesz)
        programs.append({"type": ptype, "offset": off, "vaddr": va, "filesz": filesz, "memsz": memsz})
    interpreters, build_ids = [], []
    for program in programs:
        start, end = program["offset"], program["offset"] + program["filesz"]
        if program["type"] == 3:
            interpreters.append(_string(data, start, end))
        if program["type"] == 4:
            cursor = start
            while cursor + 12 <= end:
                namesz, descsz, note_type = _unpack(data, prefix + "III", cursor)
                name_start = cursor + 12
                desc_start = name_start + ((namesz + 3) & ~3)
                note_end = desc_start + ((descsz + 3) & ~3)
                if note_end > end:
                    raise BinaryFormatError("Truncated ELF note")
                if note_type == 3 and bytes(data[name_start:name_start + namesz]).rstrip(b"\0") == b"GNU":
                    build_ids.append(bytes(data[desc_start:desc_start + descsz]).hex())
                cursor = note_end
    dynamic = [p for p in programs if p["type"] == 2]
    if len(dynamic) > 1:
        raise UnsupportedBinaryFormat("Multiple PT_DYNAMIC segments need a separate policy")
    tags, needed, sonames, rpaths, runpaths = [], [], [], [], []
    if dynamic:
        segment = dynamic[0]
        fmt = prefix + ("iI" if bits == 32 else "qQ")
        width = struct.calcsize(fmt)
        if segment["filesz"] % width:
            raise BinaryFormatError("PT_DYNAMIC size is not a whole number of entries")
        terminated = False
        for offset in range(segment["offset"], segment["offset"] + segment["filesz"], width):
            tag, value = _unpack(data, fmt, offset)
            tags.append({"tag": tag, "value": value, "byte_offset": offset})
            if tag == 0:
                terminated = True
                break
        if not terminated:
            raise BinaryFormatError("PT_DYNAMIC has no DT_NULL terminator")
        strings = [t for t in tags if t["tag"] in (1, 14, 15, 29)]
        if strings:
            tables = {t["value"] for t in tags if t["tag"] == 5}
            sizes = {t["value"] for t in tags if t["tag"] == 10}
            if len(tables) != 1 or len(sizes) != 1:
                raise BinaryFormatError("Missing or conflicting DT_STRTAB/DT_STRSZ")
            va, size = next(iter(tables)), next(iter(sizes))
            loads = [p for p in programs if p["type"] == 1 and p["vaddr"] <= va and
                     va + size <= p["vaddr"] + p["filesz"]]
            if len(loads) != 1:
                raise BinaryFormatError("Dynamic string table is not uniquely mapped into file-backed PT_LOAD")
            table = loads[0]["offset"] + va - loads[0]["vaddr"]
            _range(data, table, size)
            for record in strings:
                if record["value"] >= size:
                    raise BinaryFormatError("Dynamic string offset exceeds DT_STRSZ")
                text = _string(data, table + record["value"], table + size)
                detail = {"name": text, "byte_offset": record["byte_offset"], "string_byte_offset": table + record["value"]}
                {1: needed, 14: sonames, 15: rpaths, 29: runpaths}[record["tag"]].append(detail)
    pie = any(t["tag"] == 0x6ffffffb and t["value"] & 0x08000000 for t in tags)
    kind = ("elf-relocatable" if typ == 1 else "elf-executable" if typ == 2 else
            ("elf-pie" if pie or (interpreters and not sonames) else "elf-shared-object") if typ == 3 else
            "elf-core" if typ == 4 else "elf-other")
    return {"format": "ELF", "class": bits, "byte_order": "little" if encoding == 1 else "big",
            "osabi": data[7], "abi_version": data[8], "machine": machine,
            "architecture": MACHINES.get(machine, "EM_" + str(machine)), "elf_type": typ,
            "elf_type_name": ELF_TYPES.get(typ, "ET_" + str(typ)), "kind": kind,
            "entry": entry, "flags": flags, "program_headers": phnum, "section_headers": shnum,
            "interpreter": interpreters, "gnu_build_ids": build_ids,
            "dynamic_table_present": bool(dynamic), "needed": needed,
            "needed_names": [p["name"] for p in needed], "sonames": sonames,
            "soname": sonames[0]["name"] if len(sonames) == 1 else None,
            "rpath": rpaths, "runpath": runpaths, "dynamic_tags": tags}


def _decimal(raw):
    try:
        value = int(raw.strip())
        if value < 0:
            raise ValueError()
        return value
    except ValueError as error:
        raise BinaryFormatError("Invalid ar decimal field") from error


def parse_archive(data) -> dict:
    magic = bytes(data[:8])
    if magic not in (b"!<arch>\n", b"!<thin>\n"):
        raise UnsupportedBinaryFormat("Not a supported Unix ar archive")
    thin, cursor, table = magic == b"!<thin>\n", 8, None
    members, special = [], []
    while cursor < len(data):
        _range(data, cursor, 60)
        header = bytes(data[cursor:cursor + 60])
        if header[58:60] != b"`\n":
            raise BinaryFormatError(f"Invalid ar member header at {cursor}")
        size = _decimal(header[48:58])
        token = header[:16].decode("ascii", errors="strict").rstrip()
        body = cursor + 60
        is_special = token in ("/", "//", "/SYM64/") or token.startswith("__.SYMDEF")
        stored = not thin or is_special
        payload_start, payload_size = body, size
        if token.startswith("#1/"):
            if thin:
                raise UnsupportedBinaryFormat("BSD extended names in thin archives are not supported")
            length = _decimal(token[3:].encode())
            if length > size:
                raise BinaryFormatError("BSD member name exceeds member size")
            _range(data, body, size)
            try:
                name = bytes(data[body:body + length]).rstrip(b"\0").decode("utf-8")
            except UnicodeDecodeError as error:
                raise UnsupportedBinaryFormat("Non-UTF8 ar name") from error
            payload_start += length
            payload_size -= length
        elif thin and token.startswith("/") and ":" in token:
            raise UnsupportedBinaryFormat("Nested thin archive references are not supported")
        elif re.fullmatch(r"/\d+\s*/?", token):
            if table is None:
                raise BinaryFormatError("GNU ar long-name reference has no string table")
            # GNU ar also accepts a terminator slash after field padding.
            # Retain the raw field in thin archives.
            offset = int(token[1:].removesuffix("/").rstrip())
            if offset >= len(table):
                raise BinaryFormatError("GNU ar long-name offset is out of bounds")
            end = table.find(b"\n", offset)
            if end < 0:
                raise BinaryFormatError("Unterminated GNU ar long name")
            try:
                name = table[offset:end].removesuffix(b"/").decode("utf-8")
            except UnicodeDecodeError as error:
                raise UnsupportedBinaryFormat("Non-UTF8 ar name") from error
        else:
            name = token if is_special else token.removesuffix("/")
        is_special = is_special or name.startswith("__.SYMDEF")
        if stored:
            _range(data, body, size)
        if token == "//":
            table = bytes(data[body:body + size])
        if is_special:
            special.append({"name": name, "header_byte_offset": cursor, "size": size})
        else:
            member = {"ordinal": len(members), "name": name, "raw_name_field": header[:16].decode("ascii"), "header_byte_offset": cursor,
                      "data_byte_offset": payload_start if stored else None, "size": payload_size,
                      "storage": "embedded" if stored else "external", "sha256": None,
                      "format": "external" if thin else "unknown", "elf": None,
                      "inclusion_in_final_binary": "unverified"}
            if stored:
                view = memoryview(data)[payload_start:payload_start + payload_size]
                try:
                    member["sha256"] = hashlib.sha256(view).hexdigest()
                    if bytes(view[:4]) == b"\x7fELF":
                        member["format"] = "ELF"
                        try:
                            elf = parse_elf(view)
                            member["elf"] = {key: elf[key] for key in ("class", "byte_order", "machine", "architecture", "elf_type", "kind")}
                        except BinaryFormatError as error:
                            member["format"] = "invalid-ELF"
                            member["error"] = str(error)
                    elif bytes(view[:4]) in (b"BC\xc0\xde", b"\xde\xc0\x17\x0b"):
                        member["format"] = "LLVM-bitcode"
                finally:
                    view.release()
            members.append(member)
        cursor = body + size + size % 2 if stored else body
        if cursor > len(data):
            raise BinaryFormatError("Missing ar alignment byte")
    names = Counter(m["name"] for m in members)
    return {"format": "ar", "kind": "thin-archive" if thin else "static-archive", "thin": thin,
            "members": members, "member_count": len(members), "special_members": special,
            "duplicate_member_names": sorted(name for name, count in names.items() if count > 1),
            "membership_is_link_inclusion": False}
