"""Positive embedded-code indicators from defined ELF functions. Never execute input."""
from __future__ import annotations

import re
import struct
from collections import defaultdict

# Each signature requires all functions. No imported, zero-size or data symbols.
SIGNATURES = {
    "protobuf-c": ("protobuf_c_version","protobuf_c_message_check"),
    "cfl": ("cfl_array_create","cfl_array_destroy"),
    "cmetrics": ("cmt_create","cmt_destroy"),
    "ctraces": ("ctr_create","ctr_destroy"),
    "cprofiles": ("cprof_create","cprof_destroy"),
    "chunkio": ("cio_create","cio_destroy","cio_chunk_close"),
    "monkey": ("mk_buffer_cat","mk_cache_worker_init","mk_channel_clean"),
    "libco": ("co_active","co_create","co_delete","co_switch"),
    "luajit": ("luaJIT_setmode","luaL_newstate","lua_close"),
    "mpack": ("mpack_reader_init","mpack_writer_init"),
    "snappy-c": ("snappy_compress","snappy_uncompress"),
    "jsmn": ("jsmn_parse","jsmn_init"),
    "lwrb": ("lwrb_init","lwrb_read"),
    "miniz": ("tdefl_init","tinfl_decompress"),
    "simdutf": ("_ZN7simdutf13validate_utf8EPKcm","_ZN7simdutf25validate_utf8_with_errorsEPKcm"),
    "libbacktrace": ("backtrace_create_state","backtrace_full"),
    "libmaxminddb": ("MMDB_lib_version", "MMDB_open", "MMDB_close"),
    "sqlite": ("sqlite3_libversion", "sqlite3_open"),
    "librdkafka": ("rd_kafka_version", "rd_kafka_new"),
    "openssl": ("OpenSSL_version", "OpenSSL_version_num"),
    "zlib": ("zlibVersion", "inflate", "deflate"),
    "zstd": ("ZSTD_versionNumber", "ZSTD_compress"),
    "xxhash": ("XXH_versionNumber", "XXH32", "XXH64"),
    "c-ares": ("ares_init", "ares_destroy"),
    "oniguruma-compatible": ("onig_new", "onig_free"),
    "libstemmer": ("sb_stemmer_new", "sb_stemmer_delete"),
    "dpdk": ("rte_eal_init", "rte_eth_dev_count_avail"),
    "msgpack-c": ("msgpack_unpack", "msgpack_unpack_next"),
    "nghttp2": ("nghttp2_session_del", "nghttp2_session_client_new"),
}
WANTED = {fn.encode() for signature in SIGNATURES.values() for fn in signature} | {
    b"sqlite3_libversion_number", b"SSL_new", b"SSL_CTX_new", b"flb_version", b"ly_version_proj_str", b"ly_version_so_str", b"rte_version_year", b"rte_version_month",
    b"rte_version_minor", b"rte_version_suffix", b"rte_version_prefix"}


def _functions(data, elf, wanted=WANTED):
    """Use only the file-backed bytes of executable sections in a parsed ELF."""
    is64 = elf["class"] == 64
    order = "<" if elf["byte_order"] == "little" else ">"
    header = struct.unpack_from(order + ("HHIQQQIHHHHHH" if is64 else "HHIIIIIHHHHHH"), data, 16)
    section = struct.Struct(order + ("IIQQQQIIQQ" if is64 else "IIIIIIIIII"))
    symbol = struct.Struct(order + ("IBBHQQ" if is64 else "IIIBBH"))
    count = elf["section_headers"]
    if count > 65536:
        raise ValueError("Too many sections for function analysis")
    sections = [section.unpack_from(data, header[5] + i*header[10]) for i in range(count)]
    found = defaultdict(set)
    budget = 3000000
    for _, kind, _, _, off, size, link, _, _, step in sections:
        if kind not in (2, 11):
            continue
        if link >= count or step != symbol.size or size % step or off+size > len(data):
            raise ValueError("Invalid ELF symbol table")
        strings = sections[link]
        begin, end = strings[4], strings[4]+strings[5]
        if strings[1] != 3 or end > len(data):
            raise ValueError("Invalid ELF string table")
        budget -= size//step
        if budget < 0:
            raise ValueError("ELF symbol budget exceeded")
        for pos in range(off, off+size, step):
            if is64:
                name, info, _, index, va, length = symbol.unpack_from(data, pos)
            else:
                name, va, length, info, _, index = symbol.unpack_from(data, pos)
            if info & 15 != 2 or not (0 < index < count) or not length or begin+name >= end:
                continue
            start = begin+name
            stop = data.find(b"\0", start, min(end, start+64))
            if stop < 0 or data[start:stop] not in wanted:
                continue
            sec = sections[index]
            delta = va-sec[3]
            if sec[1] != 1 or sec[2] & 6 != 6 or delta < 0 or delta+length > sec[5]:
                continue
            offset = sec[4]+delta
            if offset+length <= len(data):
                found[data[start:stop].decode()].add((va, offset, length))
    return found, sections


def _version(data, function, location, sections):
    va, offset, length = location
    if length > 1024:
        return None
    code = data[offset:offset+length]
    # Only recognize a constant return, with optional CET and frame prologue.
    m = re.fullmatch(rb"(?:\xf3\x0f\x1e\xfa)?(?:\x55\x48\x89\xe5)?\xb8(.{4})\x5d?\xc3", code, re.S)
    if m:
        number = int.from_bytes(m[1], "little")
        if function == "sqlite3_libversion_number" and 3000000 <= number < 4000000:
            return f"{number//1000000}.{number//1000%1000}.{number%1000}"
        if function == "rd_kafka_version" and number & 255 == 255:
            return ".".join(map(str, number.to_bytes(4, "big")[:3]))
        if function in ("ZSTD_versionNumber", "XXH_versionNumber") and 0 < number < 1000000:
            return f"{number//10000}.{number//100%100}.{number%100}"
    if function not in ("protobuf_c_version","MMDB_lib_version", "sqlite3_libversion", "zlibVersion", "OpenSSL_version", "flb_version", "ly_version_proj_str", "ly_version_so_str"):
        return None
    # Follow RIP-relative LEA instructions from the version function only.
    values, banners = set(), set()
    for ins in re.finditer(rb"\x48\x8d[\x05\x35\x3d](.{4})", code, re.S):
        dest = va+ins.end()+int.from_bytes(ins[1], "little", signed=True)
        for _, kind, flags, addr, start, size, *_ in sections:
            if kind != 1 or not flags & 2 or flags & 1 or not addr <= dest < addr+size:
                continue
            pos = start+dest-addr
            raw = data[pos:min(pos+96, start+size)]
            if b"\0" not in raw:
                continue
            text = raw.split(b"\0", 1)[0]
            if re.fullmatch(rb"\d+\.\d+\.\d+(?:\.\d+)?", text):
                values.add(text.decode())
            if banner := re.match(rb"OpenSSL (\d+\.\d+\.\d+) ", text):
                banners.add(banner[1].decode())
    if function == "OpenSSL_version" and banners != values:
        return None
    return next(iter(values)) if len(values) == 1 else None


def _dpdk(data, found, sections):
    # rte_version.c formats release builds using YEAR.MONTH.MINOR.
    parts = {}
    for key in ("year", "month", "minor", "suffix", "prefix"):
        matches = found.get("rte_version_"+key, set())
        if len(matches) != 1:
            return None
        va, off, size = next(iter(matches))
        if size > 16:
            return None
        code = data[off:off+size]
        if key in ("suffix", "prefix"):
            if not re.fullmatch(rb"\x48\x8d\x05.{4}\xc3", code, re.S):
                return None
            addr = va+7+int.from_bytes(code[3:7], "little", signed=True)
            expected = b"DPDK\0" if key == "prefix" else b"\0"
            if not any(kind == 1 and flags & 2 and not flags & 1 and
                       0 <= addr-base <= length-len(expected) and
                       data[start+addr-base:start+addr-base+len(expected)] == expected
                       for _, kind, flags, base, start, length, *_ in sections):
                return None
        elif code == b"\x31\xc0\xc3":
            parts[key] = 0
        elif re.fullmatch(rb"\xb8.{4}\xc3", code, re.S):
            parts[key] = int.from_bytes(code[1:5], "little")
        else:
            return None
    if 1 <= parts["month"] <= 12 and 0 < parts["year"] < 100 and parts["minor"] < 100:
        return "{year}.{month:02d}.{minor}".format(**parts)
    return None


def _banner(data, sections, pattern):
    hits = {}
    for _, kind, flags, _, offset, size, *_ in sections:
        if kind == 1 and flags & 2 and not flags & 5 and offset+size <= len(data):
            for hit in pattern.finditer(data, offset, offset+size):
                hits[hit[1].decode()] = hit.start()
    if len(hits) == 1:
        version, offset = next(iter(hits.items()))
        return {"version": version, "offset": offset, "method": "embedded-version-banner"}


def inspect(data, elf, path, *, shared=False):
    executable = elf["kind"] in ("elf-executable", "elf-pie")
    if not executable and elf["kind"] != "elf-shared-object":
        return [], None
    found, sections = _functions(data, elf)
    x64 = elf["machine"] == 62 and elf["class"] == 64 and elf["byte_order"] == "little"
    own = None
    if path.endswith("/fluent-bit") and x64 and len(found["flb_version"]) == 1:
        loc = next(iter(found["flb_version"]))
        if version := _version(data, "flb_version", loc, sections):
            own = {"version": version, "offset": loc[1], "method": "flb_version"}
    elif (elf["soname"] or "").startswith("libyang.so.") and x64 and len(found["ly_version_proj_str"]) == 1:
        loc = next(iter(found["ly_version_proj_str"]))
        if version := _version(data, "ly_version_proj_str", loc, sections):
            own = {"version": version, "offset": loc[1], "method": "ly_version_proj_str"}
            if len(found["ly_version_so_str"]) == 1:
                own["abi_version"] = _version(data, "ly_version_so_str", next(iter(found["ly_version_so_str"])), sections)
    elif (elf["soname"] or "").startswith("libfrr.so."):
        own = _banner(data, sections, re.compile(rb"FRRouting/(\d+\.\d+\.\d+)\0"))
    elif path.rsplit("/", 1)[-1] in ("searchd","indexer","index_converter","indextool","spelldump","wordbreaker"):
        own = _banner(data, sections, re.compile(rb"Manticore (\d+\.\d+\.\d+) [0-9a-f]{7,40}@[0-9]+\0"))
    dpdk = _dpdk(data, found, sections) if x64 else None
    if dpdk and (elf["soname"] or "").startswith("librte_eal.so."):
        own = {"version": dpdk, "method": "rte_version", "offset": next(iter(found["rte_version_year"]))[1]}
    if not executable and not shared:
        return [], own
    result = []
    for name, signature in SIGNATURES.items():
        if not all(fn in found for fn in signature):
            continue
        if name == "openssl" and {"SSL_new", "SSL_CTX_new"} <= found.keys():
            signature += ("SSL_new", "SSL_CTX_new")
        locations = found[signature[0]]
        version = None
        if len(locations) == 1 and x64:
            version = _version(data, signature[0], next(iter(locations)), sections)
        if name == "sqlite" and not version and x64 and len(found["sqlite3_libversion_number"]) == 1:
            signature += ("sqlite3_libversion_number",)
            version = _version(data, signature[-1], next(iter(found[signature[-1]])), sections)
        if name == "luajit":
            banner=_banner(data,sections,re.compile(rb"LuaJIT (\d+\.\d+\.\d+)\0"))
            if banner:
                version=banner["version"]
        if name == "dpdk" and dpdk:
            version = dpdk
            signature += tuple("rte_version_"+part for part in ("year","month","minor","suffix","prefix"))
        if not executable and re.fullmatch(r"lib"+re.escape(name.removeprefix("lib"))+r"\.so(?:\..*)?",path.rsplit("/",1)[-1]):
            continue
        result.append({"name": name, "version": version,
                       "functions": {fn: sorted(row[1] for row in found[fn]) for fn in signature}})
    return result, own
