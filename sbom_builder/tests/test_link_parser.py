import unittest
from pathlib import Path

from sbom_builder.link.formats import UnsupportedMap
from sbom_builder.link.gnu_ld import GNUMapParser
from sbom_builder.ledger import read_json


class GNUMapParserTests(unittest.TestCase):
    def parse(self, body):
        return GNUMapParser().parse(body.encode("utf-8"))

    def test_inline_wrapped_nested_symbol_and_whole_archive(self):
        result = self.parse("""Archive member included to satisfy reference by file (symbol)

lib one.a(first.o)           main.o (space::method(int, int))
lib two.a(first.o)
                              lib one.a(first.o) (helper)
lib all.a(all.o)             (--whole-archive)

Linker script and memory map
LOAD lib one.a
OUTPUT(program elf64-x86-64)
""")
        rows = [r for r in result.records if r.kind == "archive-selected"]
        self.assertEqual(len(rows), 3)
        self.assertEqual(rows[0].data["symbol"], "space::method(int, int)")
        self.assertEqual(rows[1].data["referrer"]["member"], "first.o")
        self.assertEqual((rows[1].line_start, rows[1].line_end), (4, 5))
        self.assertEqual(rows[2].data["reason"], "whole-archive")
        self.assertIsNone(rows[2].data["symbol"])

    def test_retained_discarded_wrapped_and_zero_sections_are_distinct(self):
        result = self.parse("""Discarded input sections
 .text.dead 0x00000000 0x14 lib.a(dead.o)
Linker script and memory map
LOAD lib.a
 .text.long_function_name
                0x00001000 0x20 lib.a(live.o)
 .data 0x00002000 0x0 lib.a(live.o)
OUTPUT(program elf64-x86-64)
""")
        rows = [r for r in result.records if r.kind == "input-section"]
        self.assertEqual([r.data["disposition"] for r in rows], ["discarded", "retained", "retained"])
        self.assertEqual([r.data["size"] for r in rows], [20, 32, 0])
        self.assertEqual((rows[1].line_start, rows[1].line_end), (5, 6))

    def test_cross_reference_long_demangled_symbols_and_order(self):
        symbol = "a_very_long_namespace::method with spaces(int, int)"
        result = self.parse("Linker script and memory map\nLOAD lib.a\n .text 0x1000 0x10 lib.a(a.o)\n"
                            "OUTPUT(x elf64-x86-64)\nCross Reference Table\n\nSymbol File\n" +
                            symbol + " lib.a(a.o)\n                                                  main.o\n"
                            "undefined_or_wrapped_symbol\n                                                  user.o\n")
        rows = [r for r in result.records if r.kind == "cross-reference"]
        self.assertEqual(rows[0].data["symbol"], symbol)
        self.assertEqual([e["file"]["raw"] for e in rows[0].data["entries"]], ["lib.a(a.o)", "main.o"])
        self.assertEqual(rows[1].data["definition_status"], "unverified")
        self.assertEqual(rows[1].data["entries"][0]["role"], "first-listed")

    def test_unknown_dialect_bad_encoding_and_truncated_records(self):
        for raw in [b"VMA LMA Size Align Out In Symbol\n", b"LOAD foo.a\n", b"\xff", b"Linker script and memory map\nLOAD bad\0path\n"]:
            with self.assertRaises(UnsupportedMap): GNUMapParser().parse(raw)
        result = self.parse("Archive member included to satisfy reference by file (symbol)\nlib.a(x.o)\n")
        self.assertEqual(result.records[0].kind, "archive-selected")
        self.assertTrue(any(d["code"] == "map-incomplete-record" for d in result.diagnostics))

    def test_as_needed_is_separate_from_load(self):
        result = self.parse("""As-needed library included to satisfy reference by file (symbol)
libused.so.1                 main.o (needed@@VER_1)
Discarded input sections
Linker script and memory map
LOAD libused.so
LOAD libunused.so
OUTPUT(x elf64-x86-64)
""")
        self.assertEqual([r.data["library"] for r in result.records if r.kind == "as-needed"], ["libused.so.1"])
        self.assertEqual(len([r for r in result.records if r.kind == "link-input"]), 2)

    def test_crlf_utf8_raw_lines_and_offsets(self):
        raw = "Linker script and memory map\r\nLOAD каталог/объект.o\r\nOUTPUT(x elf64-x86-64)\r\n".encode("utf-8")
        record = GNUMapParser().parse(raw).records[0]
        self.assertEqual(record.byte_offset, raw.index(b"LOAD"))
        self.assertEqual(record.raw_lines, ("LOAD каталог/объект.o",))


if __name__ == "__main__": unittest.main()
