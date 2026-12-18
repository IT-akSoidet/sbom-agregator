import hashlib
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

from sbom_builder.binary.formats import BinaryFormatError, UnsupportedBinaryFormat, parse_archive, parse_elf


def elf_fixture(bits=64, endian="little", dynamic=True, extended=False):
    prefix = "<" if endian == "little" else ">"
    data = bytearray(1024 if dynamic or extended else (64 if bits == 64 else 52))
    data[:16] = b"\x7fELF" + bytes([2 if bits == 64 else 1, 1 if endian == "little" else 2, 1, 0, 0]) + bytes(7)
    fmt = prefix + ("HHIQQQIHHHHHH" if bits == 64 else "HHIIIIIHHHHHH")
    hdr, phsize, shsize = (64, 56, 64) if bits == 64 else (52, 32, 40)
    phnum = 2 if dynamic else 0
    struct.pack_into(fmt, data, 16, 3 if dynamic else 2, 62 if bits == 64 else 40, 1, 0,
                     hdr if dynamic else 0, 0x380 if extended else 0, 0, hdr, phsize,
                     0xffff if extended else phnum, shsize, 1 if extended else 0, 0)
    if dynamic:
        strings = b"\0libexample.so.7\0libself.so.2\0/old/rpath\0$ORIGIN/lib\0"
        data[0x300:0x300 + len(strings)] = strings
        values = [(5, 0x400300), (10, len(strings)), (1, 1), (14, 17), (15, 30), (29, 41), (0, 0)]
        # Derive string offsets rather than mirroring the parser's arithmetic.
        values[3] = (14, strings.index(b"libself"))
        values[4] = (15, strings.index(b"/old"))
        values[5] = (29, strings.index(b"$ORIGIN"))
        dyn_fmt = prefix + ("qQ" if bits == 64 else "iI")
        for i, value in enumerate(values):
            struct.pack_into(dyn_fmt, data, 0x100 + i * struct.calcsize(dyn_fmt), *value)
        if bits == 64:
            struct.pack_into(prefix + "IIQQQQQQ", data, hdr, 1, 4, 0, 0x400000, 0, len(data), len(data), 0x1000)
            struct.pack_into(prefix + "IIQQQQQQ", data, hdr + phsize, 2, 4, 0x100, 0x400100, 0, len(values)*16, len(values)*16, 8)
        else:
            struct.pack_into(prefix + "IIIIIIII", data, hdr, 1, 0, 0x400000, 0, len(data), len(data), 4, 0x1000)
            struct.pack_into(prefix + "IIIIIIII", data, hdr + phsize, 2, 0x100, 0x400100, 0, len(values)*8, len(values)*8, 4, 4)
    if extended:
        struct.pack_into(prefix + ("IIQQQQIIQQ" if bits == 64 else "IIIIIIIIII"), data, 0x380,
                         0, 0, 0, 0, 0, 0, 0, phnum, 0, 0)
    return bytes(data)


def ar_member(name, content):
    header = (name.ljust(16) + "0".ljust(12) + "0".ljust(6) + "0".ljust(6) + "100644".ljust(8)
              + str(len(content)).ljust(10) + "`\n").encode("ascii")
    return header + content + (b"\n" if len(content) % 2 else b"")


class FormatTests(unittest.TestCase):
    def test_elf32_64_both_byte_orders_and_dynamic_values(self):
        for bits in (32, 64):
            for endian in ("little", "big"):
                with self.subTest(bits=bits, endian=endian):
                    result = parse_elf(elf_fixture(bits, endian))
                    self.assertEqual((result["class"], result["byte_order"]), (bits, endian))
                    self.assertEqual(result["needed_names"], ["libexample.so.7"])
                    self.assertEqual(result["soname"], "libself.so.2")
                    self.assertEqual(result["rpath"][0]["name"], "/old/rpath")
                    self.assertEqual(result["runpath"][0]["name"], "$ORIGIN/lib")

    def test_zero_needed_and_extended_program_numbering(self):
        result = parse_elf(elf_fixture(dynamic=False))
        self.assertEqual(result["needed_names"], [])
        self.assertFalse(result["dynamic_table_present"])
        self.assertEqual(parse_elf(elf_fixture(extended=True))["needed_names"], ["libexample.so.7"])

    def test_dynamic_zero_needed_unknown_machine_core_and_non_utf8(self):
        data = bytearray(elf_fixture())
        struct.pack_into("<qQ", data, 0x120, 0, 0)
        parsed = parse_elf(data)
        self.assertTrue(parsed["dynamic_table_present"])
        self.assertEqual(parsed["needed_names"], [])
        data = bytearray(elf_fixture(dynamic=False))
        struct.pack_into("<HH", data, 16, 4, 65000)
        parsed = parse_elf(data)
        self.assertEqual(parsed["kind"], "elf-core")
        self.assertEqual(parsed["architecture"], "EM_65000")
        data = bytearray(elf_fixture()); data[0x301] = 255
        with self.assertRaises(UnsupportedBinaryFormat): parse_elf(data)

    def test_archive_invalid_elf_bitcode_thin_references_and_truncation(self):
        result = parse_archive(b"!<arch>\n" + ar_member("broken.o/", b"\x7fELF") + ar_member("llvm.o/", b"BC\xc0\xde"))
        self.assertEqual([m["format"] for m in result["members"]], ["invalid-ELF", "LLVM-bitcode"])
        for data in [b"!<arch>\n" + ar_member("x.o/", b"x")[:-1],
                     b"!<thin>\n" + ar_member("/0:10", b"")]:
            with self.assertRaises(BinaryFormatError): parse_archive(data)
        # An external thin member can point anywhere; parsing never reads it.
        result = parse_archive(b"!<thin>\n" + ar_member("//", b"../../missing.o/\n") + ar_member("/0", b""))
        self.assertEqual(result["members"][0]["name"], "../../missing.o")
        self.assertIsNone(result["members"][0]["sha256"])

    def test_elf_bounds_unknown_class_missing_null_and_bad_strings(self):
        for data in (b"\x7fELF", elf_fixture()[:100], elf_fixture()[:400]):
            with self.subTest(size=len(data)), self.assertRaises(BinaryFormatError):
                parse_elf(data)
        data = bytearray(elf_fixture()); data[4] = 9
        with self.assertRaises(UnsupportedBinaryFormat): parse_elf(data)
        data = bytearray(elf_fixture()); struct.pack_into("<qQ", data, 0x160, 1, 9999)
        with self.assertRaises(BinaryFormatError): parse_elf(data)
        data = bytearray(elf_fixture()); struct.pack_into("<qQ", data, 0x120, 1, 9999)
        with self.assertRaises(BinaryFormatError): parse_elf(data)

    def test_archive_empty_duplicate_members_offsets_and_hashes(self):
        self.assertEqual(parse_archive(b"!<arch>\n")["member_count"], 0)
        data = b"!<arch>\n" + ar_member("same.o/", b"one") + ar_member("same.o/", b"two")
        result = parse_archive(data)
        self.assertEqual(result["duplicate_member_names"], ["same.o"])
        self.assertEqual([m["ordinal"] for m in result["members"]], [0, 1])
        self.assertEqual(result["members"][1]["header_byte_offset"], 72)
        self.assertEqual(result["members"][0]["sha256"], hashlib.sha256(b"one").hexdigest())
        self.assertFalse(result["membership_is_link_inclusion"])

    def test_gnu_long_names_bsd_extended_names_and_malformed_archives(self):
        table = b"very-long-object-name.o/\n"
        result = parse_archive(b"!<arch>\n" + ar_member("//", table) + ar_member("/0", b"payload"))
        self.assertEqual(result["members"][0]["name"], "very-long-object-name.o")
        result = parse_archive(b"!<arch>\n" + ar_member("//", table) + ar_member("/0             /", b"payload"))
        self.assertEqual(result["members"][0]["name"], "very-long-object-name.o")
        name = b"object name.o"
        result = parse_archive(b"!<arch>\n" + ar_member("#1/" + str(len(name)), name + b"payload"))
        self.assertEqual(result["members"][0]["name"], "object name.o")
        self.assertEqual(result["members"][0]["sha256"], hashlib.sha256(b"payload").hexdigest())
        for data in (b"!<arch>\nno", b"!<arch>\n" + ar_member("/999", b"x"), b"not ar"):
            with self.assertRaises(BinaryFormatError): parse_archive(data)

    @unittest.skipUnless(shutil.which("cc") and shutil.which("ar") and shutil.which("readelf"), "local fixture tools unavailable")
    def test_real_native_fixtures_against_readelf_and_ar_without_execution(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "tiny.c").write_text('extern int puts(const char*); int example(void){return puts("x");}\n')
            (root / "start.c").write_text('void _start(void){}\n')
            commands = [["cc", "-fPIC", "-c", "tiny.c", "-o", "very-long-object-name.o"],
                        ["cc", "-shared", "very-long-object-name.o", "-Wl,-soname,libtiny.so.9", "-Wl,-rpath,$ORIGIN/lib", "-o", "libtiny.so"],
                        ["cc", "-nostdlib", "-static", "-Wl,-e,_start", "start.c", "-o", "static-executable"],
                        ["ar", "rcs", "regular.a", "very-long-object-name.o"],
                        ["ar", "rcsT", "thin.a", "very-long-object-name.o"]]
            for command in commands:
                subprocess.run(command, cwd=root, check=True, capture_output=True)
            result = parse_elf((root / "libtiny.so").read_bytes())
            oracle = subprocess.run(["readelf", "-d", str(root / "libtiny.so")], check=True, capture_output=True, text=True).stdout
            self.assertIn("libtiny.so.9", oracle)
            self.assertEqual(result["soname"], "libtiny.so.9")
            self.assertEqual(result["runpath"][0]["name"], "$ORIGIN/lib")
            self.assertIn("libc.so.6", result["needed_names"])
            self.assertEqual(parse_elf((root / "static-executable").read_bytes())["needed_names"], [])
            self.assertEqual(parse_elf((root / "very-long-object-name.o").read_bytes())["elf_type"], 1)
            regular = parse_archive((root / "regular.a").read_bytes())
            thin = parse_archive((root / "thin.a").read_bytes())
            self.assertEqual(regular["members"][0]["format"], "ELF")
            self.assertEqual(thin["members"][0]["name"], "very-long-object-name.o")
            self.assertIsNone(thin["members"][0]["sha256"])
            self.assertEqual(thin["members"][0]["storage"], "external")


if __name__ == "__main__": unittest.main()
