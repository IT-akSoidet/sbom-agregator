import json
import subprocess
import tempfile
import unittest
from pathlib import Path

from sbom_builder.link.capture import load_capture
from sbom_builder.link.gnu_ld import GNUMapParser
from sbom_builder.link.workflow import analyze_link_maps
from sbom_builder.model import Assertion
from sbom_builder.runner import RunSession
from link_fixture import AVAILABLE, LinkFixture


@unittest.skipUnless(AVAILABLE, "Native fixture tools unavailable")
class NativeLinkTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="sbom link ")
        self.addCleanup(self.temporary.cleanup)
        self.fixture = LinkFixture(self.temporary.name)

    def simple(self):
        f = self.fixture
        f.compile("main.c", "extern int used(void); int main(void){return used();}")
        used = f.compile("used.c", "int used(void){return 7;}")
        unused = f.compile("unused.c", "int unused(void){return 9;}")
        f.archive("libtest.a", [used, unused])
        return f.link("simple", ["../main.o", "../libtest.a"])

    def test_selected_member_is_a_subset_of_passed_archive(self):
        linked = self.simple()
        parsed = GNUMapParser().parse(linked["map"].read_bytes())
        selected = [r for r in parsed.records if r.kind == "archive-selected"]
        self.assertEqual([r.data["member"] for r in selected], ["used.o"])
        self.assertEqual(selected[0].data["symbol"], "used")
        self.assertEqual(selected[0].data["referrer"]["raw"], "../main.o")
        symbols = self.fixture.symbols(linked)
        self.assertIn("used", symbols); self.assertNotIn("unused", symbols)
        result = self.fixture.analyze(linked)
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["scopes"][0]["binding"]["status"], "verified-capture")
        self.assertEqual(result["scopes"][0]["counts"]["response_files"], 2)
        run = RunSession.load(Path(result["directory"]))
        records = run.ledger.read()
        self.assertTrue(any(type(r).__name__ == "Relationship" and r.kind == "link-map-output" and r.status.value == "resolved" for r in records))
        context = next(r for r in records if isinstance(r, Assertion) and r.predicate == "link:context")
        self.assertEqual(list(context.value["command"]["argv"]), linked["data"]["command"]["argv"])
        self.assertIn("GNU ld", context.value["linker"]["version"])
        self.assertEqual(context.value["link_cwd"], linked["link_cwd"])
        from sbom_builder.link.reconcile import verify_link_run
        import shutil
        shutil.rmtree(linked["capture_run"])
        checked = verify_link_run(result["directory"])
        self.assertTrue(checked["ok"], checked)
        self.assertEqual(checked["counts"]["verified_binding_checks"], 1)

    def test_whole_archive_extraction_is_distinct_from_gc_retention(self):
        f = self.fixture
        f.compile("main.c", "extern int live(void); int main(void){return live();}")
        live = f.compile("live.c", "int live(void){return 1;} int dead_same_object(void){return 2;}")
        dead = f.compile("dead.c", "int dead_object(void){return 3;}")
        f.archive("all.a", [live, dead])
        linked = f.link("whole-gc", ["--gc-sections", "../main.o", "--whole-archive", "../all.a", "--no-whole-archive"])
        parsed = GNUMapParser().parse(linked["map"].read_bytes())
        selected = [r for r in parsed.records if r.kind == "archive-selected"]
        self.assertEqual({r.data["member"] for r in selected}, {"live.o", "dead.o"})
        self.assertTrue(all(r.data["reason"] == "whole-archive" for r in selected))
        symbols = f.symbols(linked)
        self.assertIn("live", symbols)
        self.assertNotIn("dead_same_object", symbols); self.assertNotIn("dead_object", symbols)
        sections = [r.data for r in parsed.records if r.kind == "input-section"]
        self.assertTrue(any(r["section"] == ".text.dead_object" and r["disposition"] == "discarded" for r in sections))
        self.assertFalse(any(r["file"].get("member") == "dead.o" and r["disposition"] == "retained" and r["size"] > 0 for r in sections))
        result = f.analyze(linked)
        self.assertEqual(result["scopes"][0]["binding"]["status"], "verified-capture")
        self.assertEqual(result["scopes"][0]["counts"]["archive-selected"], 2)

    def test_multiple_archives_same_member_name_and_symbol_chain(self):
        f = self.fixture
        f.compile("main.c", "extern int first(void); int main(void){return first();}")
        first = f.compile("left/same.c", "extern int second(void); int first(void){return second();}")
        second = f.compile("right/same.c", "int second(void){return 42;}")
        f.archive("left.a", [first]); f.archive("right.a", [second])
        linked = f.link("chain", ["../main.o", "../left.a", "../right.a"])
        result = f.analyze(linked)
        selected = result["scopes"][0]["selected_members"]
        self.assertEqual([r["data"]["member"] for r in selected], ["same.o", "same.o"])
        self.assertEqual(len({r["artifact_id"] for r in selected}), 2)
        self.assertEqual(selected[1]["data"]["referrer"]["raw"], "../left.a(same.o)")
        self.assertEqual(selected[1]["data"]["symbol"], "second")
        self.assertTrue({"first", "second"}.issubset(f.symbols(linked)))

    def test_duplicate_names_inside_one_archive_remain_ambiguous_occurrences(self):
        f = self.fixture
        f.compile("main.c", "extern int first(void); extern int second(void); int main(void){return first()+second();}")
        first = f.compile("left/same.c", "int first(void){return 1;}")
        second = f.compile("right/same.c", "int second(void){return 2;}")
        f.archive("duplicates.a", [first, second])
        linked = f.link("duplicates", ["../main.o", "../duplicates.a"])
        result = f.analyze(linked)
        selected = result["scopes"][0]["selected_members"]
        self.assertEqual(len(selected), 2)
        self.assertNotEqual(selected[0]["artifact_id"], selected[1]["artifact_id"])
        self.assertIn("archive-member-identity-ambiguous", result["scopes"][0]["diagnostic_codes"])
        self.assertEqual(result["status"], "partial")
        self.assertTrue({"first", "second"}.issubset(f.symbols(linked)))

    def test_dynamic_as_needed_does_not_turn_every_load_into_a_dependency(self):
        f = self.fixture
        f.compile("main.c", "extern int needed(void); int main(void){return needed();}")
        needed = f.compile("needed.c", "int needed(void){return 4;}")
        unused = f.compile("unused.c", "int unused(void){return 5;}")
        f.shared("libneeded.so", needed); f.shared("libunused.so", unused)
        linked = f.link("dynamic", ["../main.o", "--as-needed", "../libneeded.so", "../libunused.so"])
        parsed = GNUMapParser().parse(linked["map"].read_bytes())
        self.assertTrue(any(r.kind == "link-input" and r.data["file"]["raw"] == "../libunused.so" for r in parsed.records))
        self.assertEqual([r.data["library"] for r in parsed.records if r.kind == "as-needed"], ["libneeded.so"])
        oracle = subprocess.run(["readelf", "-d", str(linked["binary"])], check=True, capture_output=True, text=True).stdout
        self.assertIn("[libneeded.so]", oracle); self.assertNotIn("[libunused.so]", oracle)
        analyzed = f.analyze(linked)
        self.assertEqual(analyzed["scopes"][0]["binding"]["status"], "verified-capture")
        self.assertEqual(analyzed["status"], "ok")

    def test_cpp_symbol_references_and_long_names(self):
        f = self.fixture
        f.compile("main.cpp", "namespace very_long_cpp_namespace { int compute(int,int); } extern \"C\" int main(){return very_long_cpp_namespace::compute(1,2);}", cxx=True)
        obj = f.compile("compute.cpp", "namespace very_long_cpp_namespace { int compute(int a,int b){return a+b;} }", cxx=True)
        f.archive("cpp.a", [obj])
        linked = f.link("cpp", ["../main.o", "../cpp.a"])
        parsed = GNUMapParser().parse(linked["map"].read_bytes())
        self.assertTrue(any(r.kind == "cross-reference" and "compute(int, int)" in r.data["symbol"] for r in parsed.records))
        self.assertTrue(any("compute(int, int)" in s for s in f.symbols(linked)))
        self.assertEqual(f.analyze(linked)["scopes"][0]["binding"]["status"], "verified-capture")

    def test_hash_mismatch_tampered_capture_and_copied_binary_without_capture(self):
        linked = self.simple(); f = self.fixture
        unbound = f.analyze(linked, capture_run=None)
        self.assertEqual(unbound["scopes"][0]["binding"]["status"], "unverified")
        self.assertIsNotNone(unbound["scopes"][0]["binding"]["output_sha256"])
        with linked["binary"].open("ab") as stream: stream.write(b"changed")
        changed = f.analyze(linked)
        self.assertIn("binary-hash-mismatch", changed["scopes"][0]["binding"]["reason"])
        version_file = next((linked["capture_run"] / "commands").glob("*/stdout.log"))
        version_file.write_text("tampered")
        with self.assertRaises(ValueError): load_capture(linked["capture_run"])

    def test_multiple_build_contexts_are_isolated_and_reruns_preserve_results(self):
        linked = self.simple(); f = self.fixture
        again = f.link("second", ["--gc-sections", "../main.o", "../libtest.a"])
        scopes = [{k: v for k, v in row.items() if k != "data"} for row in (linked, again)]
        first = analyze_link_maps(f.project, f.base / "analysis", scopes=scopes)
        self.assertEqual(len(first["scopes"]), 2)
        self.assertEqual(sum(r["binding"]["status"] == "verified-capture" for r in first["scopes"]), 2)
        before = (Path(first["directory"]) / "ledger.jsonl").read_bytes()
        second = f.analyze(linked)
        self.assertNotEqual(first["run_id"], second["run_id"])
        self.assertEqual((Path(first["directory"]) / "ledger.jsonl").read_bytes(), before)

    def test_existing_outputs_are_not_replaced(self):
        linked = self.simple()
        before = linked["binary"].read_bytes()
        with self.assertRaises(FileExistsError): self.fixture.link("simple", ["../main.o", "../libtest.a"])
        self.assertEqual(linked["binary"].read_bytes(), before)

    def test_map_hash_and_cwd_are_required_for_verified_binding(self):
        linked = self.simple(); f = self.fixture
        changed_cwd = f.analyze(linked, link_cwd=str(f.project))
        self.assertIn("cwd-mismatch", changed_cwd["scopes"][0]["binding"]["reason"])
        with linked["map"].open("ab") as stream: stream.write(b"\n")
        changed_map = f.analyze(linked)
        self.assertIn("map-hash-mismatch", changed_map["scopes"][0]["binding"]["reason"])

    def test_direct_command_without_response_and_missing_output(self):
        linked = self.simple(); f = self.fixture
        direct = f.link("direct", ["../main.o", "../libtest.a"], response=False)
        result = f.analyze(direct)
        self.assertEqual(result["scopes"][0]["counts"]["response_files"], 0)
        self.assertEqual(result["scopes"][0]["binding"]["status"], "verified-capture")
        direct["binary"].unlink()
        missing = f.analyze(direct)
        self.assertEqual(missing["scopes"][0]["binding"]["status"], "unverified")

    def test_failed_link_preserves_exit_code_and_dangling_output_symlink_is_refused(self):
        f = self.fixture
        f.compile("main.c", "extern int missing(void); int main(void){return missing();}")
        failed = f.link("failed", ["../main.o"])
        self.assertEqual(failed["data"]["status"], "failed")
        self.assertNotEqual(failed["data"]["exit_code"], 0)
        run = RunSession.load(failed["capture_run"])
        commands = [r for r in run.ledger.read() if type(r).__name__ == "CommandExecution"]
        self.assertEqual(commands[-1].status.value, "failed")
        self.assertTrue((run.directory / commands[-1].stderr_path).read_text())
        (f.link_cwd / "out/symlink.elf").symlink_to("absent-target")
        with self.assertRaises(FileExistsError): f.link("symlink", ["../main.o"])


if __name__ == "__main__": unittest.main()
