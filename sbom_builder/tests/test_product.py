import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from sbom_builder.artifacts.static import archive_inventory, binding, check_inputs, compare, sha
from sbom_builder.exporting.composition import bind_archive_matches, compose, partition, target_tree
from sbom_builder.tests.link_fixture import LinkFixture, AVAILABLE
from sbom_builder.tests.test_binary_formats import elf_fixture


MODULES = ("alpha", "beta", "gamma", "delta")


class ProductTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)

    @unittest.skipUnless(AVAILABLE, "GNU toolchain")
    def test_map_hash_address_and_member(self):
        f = LinkFixture(self.base)
        f.compile("main.c", "extern int sample(void); int main(void){return sample();}")
        obj = f.compile("sample.c", "int sample(void){volatile int x=5;"+"x+=9;"*12+"return x;}")
        archive = f.archive("libdemo.a", [obj]).read_bytes()
        linked = f.link("fixture", ["../main.o", "../libdemo.a"])
        binary = linked["binary"].read_bytes()
        retained = binding(linked["capture_run"], linked["map"], sha(binary))
        inputs = {sha(obj.read_bytes()):["sample.o"]}
        self.assertEqual(compare(binary,archive,["sample"],inputs,retained)["status"], "map-and-bytes")
        key = "/build/out/fixture.elf"
        maps = {key:retained}
        files = {key:dict(sha256=sha(binary))}
        archives = {key:[f.project/"libdemo.a"]}
        self.assertEqual(check_inputs(f.project,files,{},maps,archives)[0]["status"],"map-and-bytes")
        self.assertEqual(check_inputs(f.project,files,{},maps)[0]["status"],"mapped-archive-unavailable")
        for parts in retained.values():
            for section in parts:
                section["address"] += 1
        self.assertEqual(compare(binary,archive,["sample"],inputs,retained)["status"], "insufficient")
        linked["map"].write_bytes(b"edited")
        with self.assertRaises(ValueError):
            binding(linked["capture_run"], linked["map"], sha(binary))

    @unittest.skipUnless(AVAILABLE, "GNU toolchain")
    def test_unique_object_bytes_and_duplicate_archive(self):
        f = LinkFixture(self.base)
        f.compile("main.c", "extern int first(void); int main(void){return first();}")
        obj = f.compile("sample.c", "int first(void){volatile int x=5;"+"x+=9;"*12+"return x;}"
                        +"int second(void){volatile int y=7;"+"y+=2;"*12+"return y;}")
        archive = f.archive("libdemo.a",[obj])
        binary = f.link("fixture",["../main.o","../libdemo.a"])["binary"]
        files = {"/build/out/fixture.elf":dict(sha256=sha(binary.read_bytes()),elf={"kind":"elf-executable"})}
        captured = {p.name:sha(p.read_bytes()) for p in (archive,obj)}
        self.assertEqual(len(archive_inventory(f.project,files,captured)["matches"]),1)
        obj.write_bytes(b"edited")
        with self.assertRaises(ValueError):
            archive_inventory(f.project,files,captured)
        (f.project/"copy.a").write_bytes(archive.read_bytes())
        captured["copy.a"] = captured["libdemo.a"]
        self.assertFalse(archive_inventory(f.project,files,captured)["matches"])

    def test_archive_match_requires_same_target_binary_and_archive(self):
        proof = dict(target="/bin/a", elf_sha256="elf", archive_sha256="archive",
                     status="insufficient")
        hit = dict(proof, id="match", status="object-bytes")
        for field in ("target", "elf_sha256", "archive_sha256"):
            bind_archive_matches([proof], [dict(hit, **{field: "other"})])
            self.assertEqual(proof["status"], "insufficient")
        retained = dict(proof, status="map-and-bytes")
        bind_archive_matches([proof, retained], [hit])
        self.assertEqual(proof["archive_match_id"], "match")
        self.assertEqual(proof["status"], "object-bytes")
        self.assertEqual(proof["prefix_status"], "insufficient")
        self.assertEqual(retained["status"], "map-and-bytes")

    def test_libtool_paths(self):
        from sbom_builder.artifacts.relationships import libtool_paths
        wrapper = self.base/"demo"
        wrapper.write_text("""program='demo'
progdir="$thisdir/.libs"
LD_LIBRARY_PATH="/original/.libs:$LD_LIBRARY_PATH"
""")
        files = {"/.libs/demo":{"elf":{}}}
        spec = {"/.libs/demo":dict(sha256=sha(wrapper.read_bytes()),path="demo",original_root="/original")}
        libtool_paths(self.base,files,spec)
        self.assertEqual(files["/.libs/demo"]["wrapper"]["library_dirs"],["/.libs"])
        wrapper.write_text("changed")
        with self.assertRaises(ValueError):
            libtool_paths(self.base,files,spec)

    def test_context_versions_and_unknown(self):
        def group(version):
            return {"resolver_component":version,"names":["foo"],"decision":"d","conflicts":[],
                    "domain":"software","coordinate":{"kind":"purl","canonical":"pkg:deb/debian/foo@"+version},
                    "version":version,"sources":[{"context":ctx, "occurrence":version+str(i)}
                                                for i,ctx in enumerate(("a","b","a"))]}
        groups, conflicts = partition([group("unknown"),group("1"),group("2")])
        self.assertEqual(len(groups),7)
        self.assertEqual(len(conflicts),1)
        self.assertEqual(set(conflicts[0]["alternatives"]),{"1","2"})
        self.assertTrue(all(len({s["context"] for s in g["sources"]})==1 for g in groups))
        self.assertEqual(sum(not g["version"] for g in groups),3)

    def test_shared_provider_and_target_integrity(self):
        root = self.base/"root"
        info = root/"var/lib/dpkg/info"
        info.mkdir(parents=True)
        (root/"usr/lib").mkdir(parents=True)
        (root/"lib").symlink_to("/usr/lib")
        (root/"usr/lib/libexample.so.7").symlink_to("real.so")
        real = elf_fixture().replace(b"libexample.so.7",b"libmissing.so.2")
        (root/"usr/lib/real.so").write_bytes(real)
        modules, entries = {}, []
        for name in MODULES:
            (root/name).write_bytes(elf_fixture())
            entries.append(dict(path="/"+name,kind="file",module=name,source="/out",sha256=sha(elf_fixture())))
            modules[name] = dict(context=name,report=name,version_file="/out",run=name,
                                 files={"/out":dict(kind="file",sha256=sha(elf_fixture()))})
        entries.append(dict(path="/lost",kind="file",sha256="0"*64))
        entries.append(dict(path="/usr/lib/real.so",kind="file",sha256=sha(real)))
        data = json.dumps(dict(release="R1",files=entries)).encode()
        (self.base/"index").write_bytes(data)
        spec = dict(root="root",inventory="index",inventory_sha256=sha(data),release="R1",library_dirs=["/lib"])
        status = "Package: example\nVersion: 1:2.3-4.debian5\nArchitecture: amd64\nStatus: hold ok installed\n"
        (info.parent/"status").write_text(status)
        (info/"example:amd64.list").write_text("/lib/real.so\n")
        checksum = hashlib.md5(real, usedforsecurity=False).hexdigest()
        sums = info/"example:amd64.md5sums"
        sums.write_text(checksum+"  lib/real.so\n")
        target = target_tree(self.base,spec,modules)
        self.assertIn({"path":"/lost","issue":"missing"},target[4])
        self.assertEqual(sum(e.get("package_version")=="1:2.3-4.debian5" for e in target[1]),4)
        docs, product = compose(dict(name="demo",target=spec),modules,target)
        for doc in [*docs.values(),product]:
            providers = [c for c in doc["components"] if c["name"]=="example"]
            self.assertEqual(len(providers),1)
            self.assertEqual(providers[0]["version"],"1:2.3-4.debian5")
            self.assertTrue(any(e["ref"]==providers[0]["bom-ref"] and e["provides"] for e in doc["dependencies"]))
        self.assertEqual(product["metadata"]["component"]["version"],"R1")
        self.assertFalse(any(c["name"]=="/beta" for c in docs["alpha"]["components"]))
        sums.write_text("0"*32+"  lib/real.so\n")
        self.assertFalse(any("package_version" in r for r in target_tree(self.base,spec,modules)[1]))
        (info.parent/"status").write_text(status+"\n"+status)
        self.assertEqual(target_tree(self.base,spec,modules)[1][0]["package_status"],"ambiguous-owner")
        (root/"alpha").write_bytes(b"modified")
        with self.assertRaises(ValueError):
            target_tree(self.base,spec,modules)
        (self.base/"index").write_bytes(b"edited")
        with self.assertRaises(ValueError):
            target_tree(self.base,spec,modules)


@unittest.skipUnless(AVAILABLE, "GNU toolchain")
class EmbeddedArchiveTest(unittest.TestCase):
    def test_only_linked_functions_supply_the_version(self):
        from sbom_builder.artifacts.embedded import inspect
        from sbom_builder.binary.formats import parse_elf
        with TemporaryDirectory() as tmp:
            f = LinkFixture(tmp)
            obj = f.compile("api.c", """
                const char *MMDB_lib_version(void) { return "9.8.7"; }
                void MMDB_open(void) {}
                void MMDB_close(void) {}
            """)
            f.archive("libmaxminddb.a", [obj])
            for enabled in (False, True):
                main = "extern void MMDB_open(void); int main(void) { %s return 0; }"
                f.compile("main.c", main % ("MMDB_open();" if enabled else ""))
                data = f.link(str(enabled), ["../main.o", "../libmaxminddb.a"])["binary"].read_bytes()
                elf = parse_elf(data)
                hits, _ = inspect(data, elf, "/bin/test")
                self.assertEqual([h["name"] for h in hits], ["libmaxminddb"] if enabled else [])
                if enabled and elf["machine"] == 62:
                    self.assertEqual(hits[0]["version"], "9.8.7")
