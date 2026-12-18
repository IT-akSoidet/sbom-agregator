"""Small controlled C/C++ inputs; generated ELF files are never executed."""
import json
import shutil
import subprocess
from pathlib import Path
from uuid import uuid4

from sbom_builder.link.capture import capture_link
from sbom_builder.link.workflow import analyze_link_maps
from sbom_builder.model import BuildContext, EnvironmentInfo
from sbom_builder.paths import PathResolver
from sbom_builder.runner import create_run

AVAILABLE = all(shutil.which(name) for name in ("cc", "c++", "ld.bfd", "ar", "nm", "readelf"))


class LinkFixture:
    def __init__(self, base):
        self.base = Path(base)
        self.project = self.base / "project"
        self.project.mkdir()
        self.link_cwd = self.project / "build"
        self.link_cwd.mkdir()
        (self.link_cwd / "out").mkdir()

    def compile(self, name, source, *, cxx=False):
        path = self.project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(source)
        output = path.with_suffix(".o")
        subprocess.run(["c++" if cxx else "cc", "-fPIC", "-ffunction-sections", "-fdata-sections",
                        "-fno-asynchronous-unwind-tables", "-fno-unwind-tables", "-c", str(path), "-o", str(output)],
                       check=True, capture_output=True)
        return output

    def archive(self, name, objects):
        path = self.project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(["ar", "qc", str(path), *map(str, objects)], check=True, capture_output=True)
        subprocess.run(["ar", "s", str(path)], check=True, capture_output=True)
        return path

    def shared(self, name, obj):
        path = self.project / name
        subprocess.run([shutil.which("ld.bfd"), "-shared", "-soname", path.name, str(obj), "-o", str(path)],
                       check=True, capture_output=True)
        return path

    def link(self, name, arguments, *, response=True):
        map_name, output_name = "out/" + name + ".map", "out/" + name + ".elf"
        tokens = ["--cref", "--demangle", "-e", "main", "-Map", map_name, "-o", output_name, *arguments]
        argv = [shutil.which("ld.bfd")]
        if response:
            # GNU response quoting is exercised with spaces in the project path.
            import shlex
            outer, nested = self.link_cwd / (name + ".rsp"), self.link_cwd / (name + "-nested.rsp")
            nested.write_text(shlex.join(tokens))
            outer.write_text("@" + nested.name + "\n")
            argv.append("@" + outer.name)
        else:
            argv.extend(tokens)
        plan = self.project / (name + "-plan.json")
        plan.write_text(json.dumps({"schema_version": 1, "argv": argv, "cwd": str(self.link_cwd),
                                    "map_path": "build/" + map_name, "output_path": "build/" + output_name}))
        env = "fixture-link-" + uuid4().hex
        build = BuildContext("native-link", name, env)
        inputs = [p.relative_to(self.project).as_posix() for p in self.project.rglob("*")
                  if p.is_file() and (p.suffix in {".o", ".a", ".so", ".rsp"} or p == plan)]
        run = create_run(self.project, self.base / "capture-runs", inputs=inputs, build_contexts=[build],
                         environment=EnvironmentInfo(env), capture_git=False)
        resolver = PathResolver(run.context.roots, env)
        data = capture_link(run, argv, build=build, cwd=resolver.resolve("build", "project"),
                            map_path=resolver.resolve("build/" + map_name, "project"),
                            output_path=resolver.resolve("build/" + output_name, "project"),
                            plan_item=next(i for i in run.context.inputs if i.path.relative_path == plan.name))
        run.finalize()
        return {"map": self.link_cwd / map_name, "binary": self.link_cwd / output_name, "capture_run": run.directory,
                "link_cwd": str(self.link_cwd), "data": data}

    def analyze(self, linked, **changes):
        scope = {k: v for k, v in linked.items() if k != "data"}
        scope.update(changes)
        return analyze_link_maps(self.project, self.base / "analysis", scopes=[scope])

    def symbols(self, linked):
        output = subprocess.run(["nm", "-C", "--defined-only", str(linked["binary"])], check=True, capture_output=True, text=True).stdout
        return {s.split(maxsplit=2)[-1] for s in output.splitlines() if s.strip()}


def build_scenario(base, kind):
    """Persistent verification uses the same isolated fixture construction API."""
    base = Path(base); base.mkdir(parents=True, exist_ok=False)
    f = LinkFixture(base)
    expected = {"present": [], "absent": [], "selected": None, "needed": []}
    if kind == "normal":
        f.compile("main.c", "extern int used(void); int main(void){return used();}")
        a = f.compile("used.c", "int used(void){return 7;}")
        b = f.compile("unused.c", "int unused(void){return 9;}")
        f.archive("library.a", [a, b])
        args = ["../main.o", "../library.a"]
        expected.update(present=["used"], absent=["unused"], selected=1)
    elif kind == "whole-gc":
        f.compile("main.c", "extern int live(void); int main(void){return live();}")
        a = f.compile("live.c", "int live(void){return 1;} int dead_same_object(void){return 2;}")
        b = f.compile("dead.c", "int dead_object(void){return 3;}")
        f.archive("library.a", [a, b])
        args = ["--gc-sections", "../main.o", "--whole-archive", "../library.a", "--no-whole-archive"]
        expected.update(present=["live"], absent=["dead_same_object", "dead_object"], selected=2)
    elif kind in {"chain", "duplicate"}:
        f.compile("main.c", "extern int first(void); extern int second(void); int main(void){return first()+second();}")
        a = f.compile("left/same.c", "extern int second(void); int first(void){return second();}")
        b = f.compile("right/same.c", "int second(void){return 42;}")
        if kind == "chain":
            f.archive("left.a", [a]); right = f.archive("right.a", [b])
            args = ["../main.o", "../left.a", str(right)]
        else:
            f.archive("duplicate.a", [a, b]); args = ["../main.o", "../duplicate.a"]
        expected.update(present=["first", "second"], selected=2)
    elif kind == "dynamic":
        f.compile("main.c", "extern int needed(void); int main(void){return needed();}")
        a = f.compile("needed.c", "int needed(void){return 4;}")
        b = f.compile("unused.c", "int unused(void){return 5;}")
        f.shared("libneeded.so", a); f.shared("libunused.so", b)
        args = ["../main.o", "--as-needed", "../libneeded.so", "../libunused.so"]
        expected.update(present=["main"], selected=0, needed=["libneeded.so"])
    elif kind == "cpp":
        f.compile("main.cpp", "namespace very_long_cpp_namespace { int compute(int,int); } extern \"C\" int main(){return very_long_cpp_namespace::compute(1,2);}", cxx=True)
        a = f.compile("compute.cpp", "namespace very_long_cpp_namespace { int compute(int a,int b){return a+b;} }", cxx=True)
        f.archive("library.a", [a]); args = ["../main.o", "../library.a"]
        expected.update(present=["very_long_cpp_namespace::compute(int, int)"], selected=1)
    else:
        raise ValueError("Unknown controlled fixture scenario")
    return f, f.link(kind, args), expected
