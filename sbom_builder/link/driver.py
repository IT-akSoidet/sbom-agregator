"""Opt-in GCC/strip observation during a trusted build. Never replay imported commands."""

import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import uuid
from pathlib import Path


def digest(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def option(args, name):
    return args[args.index(name) + 1] if name in args[:-1] else None


def dependencies(path):
    line = path.read_text().replace("\\\n", " ").splitlines()[0]
    return shlex.split(line.partition(":")[2])


def prepare(trace, root):
    trace.mkdir(parents=True, mode=0o700)
    for folder in ("commands", "bin", "maps", "originals"):
        (trace / folder).mkdir()
    (trace / "root").write_text(str(root.resolve()))
    for tool in ("cc", "gcc", "g++", "c++", "strip", "ar", "ranlib"):
        exe = shutil.which(tool)
        if not exe:
            continue
        wrapper = trace / "bin" / tool
        wrapper.write_text(f"""#!{sys.executable} -I
import sys
sys.path.insert(0, {str(Path(__file__).resolve().parents[2])!r})
from sbom_builder.link.driver import observe
sys.exit(observe({str(trace.resolve())!r}, {exe!r}, sys.argv[1:]))
""")
        wrapper.chmod(0o755)
    return trace / "bin"


def github_origin(folder):
    # A remote can veto an attribution. Never log credentials or use it as proof.
    result = subprocess.run(
        ["git", "-C", str(folder), "config", "--local", "--get-all", "remote.origin.url"],
        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
    )
    match = re.fullmatch(r"(?:https://github[.]com/|git@github[.]com:)([a-z0-9-]+/[a-z0-9._-]+)",
                         result.stdout.strip().lower())
    return match[1].removesuffix(".git") if match else "unverified"


def release_tag(folder):
    """Only during a trusted build, for an independent, clean vendored checkout."""
    if not shutil.which("git"):
        return

    def git(*args):
        return subprocess.run(
            ["git", "-C", str(folder), "-c", "core.fsmonitor=false", *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
        )

    state = git("status", "--porcelain")
    if state.returncode or state.stdout:
        return
    revision = git("rev-parse", "HEAD")
    tags = git("tag", "--points-at", "HEAD")
    if not tags.returncode and not revision.returncode:
        return dict(commit=revision.stdout.strip(), tags=tags.stdout.splitlines())


def observe(directory, exe, args):
    trace = Path(directory)
    root = Path((trace / "root").read_text())
    token = uuid.uuid4().hex
    tool = Path(exe).name
    output = option(args, "-o")
    sources = [a for a in args if a.endswith((".c", ".cc", ".cpp", ".cxx", ".C"))]
    kind = "other"
    dep = linkmap = existing = None
    if tool == "strip":
        kind = "strip"
    elif tool not in ("ar", "ranlib") and not set(args).intersection(
        ("-E", "-S", "-M", "-MM", "-fsyntax-only")
    ):
        if "-c" in args and len(sources) == 1:
            kind = "compile"
            output = output or Path(sources[0]).stem + ".o"
            dep = option(args, "-MF") or str(Path(output).with_suffix(".d"))
            if not set(args).intersection(("-MD", "-MMD")):
                args += ["-MD"]
            if "-MF" not in args:
                args += ["-MF", dep]
        elif (
            output and "-c" not in args and any(a.endswith((".o", ".a")) for a in args)
        ):
            kind = "link"
            existing = next(
                (m[1] for a in args if (m := re.search(r"(?:^|,)-+Map[,=]([^,]+)", a))),
                None,
            )
            if existing and Path(existing).exists():
                existing = None
            elif not existing:
                linkmap = trace / "maps" / (token + ".map")
                args.append(f"-Wl,-Map,{linkmap},--cref")

    def snapshot(names, save=False):
        result = {}
        for name in names:
            p = Path(name).resolve()
            if p.is_relative_to(root) and p.is_file():
                h = digest(p)
                result[str(p)] = h
                if save and not (trace / "originals" / h).exists():
                    shutil.copyfile(p, trace / "originals" / h)
        return result

    paths = [
        a
        for a in args
        if not a.startswith("-")
        and a != output
        and (kind == "strip" or a.endswith((".o", ".a", ".so")) or a in sources)
    ]
    before = snapshot(paths, kind == "strip")
    status = subprocess.call([exe, *args])
    if status or kind == "other":
        return status
    event = dict(
        kind=kind,
        argv=[exe, *args],
        cwd=str(Path.cwd()),
        inputs=before,
        outputs=snapshot([output] if output else paths),
        output=output,
    )
    if kind != "strip" and before != snapshot(paths):
        raise ValueError("Inputs changed during build")
    if existing and Path(existing).is_file():
        linkmap = trace / "maps" / (token + ".map")
        shutil.copyfile(existing, linkmap)
    if linkmap and linkmap.is_file():
        event.update(map=linkmap.name, map_sha256=digest(linkmap))
    if dep and Path(dep).is_file() and Path(dep).resolve().is_relative_to(root):
        event.update(
            dep=dep, dep_hash=digest(dep), files=snapshot(dependencies(Path(dep)))
        )
        # A header implementation can belong to a different checkout from its caller.
        if shutil.which("git"):
            origins = {}
            for filename in event["files"]:
                for parent in Path(filename).parents:
                    if parent == root:
                        break
                    if (parent / ".git").exists():
                        if parent not in origins:
                            origins[parent] = github_origin(parent)
                        event.setdefault("input_repositories", {})[filename] = origins[parent]
                        break
        event["active"] = []
        # Capture active macros with the same compiler options during this trusted build only.
        flags = list(args)
        for key in ("-o", "-MF", "-MT", "-MQ"):
            if key in flags:
                i = flags.index(key)
                del flags[i : i + 2]
        flags = [f for f in flags if f not in ("-MD", "-MMD", "-MP", "-c")]
        for directory in Path(sources[0]).resolve().parents:
            if not directory.is_relative_to(root):
                break
            if directory != root and (directory / ".git").exists():
                if shutil.which("git") and "source_repository" not in event:
                    event["source_repository"] = github_origin(directory)
                info = release_tag(directory)
                if info:
                    event["checkout"] = dict(folder=str(directory), **info)
            event["files"].update(
                snapshot(
                    [
                        directory / x
                        for x in (
                            "VERSION",
                            *(["README.md"] if Path(sources[0]).name == "libco.c" and directory == Path(sources[0]).resolve().parent else []),
                            "CMakeLists.txt",
                            "configure.ac",
                            "package.json",
                        )
                    ]
                )
            )
        if not any(
            f.startswith(("@", "-fplugin", "-save-temps", "-Wp,")) for f in flags
        ):
            result = subprocess.run(
                [exe, *flags, "-E", "-dM"],
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            if result.returncode == 0:
                event["active"] = [
                    s
                    for s in result.stdout.decode(errors="replace").splitlines()
                    if "_VERSION " in s and s.startswith("#define ")
                ]
    (trace / "commands" / (token + ".json")).write_text(
        json.dumps(event, sort_keys=True)
    )
    return status


def capture(project, trace, command):
    if not command:
        raise ValueError("Specify a build command after --")
    wrapper = prepare(trace.resolve(), project)
    env = dict(os.environ, PATH=str(wrapper) + os.pathsep + os.environ["PATH"])
    code = subprocess.call(command, cwd=project, env=env, stdout=sys.stderr)
    if code:
        raise ValueError(f"Build exited with {code}")
    files = {
        str(p.relative_to(trace)): digest(p)
        for d in ("commands", "maps", "originals")
        for p in (trace / d).iterdir()
    }
    files["root"] = digest(trace / "root")
    (trace / "checksums.json").write_text(json.dumps(files, sort_keys=True))
    return {
        "trace": str(trace),
        "commands": len(list((trace / "commands").glob("*.json"))),
    }
