"""Path-scoped dependencies. No implicit host search, loader cache or execution."""
from collections import defaultdict
import hashlib
import posixpath
from pathlib import PurePosixPath
import re
import shlex

from ..adapters.package.dpkg import _status_paragraphs
from ..resolver.coordinates import version_kind
from .inventory import dereference


def packages(rows, db):
    """Report the installed database's declarations, never certify package bytes."""
    catalog = []
    aliases = defaultdict(list)
    for fields, line in _status_paragraphs(db.get("/var/lib/dpkg/status", b"")):
        if fields.get("Status", "").split() not in (["install","ok","installed"], ["hold","ok","installed"]):
            continue
        name, arch, version = (fields.get(k, "") for k in ("Package", "Architecture", "Version"))
        if not re.fullmatch(r"[a-z0-9][a-z0-9+.-]*", name) or not re.fullmatch(r"[a-z0-9-]+", arch):
            continue
        item = {"name": name, "architecture": arch, "status_line": line,
                "version": version if version_kind(version,"deb") == "distro-binary" and not any(c.isspace() for c in version) else None}
        catalog.append(item)
        for key in (name, name+":"+arch):
            aliases[key].append(item)
    for path, data in sorted(db.items()):
        if not path.endswith(".list"):
            continue
        owners = aliases[PurePosixPath(path).stem]
        digests = defaultdict(set)
        for digest in db.get(path[:-5]+".md5sums", b"").decode("utf-8").splitlines():
            match = re.fullmatch(r"([0-9a-f]{32})  (.+)", digest)
            if match:
                digests["/"+match[2]].add(match[1])
        for number, name in enumerate(data.decode("utf-8").splitlines(), 1):
            if not name.startswith("/") or ".." in name.split("/"):
                continue
            # A merged-/usr parent directory can be a symlink. Ownership of
            # a symlink itself never transfers to the file it points to.
            parent, base = posixpath.split(name)
            directory = dereference(parent, rows)
            canonical = posixpath.join(directory, base) if directory else name
            if canonical in rows and rows[canonical]["kind"] == "file":
                for owner in owners:
                    actual = rows[canonical].get("dpkg_md5")
                    check = "unverified"
                    if actual and digests.get(name):
                        check = "md5-match" if digests[name] == {actual} else "mismatch"
                    claims = rows[canonical].setdefault("owner_claims", [])
                    if not any(c["list"] == path and c["status_line"] == owner["status_line"] and
                               c["listed_path"] == name for c in claims):
                        claims.append({**owner, "list": path, "line": number, "content": check,
                                       "listed_path": name})
    return catalog


def link_hints(rows, root, files):
    """Optional CMake evidence for identifying variants sharing an API."""
    for source in files:
        source = source.resolve(strict=True)
        relative = source.relative_to(root)
        if source.name != "link.txt" or source.parents[1].name != "CMakeFiles":
            raise ValueError("Expected CMakeFiles/<target>.dir/link.txt under the build root")
        raw = source.read_bytes()
        args = shlex.split(raw.decode("utf-8"))
        if args.count("-o") != 1 or args[-1] == "-o":
            raise ValueError("Missing or ambiguous linker output")
        dest = (source.parents[2]/args[args.index("-o")+1]).resolve(strict=True)
        name = "/"+dest.relative_to(root).as_posix()
        if name not in rows or "elf" not in rows[name] or "link" in rows[name]:
            raise ValueError("No unique matching ELF output in selected context")
        archives = sorted({a for a in args if a.endswith(".a") and not a.startswith("-")})
        row = rows[name]
        row["link"] = {"path": str(relative), "sha256": hashlib.sha256(raw).hexdigest(),
                       "archive_arguments": archives, "binding": "output-path-only"}
        if any(PurePosixPath(a).name == "libonigmo-static.a" for a in archives):
            for entry in row.get("embedded", []):
                if entry["name"] == "oniguruma-compatible":
                    entry.update(name="onigmo", identification="defined-functions-and-link-command")


def _matching(source, target, relation):
    if target.get("kind") != "file":
        return False
    if relation == "shebang":
        return True
    elf = target.get("elf")
    return (elf is not None and elf["kind"] == "elf-shared-object"
            and all(elf[k] == source["elf"][k] for k in ("machine", "class", "byte_order")))


def _paths(row, name, directories):
    if "/" in name:
        if name.startswith("/"):
            yield name
        else:
            yield None
        return
    elf = row["elf"]
    wrapper = row.get("wrapper",{}).get("library_dirs",[])
    if elf["runpath"] or not elf["rpath"]:
        for folder in wrapper:
            yield posixpath.join(folder,name)
    for search in elf["runpath"] or elf["rpath"]:
        for folder in search["name"].split(":"):
            origin = posixpath.dirname(row["path"])
            folder = re.sub(r"\$\{ORIGIN\}|\$ORIGIN(?=/|$)", lambda _: origin, folder)
            if "$" in folder or not folder.startswith("/"):
                yield None
                return
            yield posixpath.join(folder, name)
    if not elf["runpath"] and elf["rpath"]:
        for folder in wrapper:
            yield posixpath.join(folder,name)
    for folder in directories:
        yield posixpath.join(folder, name)


def resolve_files(rows, directories):
    """Model the declared search order. Preserve missing and ambiguous requirements."""
    if any(not p.startswith("/") or "$" in p or ".." in p.split("/") for p in directories):
        raise ValueError("Library directories must be absolute paths in the selected tree")
    inventory = defaultdict(set)
    for path, row in rows.items():
        if row.get("elf", {}).get("kind") == "elf-shared-object":
            inventory[posixpath.basename(path)].add(path)
            if row["elf"]["soname"]:
                inventory[row["elf"]["soname"]].add(path)
        if row["kind"] == "symlink" and row["resolved"] in rows:
            inventory[posixpath.basename(path)].add(row["resolved"])
    events = []
    for path, row in rows.items():
        elf = row.get("elf", {})
        needs = [("DT_NEEDED", item["name"]) for item in elf.get("needed", [])]
        needs.extend(("PT_INTERP", name) for name in elf.get("interpreter", []))
        if row.get("shebang"):
            needs.append(("shebang", row["shebang"]))
        for index, (relation, name) in enumerate(needs):
            record = {"source": path, "ordinal": index, "relation": relation, "name": name,
                      "status": "not-found", "searched": [], "target": None}
            events.append(record)
            for candidate in _paths(row, name, directories):
                if candidate is None:
                    record["status"] = "unsupported-search-path"
                    break
                record["searched"].append(candidate)
                resolved = dereference(candidate, rows)
                if resolved is None:
                    continue
                target = rows.get(resolved, {})
                if resolved == path or not _matching(row, target, relation):
                    record["status"] = "incompatible-provider"
                    break
                record.update(status="modelled", target=resolved, sha256=target["sha256"])
                if target.get("self_version"):
                    record["observed_version"] = target["self_version"]["version"]
                owners = target.get("owner_claims", [])
                if len(owners) == 1:
                    record["declared_owner"] = owners[0]
                    if owners[0]["version"] and owners[0]["content"] == "md5-match":
                        record["package_version"] = owners[0]["version"]
                elif owners:
                    record["package_status"] = "ambiguous-owner"
                break
            if not record["target"]:
                record["candidates"] = sorted(p for p in inventory[name]
                                              if p != path and _matching(row, rows[p], relation))
    return events


def libtool_paths(root, files, specs):
    """Recognize the literal library path of a pinned libtool wrapper without execution."""
    for output, spec in specs.items():
        relative = PurePosixPath(spec["path"])
        wrapper = (root/relative).resolve(strict=True)
        wrapper.relative_to(root)
        raw = wrapper.read_bytes()
        expected = "/"+str(relative.parent/".libs"/relative.name)
        if (hashlib.sha256(raw).hexdigest()!=spec["sha256"] or output!=expected or
                output not in files or "elf" not in files[output]):
            raise ValueError("Wrong libtool wrapper or ELF: "+output)
        script = raw.decode("utf-8")
        paths = re.findall(r'^\s*LD_LIBRARY_PATH="([^"$]+):\$LD_LIBRARY_PATH"\s*$',script,re.M)
        if (len(paths)!=1 or "program='"+relative.name+"'" not in script
                or 'progdir="$thisdir/.libs"' not in script):
            raise ValueError("Unsupported libtool wrapper")
        folders = []
        prefix = spec["original_root"].rstrip("/")+"/"
        for folder in paths[0].split(":"):
            if not folder.startswith(prefix) or ".." in folder.split("/"):
                raise ValueError("Wrapper search path outside the original build")
            folders.append("/"+folder[len(prefix):])
        files[output]["wrapper"] = {**spec,"library_dirs":folders}
