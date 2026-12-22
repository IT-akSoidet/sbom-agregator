"""One project, one delivery boundary. Keep build observations outside the runtime graph."""

import argparse
import html
import json
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import quote

from .artifacts.inventory import scan
from .artifacts.runtime import closure
from .artifacts.workflow import digest, project
from .exporting.components import properties
from .importing.schema import errors
from .link.driver import capture
from .link.driver import digest as file_hash
from .link.headers import enrich
from .link.provenance import covered_by_signals
from .link.retained import analyze
from . import project_identity
from .project_review import classify, summarize
from .resolver.coordinates import parse_cpe, parse_purl


def arguments(commands):
    build = commands.add_parser(
        "capture-build",
        help="Run an explicit trusted build with GCC and strip recording",
    )
    build.add_argument("--project", type=Path, required=True)
    build.add_argument("--trace", type=Path, required=True)
    build.add_argument("command", nargs=argparse.REMAINDER)
    cmd = commands.add_parser(
        "scan-project", help="Generate a scoped CycloneDX project report"
    )
    for key in (
        "project",
        "build-dir",
        "source-catalog",
        "identity-catalog",
        "upstream-catalog",
        "package",
        "rootfs",
        "trace",
        "reports",
        "output",
    ):
        cmd.add_argument(
            "--" + key, type=Path, required=key in ("project", "package", "output")
        )
    cmd.add_argument("--profile", choices=("inventory", "sca", "both"))
    cmd.add_argument("--diagnostic-ancestors", action="store_true")
    cmd.add_argument("--spec-version", choices=("1.6", "1.7"), default="1.7")
    cmd.add_argument("--name")
    cmd.add_argument("--project-version")
    cmd.add_argument("--distro", help="Target distribution namespace for deb PURLs")
    cmd.add_argument("--library-dir", action="append", default=[])
    cmd.add_argument(
        "--allow-reconstructed",
        action="store_true",
        help="Include labelled retrospective link evidence",
    )
    cmd.add_argument(
        "--scanner", choices=["cdxgen", "syft", "trivy"], action="append", default=[]
    )
    cmd.add_argument(
        "--build",
        nargs=argparse.REMAINDER,
        help="Trusted build command, must be the last option",
    )


def save(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def inventory(package, rootfs, extra):
    delivery, _ = scan(package, shared=True)
    arches = {
        "x86_64": "x86_64-linux-gnu",
        "x86": "i386-linux-gnu",
        "arm": "arm-linux-gnueabihf",
        "aarch64": "aarch64-linux-gnu",
        "riscv": "riscv64-linux-gnu",
        "ppc64": "powerpc64le-linux-gnu",
    }
    dirs = list(extra)
    for arch in sorted(
        {r["elf"]["architecture"] for r in delivery.values() if "elf" in r}
    ):
        if arch in arches:
            dirs += ["/lib/" + arches[arch], "/usr/lib/" + arches[arch]]
    dirs += ["/lib64", "/usr/lib64", "/lib", "/usr/lib"]
    if any(not p.startswith("/") or "$" in p or ".." in p.split("/") for p in dirs):
        raise ValueError("Invalid target library directory")
    rows, reqs = closure(delivery, rootfs, dirs)
    return delivery, rows, reqs, dirs


def observations(args, stage, folder):
    raw = folder / "scanner-reports"
    logs = folder / "logs"
    raw.mkdir()
    logs.mkdir()
    commands = {
        "cdxgen": [
            "cdxgen",
            "-t",
            "c",
            "--no-install-deps",
            "-o",
            "-",
            str(args.project.resolve()),
        ],
        "syft": ["syft", "scan", "dir:" + str(stage), "-o", "cyclonedx-json"],
        "trivy": [
            "trivy",
            "fs",
            "--offline-scan",
            "--skip-db-update",
            "--skip-java-db-update",
            "--skip-check-update",
            "--disable-telemetry",
            "--skip-version-check",
            "--skip-vex-repo-update",
            "--format",
            "cyclonedx",
            str(stage),
        ],
    }
    states = {}
    events = []
    for tool in [*commands, "observer"]:
        file = raw / (tool + ".cdx.json")
        if tool in args.scanner:
            if not shutil.which(tool):
                states[tool] = "unavailable"
                continue
            cmd = commands[tool]
            if tool == "cdxgen":
                cmd[cmd.index("-")] = str(file)
            with (logs / (tool + ".log")).open("wb") as log:
                proc = subprocess.run(
                    cmd,
                    env=dict(
                        os.environ,
                        SYFT_CHECK_FOR_APP_UPDATE="false",
                        npm_config_offline="true",
                    ),
                    stdout=log if tool == "cdxgen" else subprocess.PIPE,
                    stderr=log,
                )
            if proc.returncode or (tool == "cdxgen" and not file.is_file()):
                states[tool] = "failed"
                continue
            if tool != "cdxgen":
                file.write_bytes(proc.stdout)
        elif args.reports and (args.reports / file.name).is_file():
            shutil.copyfile(args.reports / file.name, file)
        else:
            states[tool] = "missing"
            continue
        try:
            doc = json.loads(file.read_bytes())
            spec = doc.get("specVersion")
            if spec not in ("1.6", "1.7") or errors(doc, f"bom-{spec}.schema.json"):
                states[tool] = "invalid"
                continue
            components = doc.get("components", [])
            states[tool] = len(components)
            for i, c in enumerate(components):
                events.append(
                    dict(
                        analyzer=tool,
                        index=i,
                        name=c["name"],
                        version=c.get("version"),
                        purl=c.get("purl"),
                        cpe=c.get("cpe"),
                        role="build-observation" if tool == "observer" else "candidate",
                        reason="No independent evidence of delivery from inventory alone",
                    )
                )
        except (ValueError, AttributeError, TypeError, KeyError):
            states[tool] = "invalid"
    if args.reports and (args.reports / "observations.json").is_file():
        shutil.copyfile(args.reports / "observations.json", raw / "observations.json")
    return states, events


def deb_purl(distro, name, version, arch):
    if not distro or not re.fullmatch("[a-z0-9][a-z0-9.-]*", distro):
        return None
    return f"pkg:deb/{distro}/{quote(name, safe='')}@{quote(version, safe='')}?arch={quote(arch, safe='')}"


def same_coordinate(node, event):
    """Corroborate an existing package only. Never infer a provider from a scan."""
    raw = event.get("purl")
    target = node.get("purl")
    if (
        not raw
        or not target
        or not node.get("version")
        or node["name"] != event["name"]
        or node["version"] != event["version"]
    ):
        return False
    if not target.startswith("pkg:deb/"):
        return raw == target
    try:
        a, b = parse_purl(target), parse_purl(raw)
    except ValueError:
        return False
    left, right = dict(a.qualifiers), dict(b.qualifiers)
    if (
        b.type != "deb"
        or "#" in raw
        or raw.count("@") != 1
        or a.name != b.name
        or b.name != event["name"]
        or a.version != b.version
        or b.version != event["version"]
        or not left.get("arch")
        or right.get("arch") != left["arch"]
    ):
        return False
    if a.namespace == b.namespace and left == right:
        return True
    distro = right.pop("distro", "")
    _, sep, suffix = distro.partition("_")
    if (
        sep
        and {"x86-64": "amd64", "x86_64": "amd64", "aarch64": "arm64"}.get(
            suffix, suffix
        )
        != left["arch"]
    ):
        return False
    return (
        a.namespace == ("astra",)
        and b.namespace in (("debian",), ("astra",))
        and left == right
        and bool(re.fullmatch(r"astra(?:-[0-9]+(?:\.[0-9]+)*(?:_[\w-]+)?)?", distro))
    )


def assemble(manifest, delivery, static, meta, args, observed):
    doc = project(manifest)
    nodes = doc["components"]
    files = {n["name"]: n for n in nodes if n["type"] == "file"}
    edges = defaultdict(set)
    providers = defaultdict(set)
    for d in doc["dependencies"]:
        edges[d["ref"]].update(d.get("dependsOn", []))
        providers[d["ref"]].update(d.get("provides", []))
    name, debversion, arch = meta
    root = {
        "type": "application",
        "name": manifest["name"],
        "version": args.project_version or debversion,
        "bom-ref": "project:" + digest(meta),
        "properties": properties(
            deb_name=name, deb_version=debversion, architecture=arch
        ),
    }
    if args.distro and root["version"] == debversion:
        root["purl"] = deb_purl(args.distro, name, debversion, arch)
    doc["metadata"]["component"] = root
    doc["metadata"]["properties"] = properties(
        profile="project", coverage="partial", manifest_sha256=digest(manifest)
    )
    for p, n in files.items():
        n["properties"] += properties(scope="delivery" if p in delivery else "runtime")
        if p in delivery:
            edges[root["bom-ref"]].add(n["bom-ref"])
    for n in nodes:
        if providers.get(n["bom-ref"]):
            a = next(
                x["value"]
                for x in n["properties"]
                if x["name"] == "sbom_builder:architecture"
            )
            if args.distro:
                n["purl"] = deb_purl(args.distro, n["name"], n["version"], a)
            for f in providers[n["bom-ref"]]:
                edges[f].add(n["bom-ref"])
    conflicts = [
        dict(name=s["name"], file=path, versions=s["version_conflict"])
        for path, entry in delivery.items() for s in entry.get("embedded", [])
        if s.get("version_conflict")
    ]
    pending = []
    for item in static["components"]:
        if covered_by_signals(item, delivery):
            continue
        lib, v = item["name"], item["version"]
        if len(item["versions"]) > 1:
            conflicts.append(
                dict(name=lib, base=item["base"], versions=item["versions"])
            )
        if not item["eligible"] or not item["identified"]:
            if item["eligible"]:
                for path in item["files"]:
                    for source, h in sorted(
                        {
                            (x["source"], x["source_sha256"])
                            for x in item["proof"]
                            if x["binary"] == path
                        }
                    ):
                        files[path]["properties"] += properties(
                            linked_source=json.dumps(
                                dict(path=source, sha256=h), sort_keys=True
                            )
                        )
            if item.get("generated_from") and item["eligible"]:
                for path in item["files"]:
                    files[path]["properties"] += properties(
                        protobuf_source=item["generated_from"]
                    )
                continue
            if item.get("fragment") and item["eligible"]:
                evidence = item["fragment"]
                for path in item["files"]:
                    files[path]["properties"] += properties(
                        source_family=json.dumps(
                            dict(
                                unit=lib,
                                family=evidence["family"],
                                status=evidence["status"],
                                evidence_sha256=digest(item),
                                catalog_sha256=static["catalog_sha256"],
                            ),
                            sort_keys=True,
                        )
                    )
                if evidence["status"] == "corroborated":
                    ref = "static:" + digest(item)
                    nodes.append({
                        "type": "library", "name": lib, "bom-ref": ref,
                        "properties": properties(scope="derived", upstream_family=evidence["family"],
                                                 evidence_sha256=digest(item), version_status="modified"),
                    })
                    for path in item["files"]:
                        edges[files[path]["bom-ref"]].add(ref)
                    continue
            pending.append(
                dict(
                    name=lib,
                    base=item["base"],
                    files=item["files"],
                    sources=sorted({x["source"] for x in item["proof"]}),
                    family_candidate=item.get("fragment", {}).get("family"),
                    reason="unverified link"
                    if not item["eligible"]
                    else "linked source, library origin uncertain",
                )
            )
            continue
        key = "static:" + digest(item)
        node = {
            "type": "library",
            "name": lib,
            "bom-ref": key,
            "properties": properties(
                scope="embedded",
                implementation=item.get("implementation"),
                header_sha256=item["proof"][0].get("header_sha256"),
                origin=item["base"],
                source_credit=item.get("citation"),
                source_sha256=item["proof"][0].get("source_sha256")
                if len({x.get("source_sha256") for x in item["proof"]}) == 1
                else None,
                binding=item["proof"][0]["binding"],
                version_status="observed"
                if v
                else "conflict"
                if item["versions"]
                else "unknown",
                evidence_sha256=digest(item),
            ),
        }
        annotations = [x.get("source_annotations", {}) for x in item["proof"]]
        for field, prop_key in (("generator", "generator"), ("revision", "source_revision"),
                           ("basis", "revision_basis")):
            values = {a.get(field) for a in annotations}
            if len(values) == 1 and None not in values:
                node["properties"] += properties(**{prop_key: values.pop()})
        if v:
            node.update(
                version=v,
                purl="pkg:generic/" + quote(lib, safe="") + "@" + quote(v, safe=""),
            )
        for p in item["files"]:
            edges[files[p]["bom-ref"]].add(key)
        nodes.append(node)
    if getattr(args, "identity_catalog", None):
        pack = json.loads(args.identity_catalog.read_bytes())
        project_identity.apply(pack, manifest, root, nodes, edges, files, delivery, static)
    cpes = defaultdict(set)
    for event in observed:
        event.pop("ref", None)
        event.pop("review", None)
        event["reason"] = "No independent evidence of delivery from inventory alone"
        matches = [
            n for n in nodes if n["type"] == "library" and same_coordinate(n, event)
        ]
        classify(event, [n for n in nodes if n["type"] == "library"], matches)
        if not matches and any(
            n["type"] == "library" and n["name"] == event["name"] for n in nodes
        ):
            event.update(reason="unconfirmed coordinate")
        if len(matches) > 1:
            event.update(reason="ambiguous coordinate")
        if len(matches) == 1:
            rule = "exact" if event["purl"] == matches[0]["purl"] else "deb-compatible"
            event.update(reason=rule, ref=matches[0]["bom-ref"])
            matches[0]["properties"] += properties(
                observation=event["analyzer"] + "#" + str(event["index"]),
                observation_purl=event["purl"],
                match_rule=rule,
            )
            if event.get("cpe"):
                try:
                    cpe = parse_cpe(event["cpe"])
                except ValueError:
                    continue
                if (
                    cpe["exact"]
                    and cpe["version"] == event["version"]
                    and cpe["fields"][2].casefold() == event["name"].casefold()
                ):
                    cpes[event["ref"]].add(cpe["raw"])
    for n in nodes:
        values = cpes[n["bom-ref"]]
        if values and n.get("cpe"):
            values.add(n["cpe"])
        if len(values) > 1:
            conflicts.append(dict(name=n["name"], cpes=sorted(values)))
        elif values and not n.get("cpe"):
            n["properties"] += properties(scanner_cpe_candidate=next(iter(values)))
    refs = {x["bom-ref"] for x in nodes + [root]}
    if len(refs) != len(nodes) + 1 or any(
        k not in refs or not v <= refs
        for k, v in list(edges.items()) + list(providers.items())
    ):
        raise ValueError("Non-unique or dangling dependency")
    doc["dependencies"] = [
        {
            "ref": k,
            "dependsOn": sorted(edges[k]),
            **({"provides": sorted(providers[k])} if providers.get(k) else {}),
        }
        for k in sorted(refs)
    ]
    doc["compositions"] = [
        dict(
            aggregate="incomplete",
            assemblies=[root["bom-ref"]],
            dependencies=sorted(refs),
        )
    ]
    spec = getattr(args, "spec_version", "1.7")
    if spec == "1.6":
        doc["specVersion"] = spec
        doc["$schema"] = "https://cyclonedx.org/schema/bom-1.6.schema.json"
    problems = errors(doc, f"bom-{spec}.schema.json")
    if problems:
        raise ValueError(str(problems[0]))
    return doc, pending, conflicts


def scan_project(args):
    if args.output.is_symlink():
        raise FileExistsError(args.output)
    out = args.output.resolve()
    if out.exists():
        raise FileExistsError(out)
    if getattr(args, "source_catalog", None) and not args.trace:
        raise ValueError("Source comparison requires --trace")
    if args.distro and not deb_purl(args.distro, "a", "1", "all"):
        raise ValueError("Invalid distribution")
    if args.rootfs and not args.rootfs.is_dir():
        raise ValueError("Target rootfs not found")
    if (
        args.rootfs
        and args.rootfs.resolve() != Path("/")
        and out.is_relative_to(args.rootfs.resolve())
    ):
        raise ValueError("Use an isolated target snapshot outside output")
    if args.build is not None:
        if not args.trace:
            raise ValueError("Specify a new --trace for --build")
        capture(args.project, args.trace, args.build)
    if not args.project.is_dir() or not args.package.is_file():
        raise ValueError("Expected project and DEB")

    def deb(*cmd):
        p = subprocess.run(["dpkg-deb", *cmd], capture_output=True, text=True)
        if p.returncode:
            raise ValueError(p.stderr)
        return p.stdout.strip()

    package = str(args.package.resolve())
    meta = [deb("-f", package, k) for k in ("Package", "Version", "Architecture")]
    name = args.name or meta[0]
    if not re.fullmatch("[a-zA-Z0-9][a-zA-Z0-9._+-]*", name):
        raise ValueError("Invalid project label")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=out.parent) as tmp:
        folder = Path(tmp) / "report"
        evidence = folder / "evidence"
        evidence.mkdir(parents=True)
        folder.chmod(0o700)
        stage = Path(tmp) / "stage"
        before = file_hash(package)
        deb("-x", package, str(stage))
        if before != file_hash(package):
            raise ValueError("DEB changed during unpacking")
        delivery, files, reqs, dirs = inventory(stage, args.rootfs, args.library_dir)
        elfs = [
            p
            for p, v in delivery.items()
            if v.get("elf", {}).get("kind")
            in ("elf-pie", "elf-shared-object", "elf-executable")
        ]
        static = (
            analyze(
                args.build_dir or args.project,
                args.trace,
                stage,
                elfs,
                args.allow_reconstructed,
                source_catalog=getattr(args, "source_catalog", None),
                upstream=bool(getattr(args, "upstream_catalog", None)),
            )
            if args.trace
            else dict(links=[], components=[], skipped=[], recorded=False)
        )
        states, observed = observations(args, stage, folder)
        manifest = dict(
            name=name,
            deb_sha256=before,
            deb_name=meta[0],
            deb_version=meta[1],
            profile="project",
            files=files,
            requirements=reqs,
            library_dirs=dirs,
        )
        quality = publish(
            folder, manifest, delivery, static, meta, args, states, observed, elfs
        )
        folder.rename(out)
    return quality


def publish(folder, manifest, delivery, static, meta, args, states, observed, elfs):
    evidence = folder / "evidence"
    name = manifest["name"]
    reqs = manifest["requirements"]
    enrich(manifest, static)
    doc, pending, conflicts = assemble(manifest, delivery, static, meta, args, observed)
    decisions = None
    if getattr(args, "upstream_catalog", None):
        from .upstream import apply
        decisions = apply(args.upstream_catalog, doc, manifest, static, delivery, meta[2], conflicts)
        problems = errors(doc, f"bom-{doc['specVersion']}.schema.json")
        if problems:
            raise ValueError(str(problems[0]))
        save(folder / "identifiers.json", decisions)
    unresolved = [r for r in reqs if not r["target"]]
    direct = [
        r for r in reqs if r["source"] in delivery and r["relation"] == "DT_NEEDED"
    ]
    quality = dict(
        status="partial",
        schema="CycloneDX " + doc["specVersion"],
        identities=[{k: n[k] for k in ("name", "version", "cpe", "purl", "pedigree") if k in n}
                    for n in doc["components"] if "cpe" in n or "pedigree" in n],
        delivery_paths=sum(v["kind"] != "directory" for v in delivery.values()),
        scanners=states,
        observations=len(observed),
        direct_needed=len(direct),
        direct_resolved=sum(bool(r["target"]) for r in direct),
        direct_versioned=sum(bool(r.get("package_version")) for r in direct),
        missing_requirements=len(unresolved),
        embedded=[
            dict(name=i["name"], version=i["version"], files=i["files"])
            for i in static["components"]
            if i["eligible"] and i["identified"] and not covered_by_signals(i, delivery)
        ],
        links=len(static["links"]),
        binding="recorded"
        if static["recorded"] and static["links"]
        else "reconstructed"
        if static["links"]
        else "none",
        pending=len(pending),
        conflicts=len(conflicts),
        bom_sha256=digest(doc),
    )
    quality.update(
        needed_status=dict(
            Counter(r["status"] for r in reqs if r["relation"] == "DT_NEEDED")
        ),
        interpreter_status=dict(
            Counter(r["status"] for r in reqs if r["relation"] == "PT_INTERP")
        ),
        unknown_versions=sorted(
            {
                n["name"]
                for n in doc["components"]
                if n["type"] == "library" and "version" not in n
            }
        ),
        excluded_observations=sum("ref" not in event for event in observed),
        components=len(doc["components"]),
        delivery_elfs=len(elfs),
        skipped_links=len(static["skipped"]),
    )
    excluded = [x for x in static["skipped"] if x.get("classification") == "excluded"]
    review = [x for x in static["skipped"] if x.get("classification") != "excluded"]
    uncovered = sorted(
        set(elfs) - {f for link in static["links"] for f in link.get("delivery", [])}
    )
    failed = {
        k: v for k, v in states.items() if v in ("failed", "invalid", "unavailable")
    }
    ambiguous = sum(e["reason"] == "ambiguous coordinate" for e in observed)
    uncertain = sum(e["reason"] == "unconfirmed coordinate" for e in observed)
    quality.update(
        embedded_signals=[
            dict(
                file=p,
                name=s["name"],
                version=s.get("version"),
                method=s.get("identification", "defined-functions"),
            )
            for p, row in delivery.items()
            for s in row.get("embedded", [])
        ],
        unversioned_direct=[
            dict(file=r["source"], name=r["name"], target=r["target"])
            for r in direct
            if r["target"] and not r.get("package_version")
        ],
        generated_sources=[
            i["generated_from"] for i in static["components"] if i.get("generated_from")
        ],
        header_candidates=static.get("header_candidates", []),
        fragments=[i["fragment"] for i in static["components"] if i.get("fragment")],
        catalog_sha256=static.get("catalog_sha256"),
        errors=dict(scanner_failures=failed, conflicts=len(conflicts)),
        review=dict(
            unresolved_requirements=len(unresolved),
            unverified_links=len(review),
            uncovered_elfs=uncovered,
            pending_origins=[
                x["name"] for x in pending if not x.get("family_candidate")
            ],
            proposed_origins=[x["name"] for x in pending if x.get("family_candidate")],
            unknown_versions=quality["unknown_versions"],
            ambiguous_observations=ambiguous,
            unconfirmed_coordinates=uncertain,
            direct_without_version=sum(
                bool(r["target"]) and not r.get("package_version") for r in direct
            ),
        ),
        exclusions=dict(
            non_delivery_outputs=[x["output"] for x in excluded],
            unsupported_observations=quality["excluded_observations"]
            - ambiguous
            - uncertain,
        ),
        matched_observations=sum("ref" in e for e in observed),
        matches_by_scanner=dict(Counter(e["analyzer"] for e in observed if "ref" in e)),
    )
    quality.update(summarize(doc, observed))
    if decisions:
        quality["upstream_catalog"] = decisions["catalog"]
        quality["identifier_review"] = [
            dict(name=r["name"], ref=r["ref"], reason=r["reason"],
                 conflicts=r["conflicts"], cpe=r.get("cpe_status"))
            for r in decisions["decisions"] if r["review"]
        ]
    if failed or conflicts:
        quality["status"] = "error"
    save(
        evidence / "scanner-hashes.json",
        {f.name: file_hash(f) for f in (folder / "scanner-reports").glob("*.json")},
    )
    save(evidence / "link.json", static)
    save(evidence / "observations.json", observed)
    save(evidence / "manifest.json", manifest)
    save(
        folder / "unresolved-components.json",
        dict(
            requirements=unresolved,
            static=pending,
            skipped=review,
            excluded_links=excluded,
        ),
    )
    save(folder / "conflicts.json", conflicts)
    from .derived import export_origins
    export_origins(folder, doc, static, delivery, manifest,
                   getattr(args, "diagnostic_ancestors", False))
    profile = getattr(args, "profile", None)
    if not profile:
        write_result(folder, name, doc, quality, unresolved)
        return quality

    from .project_profiles import project_graph, write_profile

    compact, bindings, issues = project_graph(doc)
    reports = {}
    for view, bom in (("inventory", doc), ("sca", compact)):
        if profile not in ("both", view):
            continue
        target = folder
        if profile == "both" and view == "sca":
            target = folder / "sca"
            target.mkdir()
        reports[view] = write_profile(
            target, view, doc, bom, quality, manifest, delivery,
            bindings, issues, evidence, conflicts
        )
        write_result(target, name, bom, reports[view], unresolved)
    return reports["sca" if profile == "sca" else "inventory"]


def write_result(folder, name, doc, quality, unresolved):
    save(folder / "quality-report.json", quality)
    render_quality(folder, name, quality, unresolved)
    (folder / (name + ".cdx.json")).write_text(
        json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    )


def render_quality(folder, name, q, missing):
    def row(*values):
        return (
            "<tr>"
            + "".join("<td>" + html.escape(str(x)) + "</td>" for x in values)
            + "</tr>"
        )

    parts = [
        '<!doctype html><meta charset="utf-8"><title>SBOM</title><style>body{max-width:980px;margin:3rem auto;font:16px system-ui;color:#18324a}h2{font-size:1.15rem;margin-top:2rem}table{width:100%;border-collapse:collapse}td{overflow-wrap:anywhere;padding:9px;border-bottom:1px solid #dde7ee}tr:first-child{background:#e5f1f8;font-weight:600}b{color:#965300}</style>',
        "<h1>" + html.escape(name) + " · " + html.escape(q["schema"]) + "</h1>",
        ("<b>Обнаружены ошибки</b>" if q["status"] == "error" else "<b>Покрытие частичное</b>") + " · " + html.escape(q["binding"]),
        "<h2>Проверки поставки</h2><table>",
        row("Показатель", "Результат"),
        row("Схемы Protobuf", ", ".join(q["generated_sources"]) or "—"),
        row("Файлы и ссылки", q["delivery_paths"]),
        row("Прямые зависимости", q["direct_needed"]),
        row("Найдены файлы библиотек", q["direct_resolved"]),
        row("Подтверждены пакетные версии", q["direct_versioned"]),
        row(
            "Совпадения с отчётами",
            str(q["matched_observations"]) + " / " + str(q["observations"]),
        ),
        "</table><h2>Ошибки</h2><table>",
        row("Проверка", "Результат"),
        row(
            "Сбои анализаторов",
            str(q["errors"]["scanner_failures"])
            if q["errors"]["scanner_failures"]
            else 0,
        ),
        row("Конфликты", q["conflicts"]),
        "</table>",
        "<h2>Требуют проверки</h2><table>",
        row("Категория", "Данные"),
        row("Происхождение кода", ", ".join(q["review"]["pending_origins"]) or "—"),
        row("Нет версии", ", ".join(q["unknown_versions"]) or "—"),
        row("Координаты не подтверждены", q["review"]["unconfirmed_coordinates"]),
        row("Неоднозначные совпадения", q["review"]["ambiguous_observations"]),
        row("ELF без карты", ", ".join(q["review"]["uncovered_elfs"]) or "—"),
        row("Неподтверждённые линковки", q["review"]["unverified_links"]),
        row("Прямые связи без версии пакета", q["review"]["direct_without_version"]),
        "</table><h2>Исключено из графа</h2><table>",
        row("Основание", "Результат"),
        row(
            "Выходы сборки вне поставки",
            len(q["exclusions"]["non_delivery_outputs"]),
        ),
        row(
            "Наблюдения без подтверждения поставки",
            q["exclusions"]["unsupported_observations"],
        ),
        "</table><h2>Встроенные компоненты</h2><table>",
        row("Название", "Версия", "Файлы"),
    ]
    parts.extend(
        row(x["name"], x["version"] or "неизвестна", ", ".join(x["files"]))
        for x in q["embedded"]
    )
    parts += [
        "</table><h2>Прямые связи без версии пакета</h2><table>",
        row("ELF", "Библиотека", "Путь"),
    ]
    parts.extend(
        row(x["file"], x["name"], x["target"]) for x in q["unversioned_direct"]
    )
    parts += [
        "</table><h2>Встроенный код по символам ELF</h2><table>",
        row("Файл", "Компонент", "Версия", "Метод"),
    ]
    parts.extend(
        row(x["file"], x["name"], x["version"] or "неизвестна", x["method"])
        for x in q["embedded_signals"]
    )
    parts += [
        "</table><h2>Происхождение фрагментов</h2><p>Сходство с исходниками требует проверки. Оно не подтверждает поставку всего пакета или версию релиза.</p><table>",
        row("Объект", "Семейство", "Основание", "Файлы исходников", "ELF"),
    ]
    parts.extend(
        row(
            x["name"],
            x["family"],
            "Совпали код и атрибуция либо весь файл"
            if x["status"] == "corroborated"
            else "Только сходство кода",
            len(x["matches"]),
            ", ".join(x["files"]),
        )
        for x in q["fragments"]
    )
    parts += ["</table><h2>Заголовки для проверки</h2><table>", row("Заголовок", "Исходник", "ELF")]
    parts.extend(row(x["header"], x["source"], x["binary"]) for x in q["header_candidates"])
    parts += ["</table><h2>Идентификация для SCA</h2><table>", row("Компонент", "Версия", "CPE", "Исходная база")]
    for x in q["identities"]:
        bases = x.get("pedigree", {}).get("ancestors", [])
        parts.append(row(x["name"], x.get("version", "—"), x.get("cpe", "—"),
                         ", ".join(a["name"] + " " + (a.get("version") or "git " + a["pedigree"]["commits"][0]["uid"]) for a in bases) or "—"))
    parts += [
        "</table><h2>Источники</h2><table>",
        row("Анализатор", "Количество или статус"),
    ]
    parts.extend(row(k, v) for k, v in q["scanners"].items())
    parts += [
        "</table><h2>Неразрешённые требования</h2><table>",
        row("Файл", "Тип", "Требование"),
    ]
    parts.extend(row(x["source"], x["relation"], x["name"]) for x in missing)
    labels = {
        "multiple-instances": "Несколько экземпляров",
        "missing-observation-version": "В отчёте нет версии",
        "missing-component-version": "В SBOM нет версии",
        "version-mismatch": "Разные версии",
        "coordinate-mismatch": "Разные координаты",
        "derived": "Производный код",
        "generated": "Сгенерированный код",
        "fork": "Форк, указана базовая версия",
        "revision": "Ревизия",
        "revision-hint": "Подсказка из пути",
        "unknown": "Нет данных о версии",
        "multiple-sources": "Несколько исходных копий",
    }
    parts += ["</table><h2>Происхождение кода</h2><table>",
              row("Компонент", "Основание", "Данные")]
    seen = set()
    for x in q["origin_review"]:
        key = (x["name"], labels[x["status"]], x["generator"] or x["revision"] or
               x["fork_base"] or x["origin"] or "—")
        if key not in seen:
            parts.append(row(*key))
            seen.add(key)
    parts += ["</table><h2>Проверка идентификаторов</h2>",
              "<p>Счётчики включают корневой компонент. Сопоставление с базой CVE не выполнялось.</p><table>",
              row("PURL", "Количество")]
    for k, label in (("deb","DEB"), ("generic","Generic"), ("github","GitHub"), ("missing","Без PURL"),
                     ("unique","Различных PURL")):
        parts.append(row(label, q["purl_summary"].get(k, 0)))
    parts += ["</table><h2>Наблюдения без однозначного совпадения</h2><table>",
              row("Источник", "Компонент", "Отчёт", "SBOM", "Причина")]
    for x in q["coordinate_review"]:
        parts.append(row(f"{x['scanner']} #{x['index']}", x["name"], x["version"] or "—",
                         ", ".join(x["versions"]) or "—", labels[x["category"]]))
    if "identifier_review" in q:
        parts += ["</table><h2>Проверить идентификаторы</h2><table>",
                  row("Компонент", "Ссылка", "Основание", "Конфликт", "CPE")]
        for item in q["identifier_review"]:
            parts.append(row(item["name"], item["ref"], item["reason"],
                             ", ".join(item["conflicts"]), item["cpe"] or "—"))
    (folder / "quality-report.html").write_text("".join(parts) + "</table>")
