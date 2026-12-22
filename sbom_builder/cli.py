"""Create runs, import SBOM/observations and inspect binary bytes offline."""
from __future__ import annotations

import argparse
import json
import platform
import sys
from pathlib import Path
from uuid import uuid4

from . import __version__
from .integrity import verify_inputs
from .ledger import read_json
from .model import AnalyzerInfo, BuildContext, EnvironmentInfo, PathRoot, Status
from .runner import RunSession, create_run


def parser() -> argparse.ArgumentParser:
    result = argparse.ArgumentParser(description=__doc__)
    result.add_argument("--version", action="version", version=__version__)
    commands = result.add_subparsers(dest="action", required=True)
    from .project_scan import arguments
    arguments(commands)
    init = commands.add_parser("init", help="Create a new run without invoking analyzers")
    init.add_argument("--project", type=Path, required=True)
    init.add_argument("--output", type=Path, required=True, help="Parent directory; each run gets a new child")
    init.add_argument("--input", action="append", default=[], help="Explicit input path relative to project, repeatable")
    init.add_argument("--environment-id", help="ID of this local capture environment")
    init.add_argument("--build-context", type=Path, action="append", default=[], help="BuildContext JSON, repeatable")
    init.add_argument("--root", type=Path, action="append", default=[], help="Additional PathRoot JSON, repeatable")
    init.add_argument("--analyzer", type=Path, action="append", default=[], help="Recorded AnalyzerInfo JSON; does not execute it")
    init.add_argument("--no-git", action="store_true", help="Skip optional, read-only Git metadata capture")
    init.add_argument("--run-id", help="Optional explicit safe ID; an existing ID always fails")
    offline = commands.add_parser("import-files", help="Import existing CycloneDX/Observer files without running generators")
    offline.add_argument("--project", type=Path, required=True)
    offline.add_argument("--output", type=Path, required=True)
    offline.add_argument("--input-root", type=Path, required=True, help="Root for explicit SBOM/observations input paths")
    offline.add_argument("--sbom", action="append", default=[])
    offline.add_argument("--observations", action="append", default=[])
    offline.add_argument("--environment-id")
    offline.add_argument("--observation-environment-id", help="Recorded capture environment, different from this host")
    binaries = commands.add_parser("analyze-binaries", help="Statically inspect explicit artifact directories; never execute project binaries")
    binaries.add_argument("--project", type=Path, required=True)
    binaries.add_argument("--output", type=Path, required=True)
    binaries.add_argument("--artifact-root", type=Path, action="append", default=[], help="Independent artifact snapshot/context, repeatable")
    binaries.add_argument("--scope", type=Path, action="append", default=[], help="JSON scope: path, label, exclude, environment_id, logical_root")
    binaries.add_argument("--environment-id", help="Current local capture environment")
    binaries.add_argument("--package-db", type=Path, help="Explicit target dpkg admindir; never defaults to host database")
    binaries.add_argument("--target-root", type=Path, help="Explicit rootfs containing var/lib/dpkg (unless --package-db overrides it)")
    binaries.add_argument("--package-environment-id", help="Required target environment ID when selecting rootfs/database")
    linker = commands.add_parser("analyze-link-map", help="Import GNU ld maps and link context without executing the linker")
    linker.add_argument("--project-root", type=Path, required=True)
    linker.add_argument("--output", type=Path, required=True)
    linker.add_argument("--map", type=Path, action="append", default=[])
    linker.add_argument("--link-cwd", help="Original absolute linker cwd, independent of project root")
    linker.add_argument("--scope", type=Path, action="append", default=[], help="Independent map/context JSON specification, repeatable")
    linker.add_argument("--link-context", type=Path, help="JSON command/linker/source context for --map inputs")
    linker.add_argument("--source-root", help="Original project root mapped explicitly to --project-root")
    linker.add_argument("--source-environment-id", help="Environment where linking happened; foreign system paths stay unmapped")
    linker.add_argument("--path-style", choices=["posix", "windows"], help="Lexical path style of the original link environment")
    linker.add_argument("--binary", type=Path, help="Explicit output ELF; matching filename/hash alone does not confirm map binding")
    linker.add_argument("--capture-run", type=Path, help="Sealed GNU ld execution capture, for verified map/output hash binding")
    linker.add_argument("--format", choices=["auto", "gnu-ld"], default="auto")
    linker.add_argument("--environment-id", help="Current local analysis environment")
    components = commands.add_parser("resolve-components", help="Resolve explicit sealed evidence runs without exporting a Product SBOM")
    components.add_argument("--catalog", type=Path, required=True, help="Versioned resolver input catalog JSON")
    components.add_argument("--input-root", type=Path, required=True, help="Root for explicit catalog paths")
    components.add_argument("--output", type=Path, required=True)
    components.add_argument("--label", action="append", help="Select a project label from the catalog; repeatable")
    components.add_argument("--environment-id")
    components.add_argument("--verify", action="store_true", help="Verify snapshots and replay all resolution decisions after writing")
    checked = commands.add_parser("verify-resolution", help="Verify/replay a portable resolver run")
    checked.add_argument("--run", type=Path, required=True)
    export = commands.add_parser("export-cyclonedx", help="Export one partial Build BOM per eligible context")
    export.add_argument("--binary-profile", type=Path, help="Explicit artifact roots by Resolver environment for post-build evidence")
    export.add_argument("--resolver-run", type=Path, required=True)
    export.add_argument("--project", required=True)
    export.add_argument("--catalog", type=Path, required=True, help="Explicit acceptance pins and build attribution profiles")
    scope = export.add_mutually_exclusive_group(required=True)
    scope.add_argument("--build-context")
    scope.add_argument("--all-contexts", action="store_true")
    export.add_argument("--output", type=Path, required=True)
    export.add_argument("--spec-version", choices=["1.7"], default="1.7")
    export.add_argument("--verify", action="store_true", help="Replay and compare every exported file")
    commands.add_parser("verify-export", help="Replay a sealed Build export").add_argument("--run", type=Path, required=True)
    product = commands.add_parser("aggregate-product", help="Compose pinned post-build exports and an optional target tree")
    product.add_argument("--profile", type=Path, required=True)
    product.add_argument("--output", type=Path, required=True)
    product.add_argument("--verify", action="store_true", help="Replay sealed exports and regenerate the product before publishing")
    artifact = commands.add_parser("artifact-sbom", help="Inspect a filesystem snapshot or a single archived binary context")
    artifact.add_argument("--root", type=Path, required=True)
    artifact.add_argument("--name", required=True)
    artifact.add_argument("--output", type=Path, required=True)
    artifact.add_argument("--resolver-run", type=Path)
    artifact.add_argument("--environment", help="One binary environment from --resolver-run")
    artifact.add_argument("--library-dir", action="append", default=[], help="Absolute search directory inside the tree, repeatable")
    artifact.add_argument("--cmake-link", type=Path, action="append", default=[], help="Optional same-tree CMake link.txt")
    artifact.add_argument("--verify", action="store_true", help="Repeat the complete scan before publishing")
    for name in ("inspect", "verify", "finalize"):
        child = commands.add_parser(name)
        child.add_argument("--run", type=Path, required=True)
        if name == "verify":
            child.add_argument("--inputs", action="store_true", help="Also explicitly rehash original local/mapped inputs")
            child.add_argument("--environment-id", help="Explicit current environment binding, required with --inputs")
        if name == "finalize":
            child.add_argument("--status", choices=[s.value for s in Status])
    return result


def main(argv=None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.action == "scan-project":
            from .project_scan import scan_project
            output = scan_project(args)
        elif args.action == "capture-build":
            from .link.driver import capture
            output = capture(args.project, args.trace, args.command[1:] if args.command[:1]==["--"] else args.command)
        elif args.action == "aggregate-product":
            from .exporting.composition import export_product
            output = export_product(args.profile, args.output, args.verify)
        elif args.action == "artifact-sbom":
            from .artifacts.workflow import export
            output = export(args.root, args.name, args.output, run=args.resolver_run, environment=args.environment,
                            directories=args.library_dir, links=args.cmake_link, verify=args.verify)
        elif args.action == "export-cyclonedx":
            from .exporting.workflow import export_run
            from .exporting.reconcile import verify_export
            output = export_run(args.resolver_run, args.project, args.output, catalog=args.catalog,
                                build_context=args.build_context, spec_version=args.spec_version, binary_profile=args.binary_profile)
            if args.verify:
                output["verification"] = verify_export(output["directory"])
        elif args.action == "verify-export":
            from .exporting.reconcile import verify_export
            output = verify_export(args.run)
        elif args.action == "resolve-components":
            from .resolver.workflow import resolve_components
            from .resolver.reconcile import verify_resolver_run
            from .resolver.storage import validate
            catalog = read_json(args.catalog)
            validate(catalog, "Catalog")
            labels = [p["label"] for p in catalog["projects"]]
            if len(set(labels)) != len(labels) or (args.label and set(args.label) - set(labels)):
                raise ValueError("Duplicate or unknown project label")
            projects = [p for p in catalog["projects"] if not args.label or p["label"] in args.label]
            reports = []
            for entry in projects:
                report = resolve_components(args.input_root / entry["project"], args.output / entry["label"],
                                            source_runs=entry["source_runs"], supplements=entry["supplements"],
                                            input_root=args.input_root, project_label=entry["label"], local_environment_id=args.environment_id)
                verified = verify_resolver_run(Path(report["directory"])) if args.verify else None
                reports.append({"project": entry["label"], "status": report["status"], "directory": report["directory"],
                                "counts": report["counts"], "verification": verified})
            output = {"projects": reports}
            print(json.dumps(output, ensure_ascii=False, indent=2, allow_nan=False))
            return 2 if any(p["status"] in {"failed", "unsupported", "unavailable"} for p in reports) else 0
        elif args.action == "verify-resolution":
            from .resolver.reconcile import verify_resolver_run
            output = verify_resolver_run(args.run)
        elif args.action == "analyze-link-map":
            from .link.workflow import analyze_link_maps
            scopes = [{**read_json(p), "configuration_file": str(p)} for p in args.scope]
            common = read_json(args.link_context) if args.link_context else {}
            for path in args.map:
                scope = {**common, "map": str(path), "format": args.format}
                for key in ("link_cwd", "source_root", "source_environment_id", "binary", "capture_run", "path_style"):
                    value = getattr(args, key)
                    if value is not None: scope[key] = str(value)
                if args.link_context: scope["configuration_file"] = str(args.link_context)
                scopes.append(scope)
            report = analyze_link_maps(args.project_root, args.output, scopes=scopes, local_environment_id=args.environment_id)
            output = {"run_id": report["run_id"], "directory": report["directory"], "status": report["status"],
                      "ledger": report["ledger"], "report": str(Path(report["directory"]) / "link-map-report.json")}
        elif args.action == "analyze-binaries":
            from .binary.workflow import analyze_binaries
            scopes = [{"path": str(p)} for p in args.artifact_root] + [read_json(p) for p in args.scope]
            report = analyze_binaries(args.project, args.output, scopes=scopes,
                                      local_environment_id=args.environment_id, package_db=args.package_db,
                                      target_root=args.target_root, package_environment_id=args.package_environment_id)
            output = {"run_id": report["run_id"], "directory": report["directory"], "status": report["status"],
                      "ledger": report["ledger"], "report": str(Path(report["directory"]) / "binary-report.json")}
        elif args.action == "import-files":
            from .importing.workflow import import_files
            report = import_files(args.project, args.output, input_root=args.input_root,
                                  sboms=args.sbom, observations=args.observations,
                                  local_environment_id=args.environment_id,
                                  observation_environment_id=args.observation_environment_id)
            output = {"run_id": report["run_id"], "directory": report["directory"], "status": report["status"],
                      "ledger": report["ledger"],
                      "report": str(Path(report["directory"]) / "import-report.json")}
        elif args.action == "init":
            environment = EnvironmentInfo(args.environment_id or "environment-" + uuid4().hex,
                                          platform.system(), platform.machine(), "Local capture environment")
            session = create_run(
                args.project, args.output, inputs=args.input,
                environment=environment,
                build_contexts=tuple(BuildContext.from_dict(read_json(p)) for p in args.build_context),
                roots=tuple(PathRoot.from_dict(read_json(p)) for p in args.root),
                analyzers=tuple(AnalyzerInfo.from_dict(read_json(p)) for p in args.analyzer),
                capture_git=not args.no_git, run_id=args.run_id)
            output = {"run_id": session.context.run_id, "directory": str(session.directory),
                      "environment_id": session.context.environment.id,
                      "build_contexts": len(session.context.build_contexts), "inputs": len(session.context.inputs),
                      "note": "Stage 1 only: no analyzers or builds were invoked"}
        else:
            session = RunSession.load(args.run)
            if args.action == "inspect":
                output = {"context": session.context.to_dict(), "ledger": session.ledger.verify()}
            elif args.action == "finalize":
                output = session.finalize(Status(args.status) if args.status else None)
            else:
                output = {"ledger": session.ledger.verify()}
                if args.inputs:
                    if not args.environment_id:
                        raise ValueError("--inputs requires --environment-id; a stored run does not identify this host")
                    output["input_integrity"] = verify_inputs(session.context, local_environment_id=args.environment_id)
        print(json.dumps(output, ensure_ascii=False, indent=2, allow_nan=False))
        if args.action == "verify" and args.inputs and not output["input_integrity"]["ok"]:
            return 2
        if args.action in {"import-files", "analyze-binaries", "analyze-link-map"} and output["status"] in {"failed", "unsupported", "unavailable"}:
            return 2
        return 0
    except (OSError, ValueError, TypeError) as error:
        print(json.dumps({"error": type(error).__name__, "message": str(error)}, ensure_ascii=False), file=sys.stderr)
        return 1
