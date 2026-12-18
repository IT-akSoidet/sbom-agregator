"""Freeze map, command, response and optional execution evidence before analysis."""
from __future__ import annotations

import hashlib
import json
import platform
from pathlib import Path, PurePosixPath, PureWindowsPath
from uuid import uuid4

from ..adapters.link.gnu_ld import GNUMapAnalyzer
from ..importing.common import capture_input
from ..integrity import verify_inputs
from ..ledger import canonical_bytes, write_json_exclusive
from ..model import AnalyzerInfo, BuildContext, Diagnostic, EnvironmentInfo, PathRoot, SourceLocator, Status, ToolInfo
from ..paths import PathResolver
from ..runner import create_run, new_run_id
from .validation import validate_link_report
from .capture import load_capture
from .command import inspect_command
from .formats import UnsupportedMap
from .gnu_ld import GNUMapParser
from .paths import LinkPaths


def _jsonable(value):
    if isinstance(value, Path): return str(value)
    if isinstance(value, dict): return {k: _jsonable(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)): return [_jsonable(v) for v in value]
    return value


def analyze_link_maps(project_root, output_root, *, scopes, local_environment_id=None):
    project_root = Path(project_root).resolve(strict=True)
    if not project_root.is_dir():
        raise ValueError("Project root must be a directory")
    scopes = tuple(_jsonable(s) for s in scopes)
    if not scopes or any(not isinstance(s, dict) or "map" not in s for s in scopes):
        raise ValueError("At least one explicit map scope is required")
    allowed = {"map", "label", "build_id", "link_cwd", "source_root", "source_environment_id", "roots",
               "command", "linker", "binary", "capture_run", "context_sources", "configuration_file", "format", "path_style"}
    if any(set(s) - allowed for s in scopes):
        raise ValueError("Unknown link map scope fields")
    env = EnvironmentInfo(local_environment_id or "link-map-capture-" + uuid4().hex, platform.system(), platform.machine(),
                          "Local offline map evidence capture; distinct from recorded link environments")
    output_root = Path(output_root).absolute()
    staging = output_root / "captures" / new_run_id()
    staging.mkdir(parents=True, exist_ok=False)
    roots, builds, inputs, prepared, selections, before_hashes = [], [], [], [], [], {}

    def file_ref(path, root_id):
        path = Path(path).absolute()
        root = PathRoot(root_id, env.id, str(path.parent))
        roots.append(root)
        ref = PathResolver((root,), env.id).resolve(path.name, root_id)
        inputs.append(ref)
        return ref

    for i, scope in enumerate(scopes):
        errors, capture, capture_item_ref, response_refs, source_refs = [], None, None, [], []
        build_id = scope.get("build_id", "link-map-build-" + str(i))
        if scope.get("format", "gnu-ld") not in {"gnu-ld", "auto"}:
            errors.append({"code": "link-format-unsupported", "message": "Only the GNU ld adapter is available"})
        if scope.get("capture_run"):
            try:
                capture = load_capture(scope["capture_run"])
            except (OSError, ValueError, KeyError) as error:
                errors.append({"code": "link-capture-invalid", "message": str(error)})
        captured = capture["data"] if capture else None
        source_env = scope.get("source_environment_id", captured["source_environment_id"] if captured else env.id)
        link_cwd = scope.get("link_cwd", captured["logical_cwd"] if captured else None)
        if not isinstance(link_cwd, str) or not link_cwd:
            raise ValueError("Explicit link_cwd is required when no valid capture supplies it")
        origin = scope.get("source_root", str(project_root))
        if captured is None and origin != str(project_root) and "source_environment_id" not in scope:
            raise ValueError("A historical source_root requires an explicit source_environment_id")
        style = scope.get("path_style", "windows" if platform.system() == "Windows" else "posix")
        pure = PureWindowsPath if style == "windows" else PurePosixPath
        project = PathRoot("link-project-" + str(i), source_env, origin,
                           str(project_root) if source_env != env.id or origin != str(project_root) else None, style)
        rootfs = PathRoot("link-filesystem-" + str(i), source_env, pure(origin).anchor, path_style=style)
        extra = tuple(PathRoot.from_dict(r) for r in scope.get("roots", []))
        if any(r.environment_id != source_env for r in extra):
            raise ValueError("Explicit link roots must belong to their scope's source environment")
        roots.extend((project, *extra, rootfs))
        link_paths = LinkPaths((project, *extra, rootfs), env.id, source_env, link_cwd)
        project_ref = PathResolver((project,), env.id).resolve(".", project.id)
        map_ref = file_ref(scope["map"], "link-map-input-" + str(i))
        # A map is read only as an explicit local input, never as a path from
        # the historical link environment.
        raw_map = None
        if map_ref.error is None and map_ref.exists is True:
            raw_map = Path(map_ref.resolved_path).read_bytes()
            before_hashes[(map_ref.root_id, map_ref.raw_path)] = hashlib.sha256(raw_map).hexdigest()
        response_inputs_before = []

        def read_response(name):
            ref = link_paths.resolve(name)
            if ref.error or ref.exists is not True:
                raise ValueError(ref.error or "Response file unavailable")
            raw = Path(ref.resolved_path).read_bytes()
            response_refs.append(ref); inputs.append(ref)
            response_inputs_before.append((ref, raw))
            return raw, {"path": ref.to_dict()}

        declared = scope.get("command")
        if declared is not None and (not isinstance(declared, dict) or set(declared) - {"argv", "raw", "kind"}):
            raise ValueError("Command context accepts argv, raw and kind")
        if captured is not None:
            command = captured["command"]
            if declared and declared.get("argv") != command["argv"]:
                errors.append({"code": "link-declared-command-mismatch", "message": "Provided argv differs from sealed capture"})
            for n, p in enumerate(capture["response_sources"]):
                ref = file_ref(p, "link-capture-response-" + str(i) + "-" + str(n))
                response_refs.append(ref)
        elif declared and declared.get("argv"):
            command = inspect_command(declared["argv"], read_response)
            command["origin_kind"] = declared.get("kind", "declared")
            command["raw_command"] = declared.get("raw")
            errors.extend(command["errors"])
        else:
            command = None
            errors.append({"code": "link-command-unavailable", "message": "No full linker argv or valid sealed capture was provided"})
        for ref, raw in response_inputs_before:
            before_hashes[(ref.root_id, ref.raw_path)] = hashlib.sha256(raw).hexdigest()
        linker = captured["linker"] if captured else scope.get("linker", {"name": "GNU ld BFD", "version": None})
        if not isinstance(linker, dict) or set(linker) - {"name", "version", "path"}:
            raise ValueError("Linker context accepts name, version and path")
        if not linker.get("version"):
            errors.append({"code": "linker-version-unavailable", "message": "Historical linker version is unknown; host version is not substituted"})
        capture_metadata = None
        if capture is not None:
            cap_root = PathRoot("link-execution-" + str(i), env.id, str(capture["directory"]))
            roots.append(cap_root)
            cap_resolver = PathResolver((cap_root,), env.id)
            for path in capture["metadata_files"]:
                ref = cap_resolver.resolve(path.relative_to(capture["directory"]).as_posix(), cap_root.id)
                inputs.append(ref)
                if path == capture["directory"] / "ledger.jsonl":
                    capture_item_ref = ref
            capture_metadata = {"data": captured, "line": capture["line"], "root_id": cap_root.id}
        for n, source in enumerate(scope.get("context_sources", [])):
            if not isinstance(source, dict) or set(source) - {"path", "line_start", "line_end"} or "path" not in source:
                raise ValueError("Context source accepts path and optional line_start/line_end")
            source_refs.append((file_ref(source["path"], "link-context-source-" + str(i) + "-" + str(n)),
                                {k: v for k, v in source.items() if k != "path"}))
        if scope.get("configuration_file"):
            source_refs.append((file_ref(scope["configuration_file"], "link-scope-file-" + str(i)), {}))
        binary_ref = file_ref(scope["binary"], "link-binary-input-" + str(i)) if scope.get("binary") else None
        if binary_ref is None and raw_map:
            try:
                parsed = GNUMapParser().parse(raw_map)
                outputs = [r.data["path"] for r in parsed.records if r.kind == "output"]
                if len(outputs) == 1:
                    candidate = link_paths.resolve(outputs[0])
                    # Autodiscovery stays in the explicitly mapped project.
                    # Other binary locations must be supplied explicitly.
                    if candidate.root_id == project.id and candidate.error is None and candidate.exists is True:
                        binary_ref = candidate; inputs.append(candidate)
            except (OSError, ValueError, UnsupportedMap):
                pass
        metadata = {"schema_version": 1, "build_context_id": build_id, "source_environment_id": source_env,
                    "source_root": origin, "link_cwd": link_cwd, "command": command, "linker": linker,
                    "capture": capture_metadata, "context_errors": errors, "requested_scope": scope}
        prepared.append(metadata)
        selections.append({"map": map_ref, "binary": binary_ref, "responses": response_refs,
                           "capture": capture_item_ref, "sources": source_refs})
        builds.append(BuildContext(build_id, scope.get("label", Path(scope["map"]).name), source_env,
                                   linker=ToolInfo(linker.get("name", "GNU ld BFD"), linker.get("version"), linker.get("path")),
                                   configuration={"kind": "link-map-evidence", "link_cwd": link_cwd,
                                                  "build_origin": "recorded-capture" if capture else "unverified", "scope_index": i},
                                   build_roots=(project_ref,)))
    metadata_file = staging / "link-contexts.json"
    write_json_exclusive(metadata_file, {"schema_version": 1, "scopes": prepared})
    metadata_ref = file_ref(metadata_file, "link-context-capture")
    unique_inputs = {(r.root_id, r.raw_path): r for r in inputs}
    session = create_run(project_root, output_root / "runs", roots=roots, inputs=unique_inputs.values(), build_contexts=builds,
                         analyzers=(AnalyzerInfo("gnu-ld-map", "GNU ld map offline adapter", "1", Status.OK),),
                         environment=env, capture_git=False)
    indexed = {(i.path.root_id, i.path.raw_path): i for i in session.context.inputs}
    get_item = lambda ref: indexed[(ref.root_id, ref.raw_path)] if ref is not None else None
    raw_dir = session.directory / "raw"; raw_dir.mkdir()
    snapshots = []
    records, reports = [], []
    for number, item in enumerate(session.context.inputs):
        if item.status == Status.OK:
            raw = capture_input(session.context, item, env.id)
            stored = raw_dir / (str(number) + ".data")
            with stored.open("xb") as stream: stream.write(raw)
            snapshots.append({"input": item.to_dict(), "stored_path": stored.relative_to(session.directory).as_posix()})
            previous = before_hashes.get((item.path.root_id, item.path.raw_path))
            if previous is not None and previous != item.sha256:
                records.append(Diagnostic("link-discovery-changed-" + str(number), "link-input-changed-before-manifest",
                                          "Input changed between discovery and immutable manifest", details={"path": item.path.to_dict()}))
    write_json_exclusive(session.directory / "raw-snapshots.json", {"schema_version": 1, "snapshots": snapshots})
    for i, (build, selection) in enumerate(zip(builds, selections)):
        adapter = GNUMapAnalyzer(get_item(selection["map"]), local_environment_id=env.id, context_item=get_item(metadata_ref),
                                 scope_index=i, binary_item=get_item(selection["binary"]), capture_item=get_item(selection["capture"]),
                                 response_items=[get_item(r) for r in selection["responses"]],
                                 context_sources=[(get_item(r), SourceLocator(**loc)) for r, loc in selection["sources"]])
        result = adapter.analyze(session.context, build)
        records.extend((*result.records, *result.diagnostics, *result.coverage))
        reports.append({"label": build.label, "build_context_id": build.id, **adapter.report})
    session.ledger.append_many(records)
    integrity = verify_inputs(session.context, local_environment_id=env.id)
    if not integrity["ok"]:
        session.ledger.append(Diagnostic("link-analysis-inputs-changed", "link-analysis-inputs-changed", "Inputs changed during map analysis", details=integrity))
    states = {r["status"] for r in reports}
    terminal_state = None if states & {"ok", "partial"} else Status.FAILED if "failed" in states else Status.UNSUPPORTED if "unsupported" in states else Status.UNAVAILABLE
    terminal = session.finalize(terminal_state)
    report = {"schema_version": 1, "run_id": session.context.run_id, "directory": str(session.directory),
              "status": terminal["status"], "scopes": reports, "ledger": terminal,
              "input_hashes_unchanged": integrity["ok"] and not any(r.code == "link-input-changed-before-manifest" for r in records if isinstance(r, Diagnostic)),
              "scope": "GNU ld map declarations and validated capture identity; no package/component resolution or shipping assertion"}
    validate_link_report(report)
    write_json_exclusive(session.directory / "link-map-report.json", report)
    return report
