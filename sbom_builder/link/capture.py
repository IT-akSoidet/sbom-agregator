"""Explicit GNU ld capture for controlled links, using the existing runner.

Map import never invokes this function. Existing outputs are refused. Generated
output artifacts are observations, not additions to the immutable input manifest.
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from uuid import uuid4

from ..importing.common import capture_input
from ..integrity import verify_inputs
from ..ledger import decode_json
from ..model import Artifact, Assertion, AssertionStatus, Evidence, SourceLocator, Status
from ..paths import PathResolver, sha256_file
from ..runner import RunSession
from .command import inspect_command
from .paths import LinkPaths


def capture_link(session, argv, *, build, cwd, map_path, output_path, plan_item):
    """Execute an explicitly requested GNU ld command, never the produced ELF."""
    context = session.context
    if session.local_environment_id != context.environment.id or build not in context.build_contexts:
        raise ValueError("Explicit current run binding and registered BuildContext required")
    if cwd.environment_id != build.environment_id:
        raise ValueError("Link cwd environment differs from the build")
    resolver = PathResolver(context.roots, context.environment.id)
    cwd_ref = resolver.resolve(cwd.raw_path, cwd.root_id)
    if cwd_ref.error or cwd_ref.exists is not True:
        raise ValueError("Link cwd is unavailable")
    source_root = next(r for r in context.roots if r.id == cwd.root_id)
    original_cwd = str(Path(source_root.original_path) / cwd_ref.relative_path)
    plan = decode_json(capture_input(context, plan_item, context.environment.id))
    expected_plan = {"schema_version": 1, "argv": list(argv), "cwd": original_cwd,
                     "map_path": map_path.raw_path, "output_path": output_path.raw_path}
    if plan != expected_plan or type(plan.get("schema_version")) is not int:
        raise ValueError("Captured execution plan differs from the requested link")
    paths = LinkPaths(context.roots, context.environment.id, build.environment_id, original_cwd)
    response_bytes = []

    def read_response(name):
        ref = paths.resolve(name)
        item = next((i for i in context.inputs if i.path.root_id == ref.root_id and i.path.relative_path == ref.relative_path), None)
        if item is None:
            raise ValueError("Response file must be a captured input before executing a link")
        raw = capture_input(context, item, context.environment.id)
        response_bytes.append(raw)
        return raw, {"path": item.path.to_dict(), "input_id": item.id}

    command = inspect_command(argv, read_response)
    if command["errors"]:
        raise ValueError("Incomplete response/flag context: " + str(command["errors"]))
    targets = []
    for ref, arguments in ((map_path, command["map_arguments"]), (output_path, command["output_arguments"])):
        current = resolver.resolve(ref.raw_path, ref.root_id)
        if current.exists is True or current.symlink_chain or (current.resolved_path and Path(current.resolved_path).is_symlink()):
            raise FileExistsError("Capture never replaces an existing output: " + ref.raw_path)
        if not current.resolved_path or not arguments:
            raise ValueError("Explicit --Map and -o paths are required")
        selected = paths.resolve(arguments[-1])
        if selected.resolved_path != current.resolved_path:
            raise ValueError("Command output arguments do not match requested capture paths")
        targets.append(current)
    if not verify_inputs(context, local_environment_id=context.environment.id)["ok"]:
        raise ValueError("Link inputs changed before execution")
    # Probe exactly the executable that will perform this link. Driver wrappers
    # can be imported as declared context but are not accepted as direct capture.
    version = session.execute([argv[0], "--version"], cwd=cwd, build_context_id=build.id)
    version_text = (session.directory / version.stdout_path).read_text(encoding="utf-8").splitlines()
    if version.status != Status.OK or not version_text or not version_text[0].startswith("GNU ld "):
        raise ValueError("Direct capture supports a verified GNU ld BFD executable")
    command_id = uuid4().hex
    plan_copy = session.directory / ("link-plan-" + command_id + ".json")
    plan_bytes = capture_input(context, plan_item, context.environment.id)
    with plan_copy.open("xb") as stream:
        stream.write(plan_bytes)
    response_dir = session.directory / "link-responses" / command_id
    if response_bytes:
        response_dir.mkdir(parents=True, exist_ok=False)
        for i, (raw, response) in enumerate(zip(response_bytes, command["response_files"])):
            copy = response_dir / (str(i) + ".rsp")
            with copy.open("xb") as stream:
                stream.write(raw)
            response["capture_relative_path"] = copy.relative_to(session.directory).as_posix()
    executed = session.execute(argv, cwd=cwd, build_context_id=build.id)
    if executed.status != Status.OK:
        return {"status": executed.status.value, "command_id": executed.id, "exit_code": executed.exit_code}
    outputs = [resolver.resolve(ref.raw_path, ref.root_id) for ref in (map_path, output_path)]
    for ref in outputs:
        if ref.error or ref.exists is not True or not Path(ref.resolved_path).is_file():
            raise ValueError("Successful command did not produce both expected output files")
    with Path(outputs[1].resolved_path).open("rb") as stream:
        if stream.read(4) != b"\x7fELF":
            raise ValueError("Captured output is not ELF")
    artifacts = [Artifact("link-output-" + command_id + "-" + str(i), ref,
                          "linker-map" if i == 0 else "linked-elf", sha256_file(ref.resolved_path), build_context_id=build.id)
                 for i, ref in enumerate(outputs)]
    stable = verify_inputs(context, local_environment_id=context.environment.id)
    data = {"schema_version": 1, "producer": "sbom-builder-gnu-link-capture-v1", "command_id": executed.id,
            "version_command_id": version.id, "linker": {"name": "GNU ld BFD", "path": argv[0], "version": version_text[0]},
            "cwd": cwd_ref.to_dict(), "logical_cwd": original_cwd, "source_environment_id": build.environment_id,
            "command": command, "exit_code": executed.exit_code, "inputs_unchanged": stable["ok"],
            "plan": {"input_id": plan_item.id, "sha256": plan_item.sha256,
                     "capture_relative_path": plan_copy.relative_to(session.directory).as_posix()},
            "map": artifacts[0].to_dict(), "output": artifacts[1].to_dict()}
    # The runner records execution, then this helper observes output hashes.
    # New analysis runs use this sealed ledger line as their hashed Evidence.
    eid = "link-plan-" + command_id
    session.ledger.append_many((*artifacts,
                               Evidence(eid, "link-execution-plan", "gnu-ld-execution-capture-v1", plan_item.id,
                                        plan_item.path, plan_item.sha256, SourceLocator(json_pointer=""), build.id),
                               Assertion("link-capture-" + command_id, build.id, "link:capture", data,
                                         (eid,), build.id, AssertionStatus.OBSERVED)))
    return data


def load_capture(directory):
    """Validate stored metadata/commands without binding or reading old inputs."""
    directory = Path(directory).absolute()
    session = RunSession.load(directory)
    if not (directory / "ledger-seal.json").is_file():
        raise ValueError("Link capture must be sealed before import")
    records, captures = {}, []
    with (directory / "ledger.jsonl").open(encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            entry = json.loads(line); record = entry["record"]
            records[record["id"]] = record
            if entry["record_type"] == "assertion" and record["predicate"] == "link:capture":
                captures.append((record["value"], number))
    if len(captures) != 1:
        raise ValueError("Select a capture run containing exactly one recorded link")
    data, line = captures[0]
    if data.get("producer") != "sbom-builder-gnu-link-capture-v1":
        raise ValueError("Unknown link capture profile")
    command, version = records[data["command_id"]], records[data["version_command_id"]]
    if command["status"] != "ok" or command["exit_code"] != 0 or version["status"] != "ok":
        raise ValueError("Link/version command did not succeed")
    if command["argv"] != data["command"]["argv"] or command["cwd"] != data["cwd"] or data["exit_code"] != 0:
        raise ValueError("Capture command/cwd differs from recorded execution")
    if version["argv"] != [command["argv"][0], "--version"]:
        raise ValueError("Version probe does not identify the executed linker")
    actual_version = (directory / version["stdout_path"]).read_text(encoding="utf-8").splitlines()
    if not actual_version or actual_version[0] != data["linker"]["version"] or not actual_version[0].startswith("GNU ld "):
        raise ValueError("Linker version does not match the recorded probe")
    for key in ("map", "output"):
        if records.get(data[key]["id"]) != data[key]:
            raise ValueError("Output hashes differ from captured Artifact records")
    plan_relative = Path(data["plan"]["capture_relative_path"])
    if plan_relative.is_absolute() or ".." in plan_relative.parts:
        raise ValueError("Invalid execution plan snapshot path")
    plan_raw = (directory / plan_relative).read_bytes()
    if hashlib.sha256(plan_raw).hexdigest() != data["plan"]["sha256"]:
        raise ValueError("Execution plan snapshot changed")
    if not any(i.id == data["plan"]["input_id"] and i.sha256 == data["plan"]["sha256"] for i in session.context.inputs):
        raise ValueError("Execution plan is not a hashed capture input")
    expected_plan = {"schema_version": 1, "argv": command["argv"], "cwd": data["logical_cwd"],
                     "map_path": data["map"]["path"]["raw_path"], "output_path": data["output"]["path"]["raw_path"]}
    if decode_json(plan_raw) != expected_plan:
        raise ValueError("Saved execution plan disagrees with command/output observations")
    response_sources = []
    by_name = {}
    for response in data["command"]["response_files"]:
        relative = Path(response["capture_relative_path"])
        if relative.is_absolute() or ".." in relative.parts:
            raise ValueError("Invalid captured response path")
        path = directory / relative
        if not path.resolve().is_relative_to(directory.resolve()):
            raise ValueError("Response snapshot escapes capture run")
        raw = path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != response["sha256"]:
            raise ValueError("Captured response bytes changed")
        by_name[response["argument"][1:]] = (raw, {k: v for k, v in response.items() if k in {"path", "input_id"}})
        response_sources.append(path)
    checked = inspect_command(command["argv"], lambda name: by_name[name])
    original = {**data["command"], "response_files": [{k: v for k, v in row.items() if k != "capture_relative_path"}
                                                     for row in data["command"]["response_files"]]}
    if checked != original:
        raise ValueError("Captured command expansion/flags do not match response snapshots")
    return {"data": data, "line": line, "directory": directory, "response_sources": response_sources,
            "metadata_files": [p for p in directory.rglob("*") if p.is_file() and p.suffix != ".lock"]}
