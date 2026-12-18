"""One offline import run using the existing RunContext and EvidenceLedger."""
from __future__ import annotations

import hashlib
import os
import platform
from pathlib import Path
from uuid import uuid4

from .. import __version__
from ..adapters.build.observer import ObserverImporter
from ..adapters.source.cyclonedx import CycloneDXImporter
from ..ledger import canonical_bytes, write_json_exclusive
from ..model import AnalyzerInfo, BuildContext, EnvironmentInfo, PathRoot, Status
from ..paths import PathResolver
from ..runner import create_run
from .common import capture_input, input_key
from .schema import schema_digests


def import_files(project: Path, output_root: Path, *, input_root: Path,
                 sboms=(), observations=(), local_environment_id: str | None = None,
                 observation_environment_id: str | None = None) -> dict:
    """Import explicit existing files. Each snapshot gets a separate context.

    These BuildContexts isolate input claims; they do not establish which real
    configuration produced a document. No source or artifact scanning is done.
    """
    environment = EnvironmentInfo(local_environment_id or "import-host-" + uuid4().hex,
                                  platform.system(), platform.machine(), "Local offline input capture")
    if observation_environment_id == environment.id:
        raise ValueError("An observed capture environment cannot implicitly be the current host")
    root = PathRoot("import-inputs", environment.id, str(Path(input_root).resolve(strict=True)),
                    path_style="windows" if os.name == "nt" else "posix")
    resolver = PathResolver((root,), environment.id)
    jobs, builds, roots = [], [], [root]
    for kind, selected in (("cyclonedx", sboms), ("observer", observations)):
        for raw in selected:
            reference = resolver.resolve(str(raw), root.id)
            key = hashlib.sha256(canonical_bytes({"kind": kind, "path": reference.to_dict()})).hexdigest()
            context_id = "import-snapshot-" + key
            captured_environment = observation_environment_id or "unverified-capture-" + key
            builds.append(BuildContext(context_id, str(raw), captured_environment,
                                        configuration={"kind": "offline-input-snapshot",
                                                       "physical_build_configuration": "unverified"}))
            observed_root = None
            if kind == "observer":
                observed_root = "observed-root-" + key
                roots.append(PathRoot(observed_root, captured_environment, "/"))
            jobs.append((kind, reference, context_id, observed_root))
    if not jobs:
        raise ValueError("Select at least one SBOM or observations file")
    session = create_run(project, output_root, environment=environment, roots=roots,
                         build_contexts=builds, inputs=[ref for _, ref, _, _ in jobs],
                         analyzers=(AnalyzerInfo("offline-cyclonedx", "CycloneDX offline importer", __version__, Status.OK),
                                    AnalyzerInfo("offline-observer", "Observer offline importer", __version__, Status.OK)),
                         capture_git=False)
    snapshots, reports, records, diagnostics, coverage = [], [], [], [], []
    raw_directory = session.directory / "raw"
    raw_directory.mkdir()
    for (kind, _, context_id, observed_root), item, build in zip(jobs, session.context.inputs, builds):
        raw, capture_error = None, None
        try:
            raw = capture_input(session.context, item, environment.id)
        except (OSError, ValueError) as error:
            capture_error = str(error)
        if raw is not None:
            snapshot = raw_directory / (input_key(item) + ".json")
            with snapshot.open("xb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            snapshots.append({"input_id": item.id, "path": item.path.to_dict(), "sha256": item.sha256,
                              "snapshot": str(snapshot.relative_to(session.directory))})
        cls, options = ((CycloneDXImporter, {}) if kind == "cyclonedx" else
                        (ObserverImporter, {"observation_root_id": observed_root}))
        importer = cls(item, local_environment_id=environment.id, raw=raw, capture_error=capture_error, **options)
        result = importer.analyze(session.context, build)
        records.extend(result.records)
        diagnostics.extend(result.diagnostics)
        coverage.extend(result.coverage)
        report = {**importer.report, "build_context_id": context_id,
                  "diagnostics": [d.to_dict() for d in result.diagnostics]}
        reports.append(report)
    session.ledger.append_many((*records, *diagnostics, *coverage))
    write_json_exclusive(session.directory / "raw-snapshots.json", {"schema_version": 1, "inputs": snapshots})
    states = {report["status"] for report in reports}
    terminal = session.finalize(Status.FAILED if states == {"failed"} else
                                Status.UNSUPPORTED if states == {"unsupported"} else None)
    report = {"schema_version": 1, "run_id": session.context.run_id,
              "status": terminal["status"], "inputs": reports,
              "ledger": {"entries": terminal["ledger_entries"], "last_sha256": terminal["ledger_last_sha256"]},
              "input_schemas_sha256": schema_digests(),
              "scope": "Declared source inventory and observed path lists; no identity resolution or product-presence inference"}
    write_json_exclusive(session.directory / "import-report.json", report)
    return {"directory": str(session.directory), **report}
