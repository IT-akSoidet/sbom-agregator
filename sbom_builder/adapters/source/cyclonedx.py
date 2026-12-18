"""Import declared CycloneDX occurrences; never resolve package identities."""
from __future__ import annotations

from collections import defaultdict

from ...importing.common import OfflineImporter, pointer
from ...importing.graph import analyze_graph
from ...importing.schema import errors
from ...model import AssertionStatus, Component, Relationship, Status


def definitions(value, locator=""):
    """Include all identifier definitions, including tools and occurrences."""
    if isinstance(value, dict):
        if isinstance(value.get("bom-ref"), str):
            yield value, locator
        for key, child in value.items():
            yield from definitions(child, pointer(locator, key))
    elif isinstance(value, list):
        for i, child in enumerate(value):
            yield from definitions(child, pointer(locator, i))


def producer(document):
    tools = document.get("metadata", {}).get("tools", {})
    tools = tools.get("components", []) if isinstance(tools, dict) else tools
    for tool in tools if isinstance(tools, list) else []:
        if isinstance(tool, dict):
            name = str(tool.get("name", "")).lower()
            for label in ("cdxgen", "syft", "trivy", "observer"):
                if label in name:
                    return label
    return "cyclonedx"


class CycloneDXImporter(OfflineImporter):
    source = "cyclonedx"

    def analyze(self, context, build=None):
        facts = self.facts(context, build)
        self.report = {"format": "CycloneDX", "input_id": self.item.id,
                       "path": self.item.path.to_dict(), "input_sha256": self.item.sha256}
        try:
            document = self.load(context)
        except (OSError, ValueError, UnicodeError, RecursionError) as error:
            facts.diagnostic("input-unreadable", str(error), severity="error", status=Status.FAILED)
            result = facts.result(Status.FAILED)
            self.report.update(status=result.status.value, counts=facts.counts)
            return result
        facts.document("cyclonedx-document")
        if not isinstance(document, dict) or document.get("bomFormat") != "CycloneDX":
            facts.claim(facts.document_id, "import:opaque-document", document, "")
            facts.diagnostic("not-cyclonedx", "Expected a CycloneDX JSON object", severity="error", status=Status.UNSUPPORTED)
            result = facts.result(Status.UNSUPPORTED)
            self.report.update(status=result.status.value, counts=facts.counts)
            return result
        version = document.get("specVersion")
        if version not in {"1.6", "1.7"}:
            facts.counts["unsupported_constructs"] = 1
            facts.claim(facts.document_id, "import:opaque-document", document, "")
            facts.diagnostic("unsupported-cyclonedx-version", "Only pinned CycloneDX 1.6/1.7 schemas are supported",
                             "/specVersion", status=Status.UNSUPPORTED)
            result = facts.result(Status.UNSUPPORTED)
            self.report.update(status=result.status.value, counts=facts.counts)
            return result
        validation = errors(document, f"bom-{version}.schema.json")
        facts.counts.update(schema_errors=len(validation), unsupported_constructs=0, skipped_components=0,
                            inventory_components=0, root_components=0, tool_components=0,
                            auxiliary_definitions=0, missing_versions=0, missing_bom_refs=0,
                            imported_dependency_edges=0, skipped_dependency_edges=0,
                            containment_relationships=0)
        for i, error in enumerate(validation):
            facts.diagnostic("source-schema-error", error["message"], error["pointer"], identity_suffix=str(i),
                             severity="error", details={"source_pointer": error["pointer"], "validator": error["validator"]})
        # A generator name is a claim inside this file, not a local executable.
        metadata = document.get("metadata", {})
        if not isinstance(metadata, dict):
            facts.claim(facts.document_id, "cdx:metadata-unparsed", metadata, "/metadata")
            metadata = {}
        facts.source = producer({"metadata": metadata})
        nodes, refs, inventory_refs = {}, defaultdict(list), set()

        def relation(parent_id, child_id, kind, locator, evidence_ids=None):
            evidence_ids = evidence_ids or (facts.evidence(locator),)
            facts.records.append(Relationship(facts.identifier("relationship", kind + "@" + locator),
                                               parent_id, child_id, kind, evidence_ids,
                                               facts.build_context_id, AssertionStatus.DECLARED))

        def component(raw, locator, role, parent_id, placement="auxiliary"):
            if not isinstance(raw, dict):
                facts.increment("skipped_components")
                facts.claim(facts.document_id, "cdx:invalid-component", raw, locator)
                facts.diagnostic("component-not-object", "Component could not be represented as a typed occurrence", locator,
                                 severity="error")
                return
            identifier = facts.identifier("component", locator)
            if locator in nodes:
                return
            nodes[locator] = identifier
            name = raw.get("name")
            if not isinstance(name, str) or not name:
                name = "<unnamed occurrence " + locator + ">"
                if role != "auxiliary":
                    facts.diagnostic("component-name-invalid", "Internal placeholder; original name retained without inference", locator,
                                     severity="error")
            kind = raw.get("type")
            if not isinstance(kind, str) or not kind:
                kind = "cdx-reference-definition"
            facts.records.append(Component(identifier, name, kind,
                {"input_id": self.item.id, "input_sha256": self.item.sha256,
                 "json_pointer": locator, "role": role, "placement": placement,
                 "reported_by": facts.source}))
            facts.increment({"inventory": "inventory_components", "root": "root_components",
                             "tool": "tool_components", "auxiliary": "auxiliary_definitions"}[role])
            ref = raw.get("bom-ref")
            if isinstance(ref, str) and ref:
                refs[ref].append((identifier, locator))
                if role == "inventory":
                    inventory_refs.add(ref)
            elif role == "inventory":
                facts.increment("missing_bom_refs")
            if role == "inventory" and not raw.get("version"):
                facts.increment("missing_versions")
            # Raw arrays/properties/identifiers are never flattened into lossy maps.
            for key, value in raw.items():
                if key != "components":
                    facts.claim(identifier, "cdx:" + key, value, pointer(locator, key))
            relation(parent_id, identifier, "cdx:declares-root" if role == "root" else "cdx:contains", locator)
            facts.increment("containment_relationships")
            if "components" in raw:
                children = raw["components"]
                if isinstance(children, list):
                    for i, child in enumerate(children):
                        child_role = "inventory" if role == "root" else role
                        component(child, pointer(pointer(locator, "components"), i), child_role, identifier,
                                  "metadata-children" if role == "root" else placement)
                else:
                    facts.claim(identifier, "cdx:components-unparsed", children, pointer(locator, "components"))
                    facts.diagnostic("components-not-array", "Nested components retained as an opaque value", pointer(locator, "components"))

        components = document.get("components", [])
        if isinstance(components, list):
            for i, raw in enumerate(components):
                component(raw, f"/components/{i}", "inventory", facts.document_id, "components")
        else:
            facts.claim(facts.document_id, "cdx:components-unparsed", components, "/components")
            facts.diagnostic("components-not-array", "Component inventory is not an array", "/components", severity="error")
        if "component" in metadata:
            component(metadata["component"], "/metadata/component", "root", facts.document_id, "root")
        tools = metadata.get("tools", {})
        if isinstance(tools, dict) and isinstance(tools.get("components"), list):
            for i, raw in enumerate(tools["components"]):
                component(raw, f"/metadata/tools/components/{i}", "tool", facts.document_id)
        # Preserve identifier definitions outside inventory (annotators, services,
        # occurrences). Their IDs never collide with inventory occurrences.
        for raw, locator in definitions(document):
            if locator not in nodes:
                component(raw, locator, "auxiliary", facts.document_id)
        for key, value in document.items():
            if key not in {"components", "metadata", "dependencies"}:
                facts.claim(facts.document_id, "cdx:document:" + key, value, pointer("", key))
        if "metadata" in document:
            for key, value in metadata.items():
                if key != "component":
                    facts.claim(facts.document_id, "cdx:metadata:" + key, value, pointer("/metadata", key))
        # These sections remain losslessly retained, with an explicit semantic gap.
        opaque = [key for key in ("services", "compositions", "formulation", "vulnerabilities", "annotations", "citations")
                  if document.get(key)]
        for key in opaque:
            facts.increment("unsupported_constructs")
            facts.diagnostic("opaque-cyclonedx-section", "Raw section retained; specialized semantics are not interpreted",
                             pointer("", key), status=Status.UNSUPPORTED)
        for ref, candidates in refs.items():
            if len(candidates) > 1:
                facts.diagnostic("duplicate-bom-ref", "Duplicate source identifier; occurrences kept separate",
                                 candidates[0][1], severity="error",
                                 details={"bom_ref": ref, "definition_pointers": [p for _, p in candidates]})
        declarations = document.get("dependencies", [])
        if not isinstance(declarations, list):
            facts.claim(facts.document_id, "cdx:dependencies-unparsed", declarations, "/dependencies")
            facts.diagnostic("dependencies-not-array", "Dependency declarations retained without graph projection", "/dependencies")
            declarations = []
        for i, declaration in enumerate(declarations):
            locator = f"/dependencies/{i}"
            facts.claim(facts.document_id, "cdx:dependency-declaration", declaration, locator)
            if not isinstance(declaration, dict):
                continue
            for field in ("dependsOn", "provides"):
                targets = declaration.get(field, [])
                if not isinstance(targets, list):
                    continue
                for j, target in enumerate(targets):
                    leaf = pointer(pointer(locator, field), j)
                    source = declaration.get("ref")
                    source_matches = refs.get(source, []) if isinstance(source, str) else []
                    target_matches = refs.get(target, []) if isinstance(target, str) else []
                    if len(source_matches) != 1 or len(target_matches) != 1:
                        facts.increment("skipped_dependency_edges")
                        external = any(isinstance(ref, str) and ref.startswith("urn:cdx:") and ref not in refs
                                       for ref in (source, target))
                        if external:
                            facts.increment("unsupported_constructs")
                        facts.diagnostic("unresolved-dependency-edge", "Missing, external or ambiguous endpoint; raw declaration retained",
                                         leaf, severity="warning" if external else "error",
                                         status=Status.UNSUPPORTED if external else Status.PARTIAL,
                                         details={"source_ref": source, "target_ref": target,
                                             "source_candidates": source_matches, "target_candidates": target_matches})
                        continue
                    relation(source_matches[0][0], target_matches[0][0], "cdx:" + field, leaf,
                             (facts.evidence(pointer(locator, "ref")), facts.evidence(leaf)))
                    facts.increment("imported_dependency_edges")
        root = metadata.get("component", {})
        root_ref = root.get("bom-ref") if isinstance(root, dict) else None
        graph = analyze_graph(refs, declarations, root_ref, inventory_refs)
        facts.counts.update(dependency_rows=len(declarations),
                            unique_dependsOn_edges=graph["unique_dependsOn_edges"],
                            unique_provides_edges=graph["unique_provides_edges"],
                            duplicate_bom_ref_keys=sum(len(v) > 1 for v in refs.values()),
                            dangling_graph_refs=len(graph["dangling_refs"]),
                            graph_cycles=len(graph["cycles"]),
                            reachable_inventory_refs=len(graph["reachable_inventory_refs"]))
        for code, values in (("dangling-graph-reference", graph["dangling_refs"]),
                             ("duplicate-dependency-declaration", graph["duplicate_dependency_refs"])):
            if values:
                facts.diagnostic(code, "Source graph requires review", "/dependencies", severity="error", details={"refs": values})
        if not declarations and facts.counts["inventory_components"]:
            facts.diagnostic("dependency-graph-unavailable", "No dependency declarations for the inventory; absence is not dependency-free proof",
                             "/dependencies" if "dependencies" in document else "")
        if graph["unreachable_inventory_refs"]:
            facts.diagnostic("root-disconnected-inventory", "Some source inventory IDs are not reachable from the declared root",
                             "/dependencies" if "dependencies" in document else "",
                             details={"count": len(graph["unreachable_inventory_refs"])})
        if graph["cycles"]:
            facts.diagnostic("dependency-graph-cycle", "Cycles retained in the declared graph; no package resolution attempted",
                             "/dependencies", severity="info", status=Status.OK, details={"cycles": graph["cycles"]})
        result = facts.result()
        self.report.update(status=result.status.value, producer=facts.source, spec_version=version,
                           schema_valid=not validation, schema_errors=validation, counts=facts.counts,
                           graph=graph, dependencies_present="dependencies" in document,
                           duplicate_definitions={ref: [p for _, p in values] for ref, values in refs.items() if len(values) > 1},
                           opaque_sections=opaque)
        return result
