"""Deterministic, non-transitive resolution of immutable source occurrences."""
from __future__ import annotations

import re
from functools import partial
from collections import Counter, defaultdict

from ..ledger import canonical_bytes
from ..model import to_json_value
from . import LEGACY_POLICY, POLICY_VERSION, SUPPORTED_POLICIES
from .coordinates import SENTINELS, deb_version, normalize_deb, parse_cpe, parse_purl, version_kind
from .model import Decision, Occurrence, ResolvedComponent, Usage, identifier


NON_RELEASE_KINDS = {"constraint", "abi-api", "distro-source", "unknown", "build-context"}


def _legacy_kind(text, ecosystem=None, properties=()):
    kind = version_kind(text, ecosystem, properties, legacy=True)
    if kind == "tool-reported" and text.strip().casefold() in {"unknown", "undefined", "n/a", "noassertion", "unspecified"}:
        return "unknown"
    return kind


def _decision(outcome, rule, explanation, subjects, references, *, policy, **details):
    subjects = tuple(sorted(set(subjects)))
    references = tuple(sorted({canonical_bytes(to_json_value(r)): to_json_value(r) for r in references}.values(),
                              key=canonical_bytes))
    payload = {"policy": policy, **details}
    return Decision(identifier("decision", outcome, rule, subjects, payload), outcome, rule, explanation,
                    subjects, references, payload)


def _claims(o, predicate):
    return [c for c in o.claims if c.predicate == predicate]


def _identity(o, policy):
    """Return a coordinate and independent version claims, never vote on values."""
    _version_kind = _legacy_kind if policy == LEGACY_POLICY else version_kind
    purls, cpes, errors, versions = [], [], [], []
    references = [o.reference, *(c.reference for c in o.claims)]
    properties = [to_json_value(p) for c in _claims(o, "cdx:properties") if isinstance(c.value, (tuple, list)) for p in c.value]
    low_confidence = False
    for c in _claims(o, "cdx:evidence"):
        value = to_json_value(c.value)
        if isinstance(value, dict):
            entries = value.get("identity")
            if isinstance(entries, list):
                low_confidence |= any(isinstance(i, dict) and i.get("field") in {"purl", "cpe"} and i.get("confidence") == 0 for i in entries)
            elif entries is not None:
                errors.append({"field": "evidence.identity", "error": "Expected an identity array"})
    invalid_epoch = False
    for c in _claims(o, "cdx:purl") + _claims(o, "identity:purl"):
        try:
            parsed = parse_purl(c.value)
            if policy == POLICY_VERSION and parsed.type == "deb":
                try:
                    parsed = normalize_deb(parsed)
                except ValueError:
                    invalid_epoch = True
                    raise
            purls.append(parsed)
        except (ValueError, TypeError, UnicodeError) as error:
            errors.append({"field": "purl", "value": to_json_value(c.value), "error": str(error)})
    for c in _claims(o, "cdx:cpe") + _claims(o, "identity:cpe"):
        values = c.value if isinstance(c.value, (tuple, list)) else (c.value,)
        for value in values:
            try:
                cpes.append(parse_cpe(value))
            except (ValueError, TypeError) as error:
                errors.append({"field": "cpe", "value": to_json_value(value), "error": str(error)})
    purl = purls[0] if len({p.canonical for p in purls}) == 1 else None
    ecosystem = purl.type if purl else None
    for c in o.claims:
        if c.predicate in {"cdx:version", "component:version"} or c.predicate.startswith("version:"):
            if isinstance(c.value, str) and c.value.strip():
                kind = c.predicate.split(":", 1)[1] if c.predicate.startswith("version:") else _version_kind(c.value, ecosystem, properties)
                if not purl and kind not in NON_RELEASE_KINDS and c.predicate in {"cdx:version", "component:version"} and any(cpe["exact"] for cpe in cpes):
                    kind = "cpe-product"
                if kind == "tool-reported":
                    kind = _version_kind(c.value, None, properties)
                versions.append({"value": c.value, "kind": kind, "status": c.status, "reference": to_json_value(c.reference)})
            elif c.value not in (None, ""):
                errors.append({"field": "version", "value": to_json_value(c.value), "error": "Non-text version"})
    if purl and purl.version:
        versions.append({"value": purl.version, "kind": _version_kind(purl.version, ecosystem, properties),
                         "status": "declared", "reference": to_json_value((_claims(o, "cdx:purl") + _claims(o, "identity:purl"))[0].reference)})
    # A CPE can contradict a concrete PURL; a wildcard does not supply a version.
    for cpe in cpes:
        if cpe["exact"]:
            reported_kind = _version_kind(cpe["version"], None, properties)
            versions.append({"value": cpe["version"], "kind": reported_kind if reported_kind in NON_RELEASE_KINDS else "cpe-product",
                             "status": "declared", "reference": to_json_value(o.reference)})
    package_identity = None
    for c in _claims(o, "package:ownership"):
        value = to_json_value(c.value)
        if isinstance(value, dict) and isinstance(value.get("name"), str) and isinstance(value.get("version"), dict) and isinstance(value["version"].get("text"), str) and value["version"]["text"]:
            versions.append({"value": value["version"]["text"], "kind": "distro-binary", "status": c.status,
                             "reference": to_json_value(c.reference)})
            package_identity = ("package-db", value.get("environment_id", o.environment_id), value["name"], value.get("architecture"))
    for c in _claims(o, "package:historical-ownership") + _claims(o, "build:header-dependencies"):
        value = to_json_value(c.value)
        name = value.get("package_owner") or value.get("package")
        arch = value.get("package_architecture") or value.get("architecture")
        if name:
            package_identity = ("historical-package-claim", o.environment_id, name, arch)
    # Apply the same rule to explicitly typed claims and package ownership.
    if policy != LEGACY_POLICY:
        for claim in versions:
            if claim["value"].strip().casefold() in SENTINELS:
                claim["kind"] = "unknown"
    if policy == POLICY_VERSION and ecosystem == "deb":
        for claim in versions:
            if claim["kind"] == "distro-binary":
                try:
                    claim["value"] = deb_version(claim["value"])
                except ValueError:
                    invalid_epoch = True
    # CPE describes a product version, which need not be the distro revision
    # or the literal git tag in a PURL. Keep it as a different assertion kind.
    non_release = NON_RELEASE_KINDS | ({"cpe-product"} if purl or package_identity else set())
    kinds = defaultdict(set)
    for v in versions:
        if v["kind"] not in non_release:
            kinds[v["kind"]].add(v["value"])
    conflict = invalid_epoch or any(len(values) > 1 for values in kinds.values())
    # In a PURL occurrence component.version claims the same release. A differently
    # classified literal remains an ambiguity rather than being silently chosen.
    if purl and purl.version:
        literal = {v["value"] for v in versions if v["kind"] not in non_release}
        conflict |= len(literal) > 1
    literal_versions = {(v["kind"], v["value"]) for v in versions if v["kind"] not in non_release}
    version = next(iter(literal_versions)) if len(literal_versions) == 1 and not conflict else (None, None)
    family, coordinate, eligible = None, None, False
    if purl:
        family = ("purl", purl.family)
        coordinate = {"kind": "purl", "canonical": purl.canonical, "raw": purl.raw,
                      "type": purl.type, "namespace": purl.namespace, "name": purl.name,
                      "qualifiers": purl.qualifiers, "subpath": purl.subpath}
        eligible = purl.merge_eligible and not low_confidence
        if policy != LEGACY_POLICY and purl.version and purl.version.strip().casefold() in SENTINELS:
            eligible = False
    elif package_identity:
        family = package_identity
        coordinate, eligible = {"kind": package_identity[0], "fields": package_identity}, True
    elif cpes and len({c["fields"] for c in cpes}) == 1 and cpes[0]["exact"]:
        family = ("cpe", cpes[0]["family"])
        coordinate = {"kind": "cpe", "raw": cpes[0]["raw"], "fields": cpes[0]["fields"]}
        eligible = not low_confidence
    identity_conflict = len({p.canonical for p in purls}) > 1 or len({tuple(c["family"]) for c in cpes if c["exact"]}) > 1
    # A file declaration naming a package PURL is an association claim; it is
    # not itself the package/repository identity of its owner.
    file_declaration = any(c.value == "file" for c in _claims(o, "cdx:type"))
    return {"family": family, "coordinate": coordinate, "eligible": eligible and not conflict and not identity_conflict,
            "version": version[1], "version_kind": version[0], "version_claims": versions,
            "conflict": conflict, "identity_conflict": identity_conflict, "errors": errors,
            "cpe_families": sorted({tuple(c["family"]) for c in cpes if c["exact"]}),
            "references": references, "low_confidence": low_confidence, "file_declaration": file_declaration,
            "uncertain_status": any(c.status in {"unverified", "conflicting"} for c in o.claims if c.predicate in {
                "cdx:purl", "identity:purl", "cdx:cpe", "identity:cpe", "cdx:version", "component:version", "package:ownership"} or c.predicate.startswith("version:"))}


def resolve(occurrences, events=(), *, policy=POLICY_VERSION):
    """Order-independent release partition, with a separate usage for every source.

    There is no union-find over weak edges. An unversioned record always has a
    singleton release, even when its upstream coordinate is known.
    """
    if policy not in SUPPORTED_POLICIES:
        raise ValueError("Unsupported resolution policy")
    decision = partial(_decision, policy=policy)
    occurrences = sorted(occurrences, key=lambda o: o.id)
    if len({o.id for o in occurrences}) != len(occurrences):
        raise ValueError("Duplicate occurrence ID")
    decisions, conflicts, unresolved, groups, identity = [], [], [], defaultdict(list), {}
    source_by_id = {o.id: o for o in occurrences}
    software_domains = {"software", "header-package", "historical-package"}
    for o in occurrences:
        if o.domain in software_domains:
            info = _identity(o, policy)
            if info["file_declaration"]:
                info["eligible"] = False
            identity[o.id] = info
            if info["conflict"] or info["identity_conflict"]:
                d = decision("conflict", "incompatible-claims-on-one-occurrence", "Incompatible literal versions or identifiers describe this single source occurrence; no value is selected.",
                             [o.id], info["references"], version_claims=info["version_claims"], coordinate=info["coordinate"])
                decisions.append(d)
                conflicts.append(d)
            if info["errors"]:
                d = decision("unresolved", "invalid-or-unsupported-coordinate", "Raw coordinates are preserved; invalid or unsupported coordinate syntax does not form an identity key.",
                             [o.id], info["references"], errors=info["errors"])
                decisions.append(d)
                unresolved.append(d)
            eligible = info["eligible"] and not info["uncertain_status"] and info["version"] is not None
            coordinate_key = {k: v for k, v in (info["coordinate"] or {}).items() if k != "raw"}
            key = ("software", info["family"], info["version_kind"], info["version"], coordinate_key)
            groups[canonical_bytes(key) if eligible else canonical_bytes(("singleton", o.id))].append(o)
        elif o.domain in {"artifact", "archive-member"} and o.sha256 and re.fullmatch(r"[0-9a-f]{64}", o.sha256):
            groups[canonical_bytes(("artifact-content", "sha256", o.sha256))].append(o)
        else:
            groups[canonical_bytes(("singleton", o.id))].append(o)
    # Negative constraints are checked against the entire proposed coordinate
    # group. A CPE-less intermediate cannot bridge disjoint vendor/product CPEs.
    partitions, blocked = [], set()
    for key, members in sorted(groups.items()):
        cpe_sets = [set(identity[o.id]["cpe_families"]) for o in members if o.id in identity and identity[o.id]["cpe_families"]]
        incompatible = any(not a.intersection(b) for i, a in enumerate(cpe_sets) for b in cpe_sets[i + 1:])
        if incompatible:
            blocked.update(o.id for o in members)
            d = decision("keep-separate", "negative-identifier-constraint", "An exact coordinate group has contradictory CPE vendor/product identities; all occurrences remain separate, including records without CPE.",
                         [o.id for o in members], [o.reference for o in members])
            decisions.append(d)
            partitions.extend([[o] for o in members])
        else:
            partitions.append(members)
    components, identities, upstreams, assignments, usages = [], {}, {}, {}, []
    for members in partitions:
        ids = tuple(o.id for o in members)
        sample = members[0]
        info = identity.get(sample.id)
        merged = len(members) > 1
        content = sample.domain in {"artifact", "archive-member"} and sample.sha256 is not None
        family = info["family"] if info and info["eligible"] else None
        family_id = identifier("identity", family) if family else None
        upstream = None
        if family_id:
            coordinate = info["coordinate"]
            is_package = coordinate["kind"] in {"package-db", "historical-package-claim"} or coordinate.get("type") in {"deb", "rpm"}
            kind = "distro-package-coordinate" if is_package else "cpe-product" if coordinate["kind"] == "cpe" and coordinate["fields"][0] != "a" else "upstream-coordinate"
            row = {"id": family_id, "coordinate_family": to_json_value(family), "identity_kind": kind,
                   "identity_status": "declared", "product_presence": "unknown"}
            identities[family_id] = row
            if kind == "upstream-coordinate":
                upstream = family_id
                upstreams[upstream] = row
        if content:
            rule = "equal-sha256-artifact-content"
            explanation = "Equal observed SHA-256 identifies artifact bytes only; upstream origin, version and separate build usages remain unknown."
            coordinate = {"kind": "artifact-content", "algorithm": "sha256", "sha256": sample.sha256}
        elif merged:
            rule = "exact-declared-release-coordinate"
            explanation = "The complete typed coordinate and literal version agree, and all negative identity checks passed. This groups declarations without confirming provenance or delivery."
            coordinate = info["coordinate"]
        else:
            rule = ("unknown-version-isolation" if info and info["version"] is None else
                    "weak-or-conflicting-identity" if info and not info["eligible"] else "separate-source-occurrence")
            explanation = "This occurrence remains separate: no compatible complete identity and literal version establish a duplicate. Missing versions never bridge releases."
            coordinate = info["coordinate"] if info else None
        refs = [r for o in members for r in ([o.reference] + [c.reference for c in o.claims])]
        d = decision("merge" if merged else "keep-separate", rule, explanation, ids, refs,
                     upstream_id=upstream, identity_id=family_id, version_claims=[v for o in members for v in identity.get(o.id, {}).get("version_claims", [])],
                     source_statuses=sorted({o.source_status for o in members}), factual_promotion=False)
        decisions.append(d)
        if content:
            component_id = identifier("component", "artifact-content", sample.sha256)
        elif info and info["eligible"] and not info["uncertain_status"] and info["version"] is not None and sample.id not in blocked:
            component_id = identifier("component", "release", {k: v for k, v in coordinate.items() if k != "raw"}, info["version_kind"], info["version"])
        else:
            component_id = identifier("component", ids)
        own_conflicts = tuple(c.id for c in conflicts if set(c.subjects).intersection(ids))
        domain = "artifact-content" if content else "file-declaration" if info and info["file_declaration"] else sample.domain
        component = ResolvedComponent(component_id, upstream, domain,
                                      tuple(sorted({o.name for o in members})), info["version"] if info else None,
                                      info["version_kind"] if info else None,
                                      "conflicting" if own_conflicts else "unverified" if info and info["uncertain_status"] else
                                      "declared" if info and info["version"] is not None else "unverified",
                                      coordinate, ids, d.id, own_conflicts, identity_id=family_id)
        components.append(component)
        for o in members:
            assignments[o.id] = component_id
            category = ("archive-membership" if o.domain == "archive-member" else "artifact-discovered" if o.domain == "artifact" else
                        "build-input" if o.domain == "compilation-unit" else "build-dependency" if o.role == "build-dependency" else
                        "build-tool" if o.role == "tool" else "package-origin-claim" if o.role == "package-origin-claim" else "source-declared")
            claim_states = {c.status for c in o.claims}
            usages.append(Usage(identifier("usage", o.id, category), o.id, component_id, o.project, o.build_context_id,
                                o.environment_id, category, "conflicting" if "conflicting" in claim_states else "unverified" if "unverified" in claim_states else "observed" if category in {"artifact-discovered", "archive-membership"} and
                                any(c.status == "observed" for c in o.claims) else "declared",
                                o.reference, {"rule": "independent-source-usage", "explanation": "Source run, project, environment and BuildContext remain separate from release identity.",
                                              "source_status": o.source_status, "role": o.role}))
            if info and (not info["eligible"] or info["version"] is None or info["uncertain_status"]):
                unresolved.append(decision("unresolved", "software-identity-or-release-unresolved", "No sufficiently specific compatible release coordinate is established; original claims and alternatives are retained.",
                                           [o.id], [o.reference], component_id=component_id, version=identity[o.id]["version"]))
    # Distinct known releases are not conflicts. Record why a weak name match
    # cannot connect them, including versionless intermediates.
    name_index, family_index = defaultdict(list), defaultdict(list)
    for o in occurrences:
        if o.domain in software_domains:
            name_index[o.name.casefold()].append(o)
            if identity[o.id]["family"]:
                family_index[canonical_bytes(identity[o.id]["family"])].append(o)
    for rule, index in (("name-is-candidate-only", name_index), ("distinct-releases-and-unknowns", family_index)):
        for key, members in sorted(index.items()):
            release_ids = {assignments[o.id] for o in members}
            if len(release_ids) > 1:
                decisions.append(decision("candidate" if rule == "name-is-candidate-only" else "keep-separate", rule,
                                          "Name similarity or shared upstream family does not equate release variants or build usages. Unknown versions stay isolated; different legitimate releases coexist.",
                                          [o.id for o in members], [o.reference for o in members],
                                          component_ids=sorted(release_ids), versions=sorted({identity[o.id]["version"] for o in members if identity[o.id]["version"]})))
    # A component's declared file hash can support an artifact association, but
    # cannot transfer software ownership/version to all equal-byte artifacts.
    # The association has its own explanation and never becomes a merge edge.
    hash_index = defaultdict(list)
    path_index = defaultdict(list)
    for o in occurrences:
        if o.domain in {"artifact", "archive-member"} and o.sha256:
            hash_index[o.sha256].append(o)
        if o.domain == "artifact" and o.path:
            raw_path = o.path.get("raw_path")
            if raw_path:
                path_index[(o.project, o.environment_id, o.build_context_id, raw_path)].append(o)
    for o in occurrences:
        if o.id not in identity:
            continue
        for claim in _claims(o, "cdx:hashes"):
            if not isinstance(claim.value, (tuple, list)):
                continue
            for h in claim.value:
                if not hasattr(h, "get") or h.get("alg") != "SHA-256" or not isinstance(h.get("content"), str):
                    continue
                matched = hash_index.get(h["content"].lower(), [])
                if matched:
                    decisions.append(decision("candidate", "declared-hash-artifact-association",
                                              "The source declaration names bytes found in artifact observations. A package hash may describe one file; equality does not prove upstream ownership, version or shipment of the other files.",
                                              [o.id, *(a.id for a in matched)], [claim.reference, *(a.reference for a in matched)],
                                              sha256=h["content"].lower(), software_component_id=assignments[o.id],
                                              artifact_components=sorted({assignments[a.id] for a in matched}), factual_promotion=False))
    for location, members in sorted(path_index.items(), key=lambda p: canonical_bytes(p[0])):
        if len(members) > 1:
            hashes = {o.sha256 for o in members if o.sha256}
            decisions.append(decision("candidate" if len(hashes) <= 1 else "keep-separate", "scoped-artifact-location",
                                      "Exact source paths are compared only within one project, environment and independent build context. Different hashes remain distinct artifact contents; location alone supplies no software origin.",
                                      [o.id for o in members], [o.reference for o in members], source_path=location,
                                      sha256=sorted(hashes)))
    event_usages, extra_unresolved = classify_events(events, source_by_id, assignments, decision)
    usages.extend(event_usages)
    unresolved.extend(extra_unresolved)
    decisions.extend(extra_unresolved)
    # Every unresolved record is also an explainable decision, without duplicates.
    decisions = {d.id: d for d in (*decisions, *unresolved)}
    stats = {"source_occurrences": len(occurrences), "software_occurrences": sum(o.domain in software_domains for o in occurrences),
             "artifact_occurrences": sum(o.domain == "artifact" for o in occurrences),
             "archive_member_occurrences": sum(o.domain == "archive-member" for o in occurrences),
             "compilation_units": sum(o.domain == "compilation-unit" for o in occurrences),
             "resolved_components": len(components), "upstream_identities": len(upstreams),
             "coordinate_identities": len(identities),
             "distro_package_identities": sum(i["identity_kind"] == "distro-package-coordinate" for i in identities.values()),
             "component_domains": dict(sorted(Counter(c.domain for c in components).items())),
             "input_roles": dict(sorted(Counter(o.role for o in occurrences).items())),
             "merge_groups": sum(d.outcome == "merge" for d in decisions.values()),
             "merged_occurrences": sum(len(d.subjects) - 1 for d in decisions.values() if d.outcome == "merge"),
             "software_merged_occurrences": sum(len(c.occurrence_ids) - 1 for c in components if c.domain in software_domains),
             "merge_rules": dict(sorted(Counter(d.rule for d in decisions.values() if d.outcome == "merge").items())),
             "conflicts": len(conflicts), "unresolved_records": len({d.id for d in unresolved}),
             "unknown_software_versions": sum(i["version"] is None for i in identity.values()),
             "invalid_coordinate_occurrences": sum(bool(i["errors"]) for i in identity.values()),
             "low_confidence_identity_occurrences": sum(i["low_confidence"] for i in identity.values()),
             "version_claim_kinds": dict(sorted(Counter(v["kind"] for i in identity.values() for v in i["version_claims"]).items())),
             "unresolved_software_occurrences": len({s for d in unresolved if d.rule == "software-identity-or-release-unresolved" for s in d.subjects}),
             "unattributed_artifact_occurrences": sum(o.domain in {"artifact", "archive-member"} for o in occurrences),
             "unresolved_dynamic_requirements": sum(u.category == "dynamic-requirement" for u in usages),
             "unresolved_observer_paths": sum(u.category in {"potential-build-input", "observed-tool-path"} and u.component_id is None for u in usages),
             "decisions": len(decisions), "usages": len(usages), "usage_categories": dict(sorted(Counter(u.category for u in usages).items())),
             "source_diagnostics": sum(e["kind"] == "source-diagnostic" for e in events),
             "unsupported_source_diagnostics": sum(e["kind"] == "source-diagnostic" and e["value"]["status"] == "unsupported" for e in events),
             "source_dependency_edges": sum(e["kind"] == "source-relationship" and e["value"]["kind"] in {"cdx:dependsOn", "cdx:provides"} for e in events)}
    return {"components": sorted(components, key=lambda c: c.id), "identities": [identities[k] for k in sorted(identities)], "upstreams": [upstreams[k] for k in sorted(upstreams)],
            "decisions": [decisions[k] for k in sorted(decisions)], "conflicts": sorted(conflicts, key=lambda d: d.id),
            "unresolved": sorted({d.id: d for d in unresolved}.values(), key=lambda d: d.id),
            "usages": sorted(usages, key=lambda u: u.id), "assignments": assignments, "counts": stats}


def classify_events(events, occurrences, assignments, decision):
    usages, unresolved = [], []
    # A sealed source map's RESOLVED binding is distinct from an arbitrary string.
    bindings = {e["occurrence_id"]: e for e in events if e["kind"] == "link:map-output-binding"}
    default_occurrence = object()
    def usage(e, category, details, occurrence=default_occurrence, status=None, ordinal=None):
        occurrence = e.get("occurrence_id") if occurrence is default_occurrence else occurrence
        if occurrence not in occurrences and occurrence is not None:
            details = {**details, "unresolved_source_occurrence": occurrence}
            occurrence = None
        details = {**details, "source_status": e["reference"].get("source_status", "partial")}
        usages.append(Usage(identifier("usage-event", e["kind"], e["reference"], category, ordinal), occurrence,
                            assignments.get(occurrence), e["project"], e.get("build_context_id"), e.get("environment_id", "unverified"),
                            category, status or e.get("status", "unverified"), e["reference"], details))
    for e in events:
        kind, value = e["kind"], e.get("value")
        if kind == "dynamic-requirement":
            usage(e, "dynamic-requirement", {"rule": "needed-is-requirement", "explanation": "DT_NEEDED observes a runtime requirement of the referring ELF, without locating or proving shipment of the library.",
                                             "requirement": value, "library_file": None, "library_version": None}, ordinal=value.get("ordinal"))
        elif kind in {"observer:opened-path", "observer:executed-path"}:
            usage(e, "potential-build-input" if kind.endswith("opened-path") else "observed-tool-path",
                  {"rule": "observer-path-only", "explanation": "The observed path list has no per-process cwd, successful-open result, content hash or final-target binding.", "path": value})
        elif kind in {"link:link-input", "link:archive-selected"}:
            rid = value.get("artifact_id")
            target = identifier("occurrence", e["project"], e["reference"].get("source_run_id"), rid) if rid else None
            usage(e, "link-input" if kind.endswith("link-input") else "archive-extracted",
                  {"rule": "link-phases-remain-distinct", "explanation": "Presentation to the linker and archive extraction do not prove retained code or inclusion in a delivered product.", "record": value}, target)
        elif kind == "link:input-sections":
            binding = bindings.get(e.get("occurrence_id"))
            bound = bool(binding and binding.get("status") == "resolved" and binding["value"].get("status") == "verified-capture")
            for index, row in enumerate(value.get("entries", [])):
                data = row.get("data", {})
                rid = row.get("artifact_id") or data.get("artifact_id")
                target = identifier("occurrence", e["project"], e["reference"].get("source_run_id"), rid) if rid else None
                disposition = data.get("disposition", "unverified")
                # Stage 4 does not yet expose ELF allocation/type flags. Debug,
                # NOBITS, ambiguous members and unbound maps cannot pass this gate.
                flags = data.get("allocation_flags")
                alloc = isinstance(flags, (list, tuple)) and "SHF_ALLOC" in flags
                bytes_retained = bound and alloc and data.get("section_type") == "PROGBITS" and disposition == "retained" and data.get("size", 0) > 0 and bool(target in occurrences)
                category = "static-contribution" if bytes_retained else "map-section-" + disposition
                usage(e, category, {"rule": "retention-requires-bound-allocated-bytes", "explanation": "Map section disposition is preserved separately. Static bytes require a verified map/output binding, unambiguous object, ALLOC flag and nonempty PROGBITS; software origin and shipment remain separate.",
                                    "record": row, "map_output_bound": bound, "allocated_bytes_confirmed": bytes_retained,
                                    "software_origin_confirmed": False}, target, "observed" if bytes_retained else "declared", index)
        elif kind == "source-relationship":
            usage(e, "declared-dependency" if value["kind"] in {"cdx:dependsOn", "cdx:provides"} else "source-relationship",
                  {"rule": "preserve-source-edge", "explanation": "The original graph edge remains attached to its source occurrences; release projection does not rewrite it.",
                   "edge": value, "subject_component": assignments.get(value["subject"]), "object_component": assignments.get(value["object"])},
                  value["subject"])
        elif kind == "supplement-error":
            unresolved.append(decision("unresolved", "malformed-supplement-record", "The metadata record could not be normalized; its source bytes and locator remain captured.", [], [e["reference"]], error=value))
    return usages, unresolved
