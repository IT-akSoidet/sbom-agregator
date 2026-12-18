"""Conservative admission rules; a lifecycle label alone is insufficient."""
from collections import Counter

REASONS = {
    "reviewed-build-inventory": "Reviewed build inventory and matching sealed lifecycle declaration. Physical configuration is unverified.",
    "direct-build-inputs": "The context contains compilation prerequisites or build dependencies.",
    "unbound-inventory": "Source/snapshot declarations have no reviewed build attribution in this context.",
    "paths-only": "Observed path lists do not establish software identity or use.",
    "artifacts-only": "Artifact bytes or linker observations have no verified software attribution.",
    "ownership-only": "Package ownership does not establish a dependency of this build.",
    "empty-context": "No usable observations in this context.",
}


def classify(view, ctx, occurrences, usages):
    profile = view.profiles.get(ctx)
    if profile:
        producers = {o["reference"].get("source_origin", {}).get("reported_by")
                     for o in occurrences if o["role"] == "inventory"}
        if (ctx not in view.lifecycle or not profile.get("producer") or producers != {profile["producer"]}):
            raise ValueError("Reviewed inventory lacks matching producer and build lifecycle evidence")
        tool_ids = set(profile.get("build_tool_occurrence_ids", []))
        if tool_ids - {o["id"] for o in occurrences if o["role"] == "inventory"}:
            raise ValueError("Build tool attribution belongs to another context or is not inventory")
        if "root_occurrence_id" in profile and profile["root_occurrence_id"] not in {
                o["id"] for o in occurrences if o["role"] == "root"}:
            raise ValueError("Root attribution does not reference a local metadata root")
        return "reviewed-build-inventory"
    categories = Counter(u["category"] for u in usages)
    if categories.keys() & {"build-input", "build-dependency"}:
        return "direct-build-inputs"
    if categories.keys() & {"artifact-discovered", "link-input", "archive-membership"}:
        return "artifacts-only"
    if categories.keys() & {"potential-build-input", "observed-tool-path"}:
        return "paths-only"
    if "package-origin-claim" in categories:
        return "ownership-only"
    return "unbound-inventory" if occurrences else "empty-context"


def admission(o, u, component, context_rule, profile, blocked):
    if o["domain"] not in {"software", "header-package", "historical-package"}:
        return None, "non-software-" + o["domain"]
    if o["role"] in {"tool", "auxiliary"}:
        return None, "document-" + o["role"]
    if o["role"] == "root" and profile.get("root_occurrence_id") != o["id"]:
        return None, "unverified-project-root"
    if context_rule not in {"reviewed-build-inventory", "direct-build-inputs"}:
        return None, context_rule
    if not u or u["status"] in {"conflicting", "unverified"} or o["source_status"] not in {"partial", "ok"}:
        return None, "unverified-use"
    if o["id"] in blocked or component["conflict_ids"] or component["version_status"] == "conflicting":
        return None, "identifier-or-version-conflict"
    if not component["identity_id"] or not component["coordinate"] or component["domain"] == "file-declaration":
        return None, "insufficient-identity"
    if u["category"] == "build-dependency":
        return "build-time-dependency", None
    if context_rule == "reviewed-build-inventory" and u["category"] == "source-declared":
        if o["role"] == "root":
            return "project-root", None
        if o["role"] == "inventory":
            if o["id"] in profile.get("build_tool_occurrence_ids", []):
                return "build-tool", None
            scope = next((c["value"] for c in o["claims"] if c["predicate"] == "cdx:scope"), None)
            if scope == "excluded":
                return "non-runtime-build-inventory", None
            if scope in {"required", "optional"}:
                return "runtime-declaration", None
            return "build-inventory-declaration", None
    return None, "no-build-attribution"
