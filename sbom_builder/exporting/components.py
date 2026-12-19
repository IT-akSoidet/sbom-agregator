"""Map only the local claims of a release. Never borrow attributes across contexts."""
import re
from ..resolver.coordinates import SENTINELS, normalize_deb, parse_purl, parse_cpe
from ..resolver.engine import NON_RELEASE_KINDS
from .reader import digest

SOFTWARE_TYPES = {"library", "application", "framework", "container", "platform",
                  "operating-system", "device-driver", "firmware"}


def properties(**values):
    return [{"name": "sbom_builder:" + name, "value": str(value)}
            for name, value in sorted(values.items()) if value is not None]


def checked_purl(text):
    p = parse_purl(text)
    if (not p.merge_eligible or re.search(r'[\s<>"]', text) or text.count("@") > 1
            or text.endswith("#") or any(c in p.name for c in ("\x00", "\\"))
            or (p.type in {"pypi", "cargo", "nuget"} and p.namespace)
            or (p.type in {"github", "deb"} and len(p.namespace) != 1)
            or (p.type == "npm" and p.namespace and (len(p.namespace) != 1 or not p.namespace[0].startswith("@")))
            or (p.type == "deb" and not re.fullmatch(r"[a-z0-9][a-z0-9+.\-]+", p.name))
            or parse_purl(p.canonical).canonical != p.canonical):
        raise ValueError("Invalid or unsupported PURL profile")
    return p


def local_fields(o, release):
    claims = {c["predicate"]: c["value"] for c in o["claims"]}
    name = o["name"]
    if not name.strip() or name.startswith("<unnamed occurrence"):
        raise ValueError("missing-name")
    header = o["domain"] == "header-package" and "build:header-dependencies" in claims
    kind = "library" if header else claims.get("cdx:type")
    if not isinstance(kind, str) or kind not in SOFTWARE_TYPES:
        raise ValueError("missing-or-unsupported-software-type")
    fields = {"name": name, "type": kind}
    version = release["version"]
    if (version and version.strip().casefold() not in SENTINELS and release["version_kind"] not in NON_RELEASE_KINDS
            and release["version_status"] in {"declared", "observed", "resolved"}):
        fields["version"] = version
    coord = release["coordinate"]
    arch = None
    if coord["kind"] == "purl":
        try:
            p = checked_purl(claims.get("cdx:purl", claims.get("identity:purl")))
            # Legacy resolver snapshots retain the original coordinate.
            if p.canonical != coord["canonical"]:
                p = normalize_deb(p)
        except (ValueError, UnicodeError):
            raise ValueError("invalid-purl") from None
        if p.canonical != coord["canonical"]:
            raise ValueError("incompatible-purl")
        if p.version is None or p.version == fields.get("version"):
            fields["purl"] = p.canonical
        elif "version" in fields:
            raise ValueError("incompatible-purl")
        # Never construct a new versionless PURL by stripping a sentinel or constraint.
        arch = dict(p.qualifiers).get("arch")
    elif coord["kind"] in {"package-db", "historical-package-claim"}:
        arch = coord["fields"][-1]
    elif coord["kind"] != "cpe":
        raise ValueError("unsupported-coordinate")
    # An imported CPE is declared, even when syntactically exact.
    cpes = {c["value"] for c in o["claims"] if c["predicate"] in {"identity:cpe", "cdx:cpe"}
            and isinstance(c["value"], str) and c["status"] == "resolved"}
    if len(cpes) == 1:
        cpe = parse_cpe(next(iter(cpes)))
        if cpe["exact"] and cpe["version"] == fields.get("version"):
            fields["cpe"] = cpe["raw"]
    if coord["kind"] == "cpe" and fields.get("cpe") != coord["raw"]:
        raise ValueError("unconfirmed-cpe-only")
    # The importing analyzer's hash is not an artifact ownership assertion.
    if o["sha256"] and any(c["predicate"] == "artifact:verified-content" and c["status"] == "resolved"
                           and c["value"] == o["sha256"] for c in o["claims"]):
        fields["hashes"] = [{"alg": "SHA-256", "content": o["sha256"]}]
    if header:
        fields["scope"] = "excluded"  # the header prerequisite role is non-runtime
    elif "cdx:scope" in claims:
        if not isinstance(claims["cdx:scope"], str) or claims["cdx:scope"] not in {"required", "optional", "excluded"}:
            raise ValueError("invalid-scope")
        fields["scope"] = claims["cdx:scope"]
    return fields, arch


def component(view, ctx, release, members):
    fields, arch = local_fields(members[0][0], release)
    if any(local_fields(o, release) != (fields, arch) for o, _, _ in members[1:]):
        raise ValueError("inconsistent-local-fields")
    roles = sorted({role for _, _, role in members})
    if "project-root" in roles and len(roles) != 1:
        raise ValueError("ambiguous-root")
    ref = "sbom-builder:" + digest([view.project, ctx, release["id"]])
    family = view.data["identities"][release["identity_id"]]
    fields["bom-ref"] = ref
    fields["properties"] = properties(
        resolver_component_id=release["id"], identity_id=release["identity_id"],
        upstream_id=release["upstream_id"], identity_kind=family["identity_kind"],
        version_kind=release["version_kind"] if "version" in fields else None,
        version_status=release["version_status"] if "version" in fields else "unverified",
        architecture=arch, usage_category=",".join(roles), product_presence="unknown",
        runtime_status="not-established", provenance_id=ref, decision_id=release["decision_id"])
    return fields
