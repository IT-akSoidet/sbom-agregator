"""Non-merging evidence review for a single project."""
from collections import Counter
from .resolver.coordinates import parse_purl


def classify(event, libraries, matches):
    candidates = [n for n in libraries if n["name"] == event["name"]]
    if not candidates or len(matches) == 1:
        return
    versions = sorted({c["version"] for c in candidates if c.get("version")})
    if matches:
        category = "multiple-instances"
    elif not event.get("version"):
        category = "missing-observation-version"
    elif not versions:
        category = "missing-component-version"
    elif event["version"] not in versions:
        category = "version-mismatch"
    else:
        category = "coordinate-mismatch"
    event["review"] = dict(category=category, versions=versions,
                           instances=len(candidates))


def summarize(doc, observed):
    review = []
    for e in observed:
        if e.get("review"):
            review.append(dict(**e["review"], name=e["name"], scanner=e["analyzer"],
                               index=e["index"], version=e.get("version"), purl=e.get("purl")))
    counts = Counter()
    origins = []
    unique = set()
    for c in [doc["metadata"]["component"], *doc["components"]]:
        if c["type"] == "file":
            continue
        props = {p["name"].removeprefix("sbom_builder:"): p["value"]
                 for p in c.get("properties", [])}
        raw = c.get("purl")
        if raw:
            p = parse_purl(raw)
            tagged = (p.type == "github" and len(p.namespace) == 1
                      and p.version == "v" + str(c.get("version"))
                      and props.get("release") == f"https://github.com/{p.namespace[0]}/{p.name}/releases/tag/{p.version}")
            expected = props.get("deb_name", c["name"])
            if p.type == "github" and props.get("upstream_rule"):
                if "/".join((*p.namespace, p.name)) != props.get("repository"):
                    raise ValueError("Inconsistent reviewed repository")
                expected = props["repository"].split("/")[1]
            if (p.canonical != raw or p.name != expected
                    or (p.version != c.get("version") and not tagged)
                    or p.type not in ("deb", "generic", "github")
                    or (p.type == "deb" and (not p.namespace or not props.get("architecture")
                        or dict(p.qualifiers).get("arch") != props["architecture"]))):
                raise ValueError("Inconsistent project PURL: " + raw)
            unique.add(raw)
            counts[p.type] += 1
        else:
            counts["missing"] += 1
        if c["type"] != "library":
            continue
        if props.get("scope") == "derived":
            status = "derived"
        elif props.get("generator"):
            status = "generated"
        elif props.get("fork_base"):
            status = "fork"
        elif props.get("multiple_sources"):
            status = "multiple-sources"
        elif c.get("version"):
            continue
        elif props.get("source_revision"):
            status = "revision-hint" if props.get("revision_basis") == "directory-hint" else "revision"
        else:
            status = "unknown"
        origins.append(dict(name=c["name"], status=status, ref=c["bom-ref"],
                            revision=props.get("source_revision"),
                            generator=props.get("generator"), fork_base=props.get("fork_base"),
                            origin=props.get("origin")))
    return dict(coordinate_review=review, origin_review=origins,
                purl_summary=dict(counts, unique=len(unique)))
