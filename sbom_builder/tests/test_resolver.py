"""Positive and adversarial identity/release/use boundary checks."""
import copy
import unittest
from dataclasses import replace

from sbom_builder.ledger import canonical_bytes
from sbom_builder.resolver.coordinates import parse_cpe, parse_purl, version_kind
from sbom_builder.resolver.engine import resolve
from sbom_builder.resolver.model import Claim, Occurrence, identifier
from sbom_builder.resolver.storage import validate


def occurrence(key, purl=None, version=None, *, name="widget", project="example", build="debug", env="target", domain="software", extra=(), status="declared", sha=None):
    ref = {"source": "fixture", "source_record_id": key, "ledger_line": 1, "input_sha256": "a" * 64}
    claims = []
    if purl is not None:
        claims.append(Claim("cdx:purl", purl, status, ref))
    if version is not None:
        claims.append(Claim("cdx:version", version, status, ref))
    claims.extend(Claim(k, v, status, ref) for k, v in extra)
    return Occurrence(key, name, domain, project, "fixture-run", key, build, env, ref, tuple(claims), sha256=sha)


class CoordinateTests(unittest.TestCase):
    def test_purl_profiles_and_percent_encoding(self):
        a = parse_purl("pkg:github/OWNER/Foo@v1?arch=x86_64&repository_url=https%3a%2f%2fx.test%2frepo#src/./cpp")
        b = parse_purl("pkg:github/owner/foo@v1?repository_url=https%3A%2F%2Fx.test%2Frepo&arch=x86_64#src/cpp")
        self.assertEqual(a.canonical, b.canonical)
        self.assertEqual(parse_purl("pkg:pypi/Foo_Bar@1").name, "foo-bar")
        self.assertNotEqual(parse_purl("pkg:maven/Org/Foo@1").canonical, parse_purl("pkg:maven/org/foo@1").canonical)

    def test_invalid_coordinates_and_unsafe_subpath(self):
        for value in ("foo", "pkg:x/", "pkg:generic/foo@", "pkg:deb/debian/foo?arch=a&arch=b", "pkg:x/foo#../secret", "pkg:x/a%2fb", "pkg:x/foo@1%XY", "pkg:x/foo?x="):
            with self.subTest(value=value), self.assertRaises((ValueError, UnicodeError)):
                parse_purl(value)

    def test_cpe_wildcards_are_not_release_coordinates(self):
        self.assertTrue(parse_cpe("cpe:2.3:a:vendor:widget:1:*:*:*:*:*:*:*")["exact"])
        self.assertFalse(parse_cpe("cpe:2.3:a:vendor:widget:*:*:*:*:*:*:*:*")["exact"])
        with self.assertRaises(ValueError):
            parse_cpe("cpe:/a:vendor:widget:1")

    def test_kinds_do_not_strip_distro_versions_or_invent_abi_release(self):
        self.assertEqual(version_kind("1:2.3-4.debian5", "deb"), "distro-binary")
        self.assertEqual(version_kind(">=1.2", "generic"), "constraint")
        self.assertEqual(version_kind("3", "generic", [{"name": "abi", "value": "3"}]), "abi-api")


class ResolutionTests(unittest.TestCase):
    def test_positive_typed_coordinate_merge_preserves_separate_uses(self):
        a = occurrence("a", "pkg:github/ORG/Widget@1", "1", project="one", build="release")
        b = occurrence("b", "pkg:github/org/widget@1", "1", project="two", build="debug", env="other")
        result = resolve([a, b])
        self.assertEqual(len(result["components"]), 1)
        self.assertEqual(len(result["upstreams"]), 1)
        self.assertEqual(len(result["usages"]), 2)
        self.assertEqual({u.build_context_id for u in result["usages"]}, {"debug", "release"})
        self.assertEqual(result["components"][0].version_status, "declared")
        self.assertTrue(all(u.shipped == "unknown" for u in result["usages"]))

    def test_unknown_version_never_bridges_two_releases(self):
        rows = [occurrence("a", "pkg:github/org/widget@1", "1"), occurrence("b", "pkg:github/org/widget"),
                occurrence("c", "pkg:github/org/widget@2", "2")]
        result = resolve(rows)
        self.assertEqual(len(result["components"]), 3)
        self.assertEqual({c.version for c in result["components"]}, {"1", "2", None})
        self.assertEqual(result["counts"]["conflicts"], 0)
        self.assertEqual(len(result["upstreams"]), 1)
        known_ids = {c.version: c.id for c in resolve([rows[0], rows[2]])["components"]}
        self.assertEqual(known_ids, {c.version: c.id for c in result["components"] if c.version})

    def test_same_name_version_and_unqualified_generic_purl_do_not_merge(self):
        for purl in (None, "pkg:generic/widget@1"):
            result = resolve([occurrence("a", purl, "1"), occurrence("b", purl, "1")])
            self.assertEqual(len(result["components"]), 2)
            self.assertEqual(result["counts"]["software_merged_occurrences"], 0)

    def test_same_name_different_namespace_and_qualifier_stay_separate(self):
        rows = [occurrence("a", "pkg:deb/debian/widget@1?arch=amd64", "1"),
                occurrence("b", "pkg:deb/debian/widget@1?arch=arm64", "1"),
                occurrence("c", "pkg:deb/ubuntu/widget@1?arch=amd64", "1")]
        self.assertEqual(len(resolve(rows)["components"]), 3)

    def test_same_purl_different_repository_subpath_and_type_stay_separate(self):
        purls = ["pkg:generic/org/widget@1?repository_url=https%3A%2F%2Fa", "pkg:generic/org/widget@1?repository_url=https%3A%2F%2Fb",
                 "pkg:github/org/widget@1#one", "pkg:github/org/widget@1#two", "pkg:maven/org/widget@1"]
        self.assertEqual(len(resolve([occurrence(str(i), p, "1") for i, p in enumerate(purls)])["components"]), len(purls))

    def test_conflicting_versions_on_one_instance_do_not_choose_majority(self):
        row = occurrence("a", "pkg:github/org/widget@2", "1", extra=[("version:git-reference", "1")])
        result = resolve([row, occurrence("b", "pkg:github/org/widget@1", "1")])
        self.assertEqual(result["counts"]["conflicts"], 1)
        conflicted = next(c for c in result["components"] if "a" in c.occurrence_ids)
        self.assertIsNone(conflicted.version)
        self.assertEqual(conflicted.version_status, "conflicting")
        values = {v["value"] for d in result["conflicts"] for v in d.details["version_claims"]}
        self.assertEqual(values, {"1", "2"})

    def test_constraint_api_abi_are_not_installed_release(self):
        rows = [occurrence("a", "pkg:generic/org/widget@1.2", "1.2", extra=[("cdx:properties", [{"name": "cdx:build:versionSpecifiers", "value": ">="}])]),
                occurrence("b", None, "3", extra=[("cdx:properties", [{"name": "abi", "value": "3"}])])]
        self.assertTrue(all(c.version is None for c in resolve(rows)["components"]))
        cpe_constraint = occurrence("c", version="1.2", extra=[("cdx:cpe", "cpe:2.3:a:vendor:widget:1.2:*:*:*:*:*:*:*"),
                                                               ("cdx:properties", [{"name": "cdx:build:versionSpecifiers", "value": ">="}])])
        self.assertIsNone(resolve([cpe_constraint])["components"][0].version)

    def test_cpe_exact_merge_and_false_merge_vendor_guard(self):
        cpe = "cpe:2.3:a:vendor:widget:1:*:*:*:*:*:*:*"
        other = "cpe:2.3:a:other:widget:1:*:*:*:*:*:*:*"
        good = resolve([occurrence("a", extra=[("cdx:cpe", cpe)]), occurrence("b", extra=[("cdx:cpe", cpe)])])
        self.assertEqual(len(good["components"]), 1)
        p = "pkg:github/org/widget@1"
        bad = resolve([occurrence("a", p, "1", extra=[("cdx:cpe", cpe)]), occurrence("b", p, "1"),
                       occurrence("c", p, "1", extra=[("cdx:cpe", other)])])
        self.assertEqual(len(bad["components"]), 3)
        self.assertEqual(len({c.id for c in bad["components"]}), 3)

    def test_unverified_and_zero_confidence_never_become_confirmed(self):
        p = "pkg:github/org/widget@1"
        a = occurrence("a", p, "1", status="unverified")
        b = occurrence("b", p, "1", extra=[("cdx:evidence", {"identity": [{"field": "purl", "confidence": 0}]})])
        result = resolve([a, b, occurrence("c", p, "1")])
        self.assertEqual(len(result["components"]), 3)
        self.assertTrue(all(c.version_status in {"declared", "unverified"} for c in result["components"]))

    def test_equal_hash_only_equates_bytes_not_software_provenance(self):
        rows = [occurrence("a", domain="artifact", sha="f" * 64, build="one"),
                occurrence("b", domain="archive-member", sha="f" * 64, build="two"),
                occurrence("c", "pkg:github/org/widget@1", "1", sha="f" * 64)]
        result = resolve(rows)
        self.assertEqual(len(result["components"]), 2)
        content = next(c for c in result["components"] if c.domain == "artifact-content")
        self.assertIsNone(content.upstream_id)
        self.assertIsNone(content.version)
        self.assertEqual(set(content.occurrence_ids), {"a", "b"})

    def test_duplicate_archive_member_names_are_not_identity(self):
        result = resolve([occurrence("a", name="same.o", domain="archive-member", sha="a" * 64),
                          occurrence("b", name="same.o", domain="archive-member", sha="b" * 64)])
        self.assertEqual(len(result["components"]), 2)

    def test_sbom_file_hash_can_associate_bytes_without_assigning_owner_or_merging(self):
        sw = occurrence("software", "pkg:github/org/widget@1", "1", extra=[("cdx:hashes", [{"alg": "SHA-256", "content": "d" * 64}])])
        binary = occurrence("binary", domain="artifact", sha="d" * 64)
        result = resolve([sw, binary])
        self.assertEqual(len(result["components"]), 2)
        association = next(d for d in result["decisions"] if d.rule == "declared-hash-artifact-association")
        self.assertEqual(association.outcome, "candidate")
        artifact = next(c for c in result["components"] if c.domain == "artifact-content")
        self.assertIsNone(artifact.upstream_id)
        self.assertIsNone(artifact.version)

    def test_same_path_different_bytes_stay_separate_in_one_context(self):
        path = {"raw_path": "/old/build/libsame.so", "environment_id": "target"}
        rows = [replace(occurrence("a", domain="artifact", sha="a" * 64), path=path),
                replace(occurrence("b", domain="artifact", sha="b" * 64), path=path)]
        result = resolve(rows)
        self.assertEqual(len(result["components"]), 2)
        d = next(d for d in result["decisions"] if d.rule == "scoped-artifact-location")
        self.assertEqual(d.outcome, "keep-separate")

    def test_projection_validation_rejects_bad_ids_or_cross_build_reference(self):
        from sbom_builder.resolver.validation import validate_resolution
        o = occurrence("a", "pkg:github/org/widget@1", "1")
        result = resolve([o])
        self.assertEqual(validate_resolution(result, [o], build_contexts={"debug"})["occurrences"], 1)
        with self.assertRaises(ValueError):
            validate_resolution(result, [o], build_contexts={"different"})
        changed = dict(result, components=[replace(result["components"][0], upstream_id="missing")])
        with self.assertRaises(ValueError):
            validate_resolution(changed, [o])

    def test_an_unknown_map_section_target_does_not_become_a_map_artifact_contribution(self):
        artifact = occurrence("map", domain="artifact")
        event = {"kind": "link:input-sections", "occurrence_id": "map", "project": "example", "build_context_id": "debug",
                 "environment_id": "target", "reference": {"source": "fixture", "source_run_id": "source"}, "status": "observed",
                 "value": {"entries": [{"data": {"disposition": "retained", "size": 1, "section": ".text", "ambiguity_candidates": ["one", "two"]}}]}}
        result = resolve([artifact], [event])
        section = next(u for u in result["usages"] if u.category == "map-section-retained")
        self.assertIsNone(section.occurrence_id)
        self.assertIsNone(section.component_id)

    def test_package_binary_source_and_upstream_versions_are_independent(self):
        a = occurrence("a", "pkg:deb/debian/widget@1%3A2.0-4.debian5", "1:2.0-4.debian5", extra=[("version:distro-source", "2.0-3")])
        b = occurrence("b", "pkg:github/org/widget@2.0", "2.0")
        result = resolve([a, b])
        self.assertEqual(result["counts"]["conflicts"], 0)
        self.assertEqual({c.version for c in result["components"]}, {"1:2.0-4.debian5", "2.0"})
        package = next(c for c in result["components"] if c.version_kind == "distro-binary")
        self.assertIsNotNone(package.identity_id)
        self.assertIsNone(package.upstream_id)
        self.assertEqual(len(result["upstreams"]), 1)
        self.assertEqual(len(result["identities"]), 2)

    def test_literal_unknown_and_inherited_build_version_are_not_upstream_releases(self):
        rows = [occurrence("a", version="unknown"), occurrence("b", extra=[("version:build-context", "25.1")]),
                occurrence("c", "pkg:github/org/widget@unknown", "unknown")]
        result = resolve(rows)
        actual = {c.occurrence_ids[0]: c for c in result["components"]}
        self.assertIsNone(actual["a"].version)
        self.assertIsNone(actual["b"].version)
        self.assertIsNone(actual["c"].version)
        self.assertIsNone(actual["c"].version_kind)

    def test_placeholders_cannot_form_releases_even_on_typed_claims(self):
        for value in ("unknown", "UNKNOWN", "latest", "null", "NOASSERTION"):
            with self.subTest(value=value):
                rows = [occurrence(key, "pkg:deb/ubuntu/g%2B%2B@" + value, value,
                                   extra=[("version:distro-binary", value)]) for key in ("a", "b")]
                result = resolve(rows)
                self.assertEqual(len(result["components"]), 2)
                self.assertTrue(all(c.version is None for c in result["components"]))
                self.assertEqual(version_kind(value, "deb"), "unknown")
                self.assertEqual(len(resolve(rows, policy="component-resolution-1")["components"]), 1)
        with self.assertRaises(ValueError):
            resolve([], policy="unknown-policy")

    def test_file_declaration_is_not_the_software_package_named_by_its_purl(self):
        purl = "pkg:github/org/widget@1"
        rows = [occurrence("a", purl, "1", extra=[("cdx:type", "file")]),
                occurrence("b", purl, "1", extra=[("cdx:type", "library")])]
        result = resolve(rows)
        self.assertEqual(len(result["components"]), 2)
        file = next(c for c in result["components"] if "a" in c.occurrence_ids)
        self.assertEqual(file.domain, "file-declaration")
        self.assertIsNone(file.upstream_id)

    def test_malformed_optional_identity_evidence_does_not_destroy_raw_claims(self):
        row = occurrence("a", "pkg:github/org/widget@1", "1", extra=[("cdx:evidence", {"identity": {"unexpected": True}})])
        result = resolve([row])
        self.assertEqual(result["counts"]["source_occurrences"], 1)
        self.assertTrue(any(d.rule == "invalid-or-unsupported-coordinate" for d in result["unresolved"]))

    def test_environment_scopes_historical_package_identity(self):
        value = {"package_owner": "libwidget:amd64", "package_architecture": "amd64"}
        rows = [occurrence("a", domain="historical-package", env="debian", extra=[("package:historical-ownership", value), ("version:distro-binary", "1")]),
                occurrence("b", domain="historical-package", env="ubuntu", extra=[("package:historical-ownership", value), ("version:distro-binary", "1")])]
        self.assertEqual(len(resolve(rows)["components"]), 2)

    def test_cpe_product_version_is_not_a_distro_revision_or_git_tag(self):
        cpe = "cpe:2.3:a:vendor:widget:2.0:*:*:*:*:*:*:*"
        rows = [occurrence("package", "pkg:deb/debian/widget@1%3A2.0-4.debian5", "1:2.0-4.debian5", extra=[("cdx:cpe", cpe)]),
                occurrence("repository", "pkg:github/org/widget@v2.0", "v2.0", extra=[("cdx:cpe", cpe)])]
        result = resolve(rows)
        self.assertEqual(result["counts"]["conflicts"], 0)
        self.assertEqual({c.version for c in result["components"]}, {"1:2.0-4.debian5", "v2.0"})
        self.assertTrue(any(v["kind"] == "cpe-product" and v["value"] == "2.0" for d in result["decisions"] for v in d.details.get("version_claims", [])))

    def test_model_roundtrip_schema_deep_immutability_and_explanations(self):
        o = occurrence("a", "pkg:github/org/widget@1", "1")
        self.assertEqual(Occurrence.from_dict(o.to_dict()), o)
        with self.assertRaises(TypeError):
            o.reference["source"] = "changed"
        result = resolve([o])
        for key, kind in [("components", "ResolvedComponent"), ("decisions", "Decision"), ("usages", "Usage")]:
            for value in result[key]:
                validate(value, kind)
        for d in result["decisions"]:
            self.assertTrue(d.explanation and d.rule and d.references)
        bad = result["components"][0].to_dict()
        bad["product_presence"] = "confirmed"
        with self.assertRaises(ValueError):
            validate(bad, "ResolvedComponent")

    def test_deterministic_order_and_duplicate_occurrence_rejection(self):
        rows = [occurrence("a", "pkg:github/org/widget@1", "1"), occurrence("b", "pkg:github/org/widget@1", "1")]
        def encoded(result):
            return canonical_bytes({k: [v.to_dict() if hasattr(v, "to_dict") else v for v in result[k]] for k in ("components", "upstreams", "decisions", "usages")})
        self.assertEqual(encoded(resolve(rows)), encoded(resolve(reversed(rows))))
        with self.assertRaises(ValueError):
            resolve([rows[0], rows[0]])

    def test_needed_is_requirement_not_library_presence_or_version(self):
        a = occurrence("a", domain="artifact", sha="c" * 64)
        event = {"kind": "dynamic-requirement", "occurrence_id": "a", "project": "example", "build_context_id": "debug",
                 "environment_id": "target", "reference": a.reference, "status": "observed", "value": {"name": "libfoo.so.3", "ordinal": 0}}
        result = resolve([a], [event])
        needed = next(u for u in result["usages"] if u.category == "dynamic-requirement")
        self.assertEqual(needed.shipped, "unknown")
        self.assertIsNone(needed.details["library_file"])
        self.assertIsNone(needed.details["library_version"])
        self.assertEqual(len(result["components"]), 1)

    def test_link_input_extraction_gc_debug_and_binding_are_separate(self):
        member_id = identifier("occurrence", "example", "source", "member")
        obj = replace(occurrence(member_id, domain="artifact"), source_run_id="source", source_record_id="member")
        base = {"project": "example", "build_context_id": "debug", "environment_id": "target", "occurrence_id": "map",
                "status": "observed", "reference": {"source": "fixture", "source_run_id": "source"}}
        events = [{**base, "kind": "link:link-input", "value": {"artifact_id": "member"}},
                  {**base, "kind": "link:archive-selected", "value": {"artifact_id": "member"}},
                  {**base, "kind": "link:map-output-binding", "status": "resolved", "value": {"status": "verified-capture"}},
                  {**base, "kind": "link:input-sections", "value": {"entries": [
                      {"artifact_id": "member", "data": {"section": ".text.dead", "disposition": "discarded", "size": 50}},
                      {"artifact_id": "member", "data": {"section": ".debug_info", "disposition": "retained", "size": 20, "allocation_flags": "unknown"}},
                      {"artifact_id": "member", "data": {"section": ".bss", "disposition": "retained", "size": 40, "allocation_flags": ["SHF_ALLOC"], "section_type": "NOBITS"}}]}}]
        result = resolve([obj], events)
        categories = {u.category for u in result["usages"]}
        self.assertTrue({"link-input", "archive-extracted", "map-section-retained", "map-section-discarded"}.issubset(categories))
        self.assertNotIn("static-contribution", categories)
        changed = copy.deepcopy(events)
        changed[-1]["value"]["entries"].append({"artifact_id": "member", "data": {"section": ".text", "disposition": "retained", "size": 10,
                                                                                "allocation_flags": ["SHF_ALLOC"], "section_type": "PROGBITS"}})
        self.assertIn("static-contribution", {u.category for u in resolve([obj], changed)["usages"]})
        changed[-2]["status"] = "unverified"
        self.assertNotIn("static-contribution", {u.category for u in resolve([obj], changed)["usages"]})


class DebianEpochTests(unittest.TestCase):
    def test_epoch_qualifier_and_full_version_merge_only_with_matching_arch(self):
        a = occurrence("a", "pkg:deb/debian/demo@2.3-4?arch=amd64&epoch=1", "1:2.3-4")
        b = occurrence("b", "pkg:deb/debian/demo@1%3A2.3-4?arch=amd64")
        c = occurrence("c", "pkg:deb/debian/demo@2.3-4?arch=arm64&epoch=1")
        result = resolve([a, b, c])
        self.assertEqual([v.version for v in result["components"]], ["1:2.3-4"] * 2)
        self.assertEqual(len(result["conflicts"]), 0)
        self.assertEqual(len(resolve([a], policy="component-resolution-2")["conflicts"]), 1)

    def test_epoch_zero_and_real_disagreements(self):
        path = "pkg:deb/debian/demo@"
        rows = [occurrence("a", path+"0:2.3-4", "2.3-4"),
                occurrence("b", path+"2.3-4?epoch=0", "0:2.3-4")]
        self.assertEqual(len(resolve(rows)["components"]), 1)
        for version in ("2:2.3-4", "1:2.3-5", "2.3-4"):
            row = occurrence("c", path+"2.3-4?epoch=1", version)
            self.assertEqual(resolve([row])["components"][0].version_status, "conflicting")
        for value in ("1:2.3-4?epoch=2", "2.3-4?epoch=bad", "unknown?epoch=1"):
            self.assertIsNone(resolve([occurrence("d", path+value)])["components"][0].version)


if __name__ == "__main__":
    unittest.main()
