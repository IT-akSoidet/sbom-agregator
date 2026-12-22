import unittest

from sbom_builder.exporting.components import properties
from sbom_builder.project_profiles import index, project_graph, reachable


def fixture():
    root = {"type": "application", "name": "package", "bom-ref": "root"}
    graph = {"root": ["app", "link"], "app": ["start"], "start": ["a"],
             "link": [], "a": ["b", "start"], "b": ["x", "embedded", "other"],
             "x": ["pkg", "y"], "y": ["pkg", "z"], "z": ["next"],
             "pkg": [], "next": [], "embedded": [], "other": []}
    providers = {"pkg": ["x", "y"], "next": ["z"]}
    nodes = []
    deps = []
    for ref, targets in graph.items():
        row = dict(ref=ref, dependsOn=targets)
        if ref in providers:
            row["provides"] = providers[ref]
        deps.append(row)
        if ref == "root":
            continue
        kind = "file" if ref in ("a", "b", "x", "y", "z", "link", "start") else "library"
        node = {"type": kind, "name": ref, "bom-ref": ref}
        if ref == "link":
            node["properties"] = properties(kind="symlink", resolved="start")
        if ref == "app":
            node["properties"] = properties(scope="upstream-project")
        if ref in ("embedded", "other"):
            node["name"] = "same"
        nodes.append(node)
    return dict(bomFormat="CycloneDX", specVersion="1.6", version=1,
                metadata=dict(component=root, properties=[]), components=nodes,
                dependencies=deps, compositions=[dict(aggregate="incomplete",
                    assemblies=["root"], dependencies=list(graph))])


class ProfileTests(unittest.TestCase):
    def test_boundaries(self):
        doc, bindings, review = project_graph(fixture())
        nodes, graph = index(doc)
        self.assertEqual(graph["root"], {"app"})
        self.assertEqual(graph["app"], {"embedded", "other", "pkg"})
        self.assertEqual(graph["pkg"], {"next"})
        self.assertEqual(graph["next"], set())
        self.assertEqual(bindings["y"], {"pkg"})
        self.assertEqual(reachable(graph, "root"), nodes.keys() - {"root"})
        self.assertFalse(review)
        self.assertNotIn("version", nodes["other"])

    def test_ambiguous(self):
        doc = fixture()
        doc["dependencies"][-3]["provides"].append("x")
        compact, _, review = project_graph(doc)
        self.assertEqual(review[0]["candidates"], ["next", "pkg"])
        self.assertNotIn("pkg", index(compact)[1]["app"])

    def test_invalid_graph(self):
        for key in ("assemblies", "dependencies"):
            doc = fixture()
            doc["compositions"][0][key].append("absent")
            with self.assertRaises(ValueError):
                project_graph(doc)
        doc = fixture()
        doc["components"].append(doc["components"][0])
        with self.assertRaises(ValueError):
            project_graph(doc)

    def test_conflicting_versions_and_forks(self):
        doc = fixture()
        variants = [n for n in doc["components"] if n["name"] == "same"]
        for n, version in zip(variants, ["1", "2"]):
            n.update(version=version, properties=properties(fork_base=version))
        compact, _, _ = project_graph(doc)
        self.assertEqual(variants, [n for n in compact["components"] if n["name"] == "same"])

    def test_link_without_target_and_broken_dependency(self):
        doc = fixture()
        link = next(n for n in doc["components"] if n["name"] == "link")
        link.update(properties=properties(kind="symlink", resolved="missing"))
        self.assertEqual(project_graph(doc)[2][0]["reason"], "unresolved-link")
        doc["dependencies"][0]["dependsOn"].append("missing")
        with self.assertRaises(ValueError):
            project_graph(doc)
