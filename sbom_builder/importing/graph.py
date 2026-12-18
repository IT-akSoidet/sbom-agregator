"""Source graph checks without package normalization or guessed references."""
from __future__ import annotations


def analyze_graph(definitions: dict, declarations, root_ref, inventory_refs: set) -> dict:
    edges, provides, rows, duplicate_rows = set(), set(), set(), set()
    malformed, edge_occurrences = [], 0
    referenced = set()
    for i, declaration in enumerate(declarations):
        if not isinstance(declaration, dict) or not isinstance(declaration.get("ref"), str):
            malformed.append(i)
            continue
        source = declaration["ref"]
        if source in rows:
            duplicate_rows.add(source)
        rows.add(source)
        referenced.add(source)
        for field, selected in (("dependsOn", edges), ("provides", provides)):
            targets = declaration.get(field, [])
            if not isinstance(targets, list):
                continue
            for target in targets:
                if isinstance(target, str):
                    edge_occurrences += 1
                    selected.add((source, target))
                    referenced.add(target)
    external = {r for r in referenced if r.startswith("urn:cdx:") and r not in definitions}
    dangling = sorted(referenced - definitions.keys() - external)
    ambiguous = sorted(r for r in referenced if len(definitions.get(r, ())) > 1)
    adjacency = {}
    for a, b in edges:
        adjacency.setdefault(a, set()).add(b)
    reachable, todo = set(), [root_ref] if isinstance(root_ref, str) else []
    while todo:
        ref = todo.pop()
        if ref not in reachable:
            reachable.add(ref)
            todo.extend(adjacency.get(ref, ()) - reachable if ref in adjacency else ())
    # Iterative Kosaraju: cycles are source graph observations, not resolver errors.
    nodes = set().union(*(set(edge) for edge in edges)) if edges else set()
    order, seen = [], set()
    for node in sorted(nodes):
        stack = [(node, False)]
        while stack:
            node, closing = stack.pop()
            if closing:
                order.append(node)
            elif node not in seen:
                seen.add(node)
                stack.append((node, True))
                stack.extend((n, False) for n in sorted(adjacency.get(node, ()), reverse=True) if n not in seen)
    reverse = {}
    for a, b in edges:
        reverse.setdefault(b, set()).add(a)
    groups, seen = [], set()
    for node in reversed(order):
        if node in seen:
            continue
        group, stack = set(), [node]
        while stack:
            current = stack.pop()
            if current not in seen:
                group.add(current)
                seen.add(current)
                stack.extend(reverse.get(current, ()) - seen if current in reverse else ())
        if len(group) > 1 or (node, node) in edges:
            groups.append(sorted(group))
    return {"unique_dependsOn_edges": len(edges), "unique_provides_edges": len(provides),
            "edge_occurrences": edge_occurrences, "dependency_rows": len(declarations),
            "dangling_refs": dangling, "ambiguous_refs": ambiguous,
            "external_refs": sorted(external), "duplicate_dependency_refs": sorted(duplicate_rows),
            "malformed_declarations": malformed, "cycles": sorted(groups),
            "reachable_inventory_refs": sorted(inventory_refs & reachable),
            "unreachable_inventory_refs": sorted(inventory_refs - reachable)}
