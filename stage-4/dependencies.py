"""Dependency graph origin computation for Exposure Stage 3."""
from functools import lru_cache

from validation import version


@lru_cache(maxsize=65536)
def _ver(text, ecosystem):
    return version(text, ecosystem)


def origins(s, deployment_record):
    """Return {(ecosystem, package): sorted list of top-level package names} for a deployment.

    Edges follow declared release requirements between packages installed on the
    deployment (same ecosystem), regardless of whether the version range holds.
    """
    packages = deployment_record.get("packages", ())
    if not packages:
        return {}

    requirements = s.get("requirements") or {}
    installed = {}
    for item in packages:
        eco = item.get("ecosystem", "plain")
        pkg = item["package"]
        installed[(eco, pkg)] = item["version"]

    adj = {node: [] for node in installed}
    in_degree = {node: 0 for node in installed}

    for node, ver_text in installed.items():
        eco, pkg = node
        reqs = requirements.get((eco, pkg, _ver(ver_text, eco)))
        if not reqs:
            continue
        seen_targets = set()
        for req in reqs:
            target = (eco, req["package"])
            if target == node or target not in installed or target in seen_targets:
                continue
            seen_targets.add(target)
            adj[node].append(target)
            in_degree[target] += 1

    result = {node: [] for node in installed}
    top_level = sorted(
        (node for node, deg in in_degree.items() if deg == 0),
        key=lambda node: (node[0], node[1]),
    )

    for root in top_level:
        root_name = root[1]
        visited = {root}
        stack = [root]
        while stack:
            cur = stack.pop()
            result[cur].append(root_name)
            for nxt in adj[cur]:
                if nxt not in visited:
                    visited.add(nxt)
                    stack.append(nxt)

    return result
