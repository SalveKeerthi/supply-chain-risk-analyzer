from collections import deque

from app.services.models import Package


def finalize_graph(pkgs: dict[str, Package], direct: set[str]) -> None:
    """Fill in parents, is_direct and depth (shortest distance from the project root)."""
    for p in pkgs.values():
        p.parents = set()
    for purl, p in pkgs.items():
        p.children = {c for c in p.children if c in pkgs and c != purl}
        for c in p.children:
            pkgs[c].parents.add(purl)

    queue = deque()
    for d in direct:
        pkgs[d].is_direct = True
        pkgs[d].depth = 1
        queue.append(d)
    while queue:                       # breadth-first search => minimum depth
        cur = queue.popleft()
        for c in pkgs[cur].children:
            if pkgs[c].depth == 0:
                pkgs[c].depth = pkgs[cur].depth + 1
                queue.append(c)

    for p in pkgs.values():            # not reachable from the root (extraneous packages)
        if p.depth == 0:
            p.depth = 1
