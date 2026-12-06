def build_tree(deps: list[dict]) -> list[dict]:
    """Nested tree for the UI. A package shown once is not expanded again ('ref': True),
    which keeps the output linear in size, like `npm ls`."""
    by_purl = {d["purl"]: d for d in deps}
    expanded: set[str] = set()

    def node(purl: str) -> dict:
        d = by_purl[purl]
        n = {"purl": purl, "name": d["name"], "version": d["version"],
             "depth": d["depth"], "is_dev": d["is_dev"], "children": []}
        if purl in expanded:
            n["ref"] = bool(d["children"])
            return n
        expanded.add(purl)
        n["children"] = [node(c) for c in sorted(d["children"]) if c in by_purl]
        return n

    roots = sorted((p for p, d in by_purl.items() if d["depth"] == 1), key=lambda p: by_purl[p]["name"])
    return [node(r) for r in roots]
