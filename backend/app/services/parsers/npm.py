import json

from app.services.graph import finalize_graph
from app.services.models import Package, ParseError, ParseResult
from app.services.purl import make_purl

DEP_FIELDS = ("dependencies", "optionalDependencies", "peerDependencies")


def _flatten_v1(deps: dict, prefix: str = "node_modules") -> dict:
    """Convert the old nested lockfile (v1) into the flat path style used by v2/v3."""
    out = {}
    for name, info in deps.items():
        path = f"{prefix}/{name}"
        out[path] = {"version": info.get("version"), "dependencies": info.get("requires", {}),
                     "dev": info.get("dev", False)}
        if info.get("dependencies"):
            out.update(_flatten_v1(info["dependencies"], f"{path}/node_modules"))
    return out


def _resolve(entries: dict, from_path: str, dep: str) -> str | None:
    """Node resolution: look in <pkg>/node_modules first, then walk up parent folders."""
    path = from_path
    while True:
        candidate = f"{path}/node_modules/{dep}" if path else f"node_modules/{dep}"
        if candidate in entries:
            return candidate
        if not path:
            return None
        path = path[: path.rfind("node_modules/")].rstrip("/")


def parse_package_lock(content: bytes) -> ParseResult:
    try:
        data = json.loads(content)
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise ParseError(f"Invalid JSON: {e}")
    if not isinstance(data, dict):
        raise ParseError("package-lock.json must be a JSON object")

    notes = []
    if "packages" in data:                                   # lockfileVersion 2 / 3
        entries = data["packages"]
    elif "dependencies" in data:                             # lockfileVersion 1
        entries = _flatten_v1(data["dependencies"])
        required = {n for e in entries.values() for n in e["dependencies"]}
        top = [p[len("node_modules/"):] for p in entries if p.count("node_modules/") == 1]
        roots = [n for n in top if n not in required] or top
        entries[""] = {"dependencies": {n: "*" for n in roots}}
        notes.append("Lockfile v1 has no root manifest; direct dependencies were inferred.")
    else:
        raise ParseError("No 'packages' or 'dependencies' section found. Is this a package-lock.json?")

    pkgs: dict[str, Package] = {}
    path_to_purl: dict[str, str] = {}
    for path, info in entries.items():
        if not path or "node_modules/" not in path or info.get("link") or not info.get("version"):
            continue
        name = info.get("name") or path.rsplit("node_modules/", 1)[1]
        purl = make_purl("npm", name, info["version"])
        path_to_purl[path] = purl
        dev = bool(info.get("dev"))
        if purl in pkgs:
            pkgs[purl].is_dev = pkgs[purl].is_dev and dev
        else:
            pkgs[purl] = Package(name=name, version=info["version"], ecosystem="npm", purl=purl, is_dev=dev)

    for path, purl in path_to_purl.items():
        for f in DEP_FIELDS:
            for dep in (entries[path].get(f) or {}):
                target = _resolve(entries, path, dep)
                if target in path_to_purl:
                    pkgs[purl].children.add(path_to_purl[target])

    root = entries.get("", {})
    direct = set()
    for f in DEP_FIELDS + ("devDependencies",):
        for dep in (root.get(f) or {}):
            target = _resolve(entries, "", dep)
            if target in path_to_purl:
                direct.add(path_to_purl[target])
    if not direct:  # no root entry: fall back to top-level packages
        direct = {pu for p, pu in path_to_purl.items() if p.count("node_modules/") == 1}
        notes.append("No root manifest found; top-level packages treated as direct.")

    finalize_graph(pkgs, direct)
    return ParseResult(packages=pkgs, direct=direct, notes=notes)
