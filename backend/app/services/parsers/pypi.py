import re

from app.services.graph import finalize_graph
from app.services.models import Package, ParseError, ParseResult
from app.services.purl import make_purl, normalize_pypi_name

REQ_RE = re.compile(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(\[[^\]]*\])?\s*(.*)$")
PIN_RE = re.compile(r"^===?\s*([^\s,*]+)$")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")


def _join_continuations(text: str) -> list[str]:
    lines, buf = [], ""
    for raw in text.splitlines():
        if raw.rstrip().endswith("\\"):
            buf += raw.rstrip()[:-1] + " "
        else:
            lines.append(buf + raw)
            buf = ""
    if buf:
        lines.append(buf)
    return lines


def parse_requirements(content: bytes) -> ParseResult:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ParseError("File is not valid UTF-8 text")

    pkgs: dict[str, Package] = {}
    via: dict[str, set] = {}          # purl -> parent package names (from pip-compile '# via')
    from_root: set[str] = set()       # purls marked '# via -r requirements.in'
    current: str | None = None
    via_mode = False

    def add_via(purl: str, text: str):
        for item in text.split(","):
            item = re.sub(r"\s*\(.*\)$", "", item.strip())
            if not item:
                continue
            if item.startswith(("-r", "-c")):
                from_root.add(purl)
            elif NAME_RE.match(item):
                via.setdefault(purl, set()).add(normalize_pypi_name(item))

    for raw in _join_continuations(text):
        line = raw.strip()
        if not line:
            via_mode = False
            continue
        if line.startswith("#"):
            m = re.match(r"#\s*via\b\s*(.*)", line)
            if m and current:
                via_mode = True
                if m.group(1).strip():
                    add_via(current, m.group(1))
            elif via_mode and current:
                item = line.lstrip("#").strip()
                if NAME_RE.match(item) or item.startswith(("-r", "-c")):
                    add_via(current, item)
                else:
                    via_mode = False
            continue
        if line.startswith(("-", "git+", "http://", "https://", ".", "/")):
            continue                                         # options, URLs, local paths

        via_mode = False
        parts = re.split(r"\s+#\s*", line, maxsplit=1)
        code = parts[0]
        comment = parts[1] if len(parts) > 1 else ""
        code = re.sub(r"\s--hash=\S+", "", code).split(";")[0].strip()
        m = REQ_RE.match(code)
        if not m:
            continue
        name, spec = m.group(1), m.group(3).strip()
        pin = PIN_RE.match(spec)
        version = pin.group(1) if pin else None
        purl = make_purl("PyPI", name, version)
        if purl not in pkgs:
            pkgs[purl] = Package(name=normalize_pypi_name(name), version=version, ecosystem="PyPI",
                                 purl=purl, version_spec=None if pin else (spec or None))
        current = purl
        mv = re.match(r"via\b\s*(.*)", comment)
        if mv:
            add_via(purl, mv.group(1))

    if not pkgs:
        raise ParseError("No requirements found in this file")

    notes = []
    by_name = {p.name: purl for purl, p in pkgs.items()}
    for child, parent_names in via.items():
        for pn in parent_names:
            if pn in by_name:
                pkgs[by_name[pn]].children.add(child)

    if via or from_root:
        direct = {pu for pu in pkgs if pu in from_root or not via.get(pu)}
    else:
        direct = set(pkgs)
        notes.append("No '# via' comments found, so every package is treated as direct. "
                     "Generate the file with `pip-compile` to capture the transitive graph.")

    unpinned = [p.name for p in pkgs.values() if p.version is None]
    if unpinned:
        notes.append(f"{len(unpinned)} package(s) are not pinned with '==' and cannot be matched "
                     f"to exact vulnerabilities: {', '.join(unpinned[:10])}")

    finalize_graph(pkgs, direct)
    return ParseResult(packages=pkgs, direct=direct, notes=notes)
