"""Package URL (purl) helpers. Spec: https://github.com/package-url/purl-spec"""
import re
from urllib.parse import quote


def normalize_pypi_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def make_purl(ecosystem: str, name: str, version: str | None) -> str:
    if ecosystem == "npm":
        if name.startswith("@") and "/" in name:
            scope, pkg = name[1:].split("/", 1)
            base = f"pkg:npm/%40{quote(scope)}/{quote(pkg)}"
        else:
            base = f"pkg:npm/{quote(name)}"
    elif ecosystem == "PyPI":
        base = f"pkg:pypi/{normalize_pypi_name(name)}"
    else:
        raise ValueError(f"Unsupported ecosystem: {ecosystem}")
    return f"{base}@{quote(version)}" if version else base
