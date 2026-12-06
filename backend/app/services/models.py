from dataclasses import dataclass, field


class ParseError(Exception):
    """Raised when a dependency file is invalid or unsupported."""


@dataclass
class Package:
    name: str
    version: str | None          # None when the file does not pin an exact version
    ecosystem: str               # "npm" | "PyPI"
    purl: str
    version_spec: str | None = None
    is_direct: bool = False
    is_dev: bool = False
    depth: int = 0               # 1 = direct dependency, 2 = its dependency, ...
    children: set = field(default_factory=set)   # purls this package depends on
    parents: set = field(default_factory=set)    # purls that depend on this package


@dataclass
class ParseResult:
    packages: dict               # purl -> Package
    direct: set                  # purls of direct dependencies
    notes: list = field(default_factory=list)
