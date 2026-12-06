"""Run from the backend folder:  python -m tests.test_parsers"""
from app.services.parsers import parse_dependency_file
from app.services.tree import build_tree


def load(name):
    with open(f"samples/{name}", "rb") as f:
        return parse_dependency_file(name, f.read())[1]


def test_npm():
    r = load("package-lock.json")
    p = r.packages
    assert len(p) == 10
    assert len(r.direct) == 4
    assert p["pkg:npm/qs@6.7.0"].depth == 2            # reached via express and body-parser
    assert p["pkg:npm/minimist@0.0.8"].depth == 2      # via mkdirp
    assert p["pkg:npm/ms@2.0.0"].parents == {"pkg:npm/debug@2.6.9"}   # nested debug resolved correctly
    assert p["pkg:npm/ms@2.1.2"].parents == {"pkg:npm/debug@4.3.1"}
    assert p["pkg:npm/debug@2.6.9"].depth == 2 and not p["pkg:npm/debug@2.6.9"].is_direct


def test_pypi():
    r = load("requirements.txt")
    p = r.packages
    assert len(p) == 15 and len(r.direct) == 3
    assert p["pkg:pypi/markupsafe@1.1.1"].depth == 3   # flask -> jinja2 -> markupsafe
    assert p["pkg:pypi/urllib3@1.26.2"].parents == {"pkg:pypi/requests@2.25.0"}


def test_pip_freeze_and_unpinned():
    txt = b"Flask==2.0.1\nrequests>=2.0  # comment\nPyYAML[extra]==5.3 ; python_version>'3'\n-r other.txt\n"
    r = parse_dependency_file("requirements.txt", txt)[1]
    assert len(r.packages) == 3 and all(p.is_direct for p in r.packages.values())
    assert r.packages["pkg:pypi/requests"].version is None
    assert "pkg:pypi/pyyaml@5.3" in r.packages


def test_tree():
    r = load("package-lock.json")
    deps = [{"purl": u, "name": p.name, "version": p.version, "depth": p.depth, "is_dev": p.is_dev,
             "children": sorted(p.children)} for u, p in r.packages.items()]
    tree = build_tree(deps)
    assert [n["name"] for n in tree] == ["debug", "express", "lodash", "mkdirp"]


if __name__ == "__main__":
    for fn in (test_npm, test_pypi, test_pip_freeze_and_unpinned, test_tree):
        fn()
        print("PASS", fn.__name__)
