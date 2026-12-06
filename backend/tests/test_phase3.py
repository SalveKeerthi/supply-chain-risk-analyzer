"""Run from backend folder:  python -m tests.test_phase3   (no network or database needed)"""
import asyncio
import json

import httpx
from bson import ObjectId

from app.services import advisory, osv
from app.services.parsers import parse_dependency_file
from app.services.sbom import build_sbom

GHSA = {"id": "GHSA-35jh-r3h4-6jhm", "aliases": ["CVE-2021-23337"], "summary": "Command Injection in lodash",
        "database_specific": {"severity": "HIGH"},
        "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
        "affected": [{"package": {"ecosystem": "npm", "name": "lodash"},
                      "ranges": [{"type": "SEMVER", "events": [{"introduced": "0"}, {"fixed": "4.17.21"}]}]}]}
PYSEC = {"id": "PYSEC-2021-1", "aliases": ["CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"], "summary": "dup"}
OTHER = {"id": "GHSA-xxxx", "aliases": [], "summary": "other", "withdrawn": "2022-01-01T00:00:00Z"}


def test_dedupe_and_finding():
    out = advisory.dedupe_advisories([PYSEC, GHSA, OTHER])
    assert len(out) == 1 and out[0]["id"] == GHSA["id"]
    assert set(out[0]["aliases"]) == {"CVE-2021-23337", "PYSEC-2021-1"}
    dep = {"purl": "pkg:npm/lodash@4.17.15", "name": "lodash", "version": "4.17.15", "ecosystem": "npm",
           "depth": 1, "is_direct": True}
    f = advisory.make_finding(out[0], dep, {"_id": ObjectId(), "project_id": ObjectId()})
    assert f["severity"] == "HIGH" and f["fixed_versions"] == ["4.17.21"] and f["cves"] == ["CVE-2021-23337"]


def test_osv_client_with_pagination():
    calls = {"n": 0}

    def handler(req: httpx.Request):
        if req.url.path.endswith("querybatch"):
            qs = json.loads(req.content)["queries"]
            calls["n"] += 1
            if calls["n"] == 1:   # first page: lodash has a next page token, qs has none
                return httpx.Response(200, json={"results": [{"vulns": [{"id": "A", "modified": "1"}], "next_page_token": "t"}, {}]})
            assert qs == [{"package": {"purl": "pkg:npm/lodash@4.17.15"}, "page_token": "t"}]
            return httpx.Response(200, json={"results": [{"vulns": [{"id": "B", "modified": "2"}]}]})
        return httpx.Response(200, json={"id": req.url.path.rsplit("/", 1)[1]})

    async def go():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as c:
            hits = await osv.query_batch(c, ["pkg:npm/lodash@4.17.15", "pkg:npm/qs@6.7.0"])
            advs = await osv.fetch_advisories(c, ["A", "B"])
            return hits, advs
    hits, advs = asyncio.run(go())
    assert [v["id"] for v in hits["pkg:npm/lodash@4.17.15"]] == ["A", "B"] and hits["pkg:npm/qs@6.7.0"] == []
    assert set(advs) == {"A", "B"}


def test_sbom():
    with open("samples/package-lock.json", "rb") as fh:
        res = parse_dependency_file("package-lock.json", fh.read())[1]
    deps = [{"purl": u, "name": p.name, "version": p.version, "ecosystem": "npm", "is_direct": p.is_direct,
             "is_dev": p.is_dev, "children": sorted(p.children), "depth": p.depth} for u, p in res.packages.items()]
    dep = next(d for d in deps if d["name"] == "lodash")
    f = advisory.make_finding(GHSA, dep, {"_id": ObjectId(), "project_id": ObjectId()})
    sbom = build_sbom({"name": "demo"}, {"filename": "package-lock.json"}, deps, [f])
    assert sbom["bomFormat"] == "CycloneDX" and len(sbom["components"]) == 10
    assert sbom["vulnerabilities"][0]["affects"] == [{"ref": "pkg:npm/lodash@4.17.15"}]
    try:  # optional strict schema validation if the library is installed
        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
        err = JsonStrictValidator(SchemaVersion.V1_5).validate_str(json.dumps(sbom))
        assert err is None, err
        print("  (validated against the official CycloneDX 1.5 schema)")
    except ImportError:
        print("  (cyclonedx-python-lib not installed, schema validation skipped)")


if __name__ == "__main__":
    for fn in (test_dedupe_and_finding, test_osv_client_with_pagination, test_sbom):
        fn()
        print("PASS", fn.__name__)
