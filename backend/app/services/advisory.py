"""Turns raw OSV advisories into compact 'finding' records."""
from app.services.purl import normalize_pypi_name

SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}


def severity_label(adv: dict) -> str:
    """Phase 3 uses the label provided by the advisory (GitHub style). Phase 4 computes real CVSS scores."""
    raw = ((adv.get("database_specific") or {}).get("severity") or "").upper()
    raw = {"MODERATE": "MEDIUM"}.get(raw, raw)
    return raw if raw in SEVERITY_ORDER else "UNKNOWN"


def cvss_vector(adv: dict) -> str | None:
    vectors = {s.get("type"): s.get("score") for s in adv.get("severity", [])}
    return vectors.get("CVSS_V3") or vectors.get("CVSS_V4")


def _norm(name: str, ecosystem: str) -> str:
    return normalize_pypi_name(name) if ecosystem == "PyPI" else name


def fixed_versions(adv: dict, ecosystem: str, name: str) -> list[str]:
    out = []
    for aff in adv.get("affected", []):
        pkg = aff.get("package") or {}
        if pkg.get("ecosystem") != ecosystem or _norm(pkg.get("name", ""), ecosystem) != _norm(name, ecosystem):
            continue
        for rng in aff.get("ranges", []):
            if rng.get("type") in ("SEMVER", "ECOSYSTEM"):
                out += [e["fixed"] for e in rng.get("events", []) if "fixed" in e]
    return list(dict.fromkeys(out))


def _all_ids(adv: dict) -> set:
    return {adv["id"], *adv.get("aliases", [])}


def dedupe_advisories(advs: list[dict]) -> list[dict]:
    """OSV often returns the same issue as GHSA-xxx, PYSEC-xxx and a CVE. Merge records that share any id/alias."""
    groups: list[list[dict]] = []
    for a in advs:
        if a.get("withdrawn"):
            continue
        ids = _all_ids(a)
        touching = [g for g in groups if any(ids & _all_ids(x) for x in g)]
        merged = [a]
        for g in touching:
            merged += g
            groups.remove(g)
        groups.append(merged)

    result = []
    for g in groups:
        ranked = sorted(g, key=lambda a: (not a["id"].startswith("GHSA-"), severity_label(a) == "UNKNOWN"))
        rep = dict(ranked[0])
        all_ids = set().union(*(_all_ids(x) for x in g))
        rep["aliases"] = sorted(all_ids - {rep["id"]})
        if severity_label(rep) == "UNKNOWN":      # borrow severity from a sibling record
            donor = next((x for x in ranked if severity_label(x) != "UNKNOWN"), None)
            if donor:
                rep["database_specific"] = {**(rep.get("database_specific") or {}),
                                            "severity": donor["database_specific"]["severity"]}
        if not rep.get("severity"):
            rep["severity"] = next((x["severity"] for x in ranked if x.get("severity")), [])
        result.append(rep)
    return result


def make_finding(adv: dict, dep: dict, scan: dict) -> dict:
    return {
        "scan_id": scan["_id"], "project_id": scan["project_id"],
        "purl": dep["purl"], "package": dep["name"], "version": dep["version"],
        "ecosystem": dep["ecosystem"], "depth": dep["depth"], "is_direct": dep["is_direct"],
        "vuln_id": adv["id"], "aliases": adv.get("aliases", []),
        "cves": [a for a in adv.get("aliases", []) if a.startswith("CVE-")],
        "summary": adv.get("summary") or (adv.get("details") or "")[:200] or adv["id"],
        "severity": severity_label(adv), "cvss_vector": cvss_vector(adv),
        "fixed_versions": fixed_versions(adv, dep["ecosystem"], dep["name"]),
        "published": adv.get("published"),
        "url": f"https://osv.dev/vulnerability/{adv['id']}",
    }
