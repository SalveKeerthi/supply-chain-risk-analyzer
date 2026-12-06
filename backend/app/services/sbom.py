"""CycloneDX 1.5 SBOM generator (JSON)."""
import uuid
from datetime import datetime, timezone
from urllib.parse import quote

SEV = {"CRITICAL": "critical", "HIGH": "high", "MEDIUM": "medium", "LOW": "low", "UNKNOWN": "unknown"}


def _method(vector: str) -> str | None:
    for prefix, method in (("CVSS:3.1/", "CVSSv31"), ("CVSS:3.0/", "CVSSv3"), ("CVSS:4.0/", "CVSSv4")):
        if vector.startswith(prefix):
            return method
    return None


def build_sbom(project: dict, scan: dict, deps: list[dict], findings: list[dict]) -> dict:
    root_ref = f"root:{project['name']}"
    components = []
    for d in deps:
        name, group = d["name"], None
        if d["ecosystem"] == "npm" and name.startswith("@") and "/" in name:
            group, name = name.split("/", 1)
        c = {"type": "library", "bom-ref": d["purl"], "name": name, "purl": d["purl"],
             "scope": "optional" if d["is_dev"] else "required"}
        if group:
            c["group"] = group
        if d["version"]:
            c["version"] = d["version"]
        components.append(c)

    dependencies = [{"ref": root_ref, "dependsOn": sorted(d["purl"] for d in deps if d["is_direct"])}]
    dependencies += [{"ref": d["purl"], "dependsOn": sorted(d["children"])} for d in deps]

    by_vuln: dict[str, list[dict]] = {}
    for f in findings:
        by_vuln.setdefault(f["vuln_id"], []).append(f)
    vulns = []
    for vid, fs in by_vuln.items():
        f = fs[0]
        rating = {"source": {"name": "OSV"}, "severity": SEV.get(f["severity"], "unknown")}
        if f.get("cvss_vector") and _method(f["cvss_vector"]):
            rating.update(method=_method(f["cvss_vector"]), vector=f["cvss_vector"])
        v = {"id": vid, "source": {"name": "OSV", "url": f["url"]}, "ratings": [rating],
             "description": f["summary"], "advisories": [{"url": f["url"]}],
             "affects": [{"ref": x["purl"]} for x in fs]}
        if f["fixed_versions"]:
            v["recommendation"] = "Upgrade to " + " or ".join(f["fixed_versions"][:3])
        vulns.append(v)

    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}", "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": {"components": [{"type": "application", "name": "supply-chain-analyzer", "version": "0.1.0"}]},
            "component": {"type": "application", "bom-ref": root_ref, "name": project["name"]},
            "properties": [{"name": "source-file", "value": scan["filename"]}],
        },
        "components": components, "dependencies": dependencies, "vulnerabilities": vulns,
    }
