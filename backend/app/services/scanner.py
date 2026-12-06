"""Background job: parsed scan -> OSV lookup -> stored findings."""
from datetime import datetime, timezone

import httpx
from bson import ObjectId

from app.database import db
from app.services import advisory, osv


async def run_vulnerability_scan(scan_id: ObjectId) -> None:
    try:
        await _run(scan_id)
    except Exception as e:                       # never leave a scan stuck in "scanning"
        await db.scans.update_one({"_id": scan_id},
                                  {"$set": {"status": "failed", "error": str(e)[:300] or e.__class__.__name__}})


async def _run(scan_id: ObjectId) -> None:
    scan = await db.scans.find_one({"_id": scan_id})
    deps = [d async for d in db.dependencies.find({"scan_id": scan_id, "version": {"$ne": None}})]
    purls = sorted({d["purl"] for d in deps})

    async with httpx.AsyncClient(timeout=30, headers={"User-Agent": "supply-chain-analyzer/0.1"}) as client:
        hits = await osv.query_batch(client, purls)
        modified = {v["id"]: v.get("modified") for vulns in hits.values() for v in vulns}

        # advisories are cached in MongoDB; only download new or updated ones
        advisories = {a["_id"]: a async for a in db.advisories.find({"_id": {"$in": list(modified)}})}
        stale = [i for i in modified if i not in advisories or advisories[i].get("modified") != modified[i]]
        for adv_id, adv in (await osv.fetch_advisories(client, stale)).items():
            doc = {**adv, "_id": adv_id, "fetched_at": datetime.now(timezone.utc)}
            await db.advisories.replace_one({"_id": adv_id}, doc, upsert=True)
            advisories[adv_id] = doc

    findings = []
    for d in deps:
        advs = [advisories[v["id"]] for v in hits.get(d["purl"], []) if v["id"] in advisories]
        findings += [advisory.make_finding(a, d, scan) for a in advisory.dedupe_advisories(advs)]

    await db.findings.delete_many({"scan_id": scan_id})
    if findings:
        await db.findings.insert_many(findings)

    by_sev = {k: 0 for k in advisory.SEVERITY_ORDER}
    for f in findings:
        by_sev[f["severity"]] += 1
    summary = {"total": len(findings), "vulnerable_packages": len({f["purl"] for f in findings}),
               "by_severity": by_sev}
    await db.scans.update_one({"_id": scan_id},
                              {"$set": {"status": "completed", "summary": summary, "error": None}})
