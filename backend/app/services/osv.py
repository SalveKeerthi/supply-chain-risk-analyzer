"""Thin async client for the OSV API (https://google.github.io/osv.dev/api/)."""
import asyncio

import httpx

OSV_BATCH_URL = "https://api.osv.dev/v1/querybatch"
OSV_VULN_URL = "https://api.osv.dev/v1/vulns/{id}"
BATCH_SIZE = 500        # OSV accepts up to 1000 queries per request
CONCURRENCY = 10        # parallel advisory downloads


class OSVError(Exception):
    pass


async def _request(client: httpx.AsyncClient, method: str, url: str, **kwargs) -> dict:
    """HTTP call with retries for transient failures (network errors, 429, 5xx)."""
    last: Exception = OSVError("OSV request failed")
    for attempt in range(4):
        try:
            r = await client.request(method, url, **kwargs)
            if r.status_code in (429, 500, 502, 503, 504):
                last = OSVError(f"OSV temporarily unavailable (HTTP {r.status_code})")
            elif r.status_code >= 400:
                raise OSVError(f"OSV rejected the request (HTTP {r.status_code})")
            else:
                return r.json()
        except httpx.TransportError as e:
            last = OSVError(f"Cannot reach OSV: {e.__class__.__name__}")
        await asyncio.sleep(1.5 * (attempt + 1))
    raise last


async def query_batch(client: httpx.AsyncClient, purls: list[str]) -> dict[str, list[dict]]:
    """purl -> [{'id': 'GHSA-...', 'modified': '...'}]. Follows OSV pagination tokens."""
    results: dict[str, list[dict]] = {p: [] for p in purls}
    for i in range(0, len(purls), BATCH_SIZE):
        pending = [(p, None) for p in purls[i:i + BATCH_SIZE]]
        while pending:
            queries = []
            for purl, token in pending:
                q = {"package": {"purl": purl}}
                if token:
                    q["page_token"] = token
                queries.append(q)
            data = await _request(client, "POST", OSV_BATCH_URL, json={"queries": queries})
            nxt = []
            for (purl, _), res in zip(pending, data.get("results", [])):
                results[purl].extend(res.get("vulns", []))
                if res.get("next_page_token"):
                    nxt.append((purl, res["next_page_token"]))
            pending = nxt
    return results


async def fetch_advisories(client: httpx.AsyncClient, ids: list[str]) -> dict[str, dict]:
    """Download full advisory records (the batch endpoint only returns ids)."""
    sem = asyncio.Semaphore(CONCURRENCY)

    async def one(vuln_id: str):
        async with sem:
            return vuln_id, await _request(client, "GET", OSV_VULN_URL.format(id=vuln_id))

    return dict(await asyncio.gather(*(one(i) for i in ids)))
