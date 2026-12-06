import json
import re
from datetime import datetime, timezone

from fastapi import (APIRouter, BackgroundTasks, Depends, File, HTTPException, Query,
                     Response, UploadFile, status)

from app.database import db
from app.deps import get_current_user, to_object_id
from app.routers.projects import get_owned_project
from app.schemas import DependencyOut, FindingOut, ScanOut
from app.services.advisory import SEVERITY_ORDER
from app.services.models import ParseError
from app.services.parsers import parse_dependency_file
from app.services.sbom import build_sbom
from app.services.scanner import run_vulnerability_scan
from app.services.tree import build_tree

router = APIRouter(prefix="/api", tags=["Scans"])
MAX_FILE_SIZE = 10 * 1024 * 1024  # 10 MB


def scan_out(s: dict) -> ScanOut:
    return ScanOut(id=str(s["_id"]), project_id=str(s["project_id"]), filename=s["filename"],
                   ecosystem=s["ecosystem"], status=s["status"], created_at=s["created_at"],
                   stats=s["stats"], notes=s.get("notes", []), summary=s.get("summary"),
                   error=s.get("error"))


async def get_owned_scan(scan_id: str, user: dict) -> dict:
    scan = await db.scans.find_one({"_id": to_object_id(scan_id), "owner_id": user["_id"]})
    if not scan:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
    return scan


@router.post("/projects/{project_id}/scans", response_model=ScanOut, status_code=status.HTTP_201_CREATED)
async def create_scan(project_id: str, background_tasks: BackgroundTasks,
                      file: UploadFile = File(...), user: dict = Depends(get_current_user)):
    project = await get_owned_project(project_id, user)
    content = await file.read()
    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "File too large (max 10 MB)")
    try:
        ecosystem, result = parse_dependency_file(file.filename or "", content)
    except ParseError as e:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(e))
    if not result.packages:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, "No dependencies found in file")

    pkgs = list(result.packages.values())
    stats = {
        "total": len(pkgs),
        "direct": sum(p.is_direct for p in pkgs),
        "transitive": sum(not p.is_direct for p in pkgs),
        "dev": sum(p.is_dev for p in pkgs),
        "max_depth": max(p.depth for p in pkgs),
        "unpinned": sum(p.version is None for p in pkgs),
    }
    scan = {"project_id": project["_id"], "owner_id": user["_id"], "filename": file.filename,
            "ecosystem": ecosystem, "status": "scanning", "stats": stats, "notes": result.notes,
            "summary": None, "error": None, "created_at": datetime.now(timezone.utc)}
    inserted = await db.scans.insert_one(scan)
    scan["_id"] = inserted.inserted_id

    docs = [{"scan_id": scan["_id"], "project_id": project["_id"], "purl": p.purl, "name": p.name,
             "version": p.version, "version_spec": p.version_spec, "ecosystem": p.ecosystem,
             "is_direct": p.is_direct, "is_dev": p.is_dev, "depth": p.depth,
             "parents": sorted(p.parents), "children": sorted(p.children)} for p in pkgs]
    try:
        await db.dependencies.insert_many(docs)
    except Exception:
        await db.scans.delete_one({"_id": scan["_id"]})
        raise
    background_tasks.add_task(run_vulnerability_scan, scan["_id"])   # runs after the response is sent
    return scan_out(scan)


@router.post("/scans/{scan_id}/rescan", response_model=ScanOut)
async def rescan(scan_id: str, background_tasks: BackgroundTasks, user: dict = Depends(get_current_user)):
    scan = await get_owned_scan(scan_id, user)
    if scan["status"] == "scanning":
        raise HTTPException(status.HTTP_409_CONFLICT, "Scan is already running")
    await db.scans.update_one({"_id": scan["_id"]}, {"$set": {"status": "scanning", "error": None}})
    scan.update(status="scanning", error=None)
    background_tasks.add_task(run_vulnerability_scan, scan["_id"])
    return scan_out(scan)


@router.get("/projects/{project_id}/scans", response_model=list[ScanOut])
async def list_scans(project_id: str, user: dict = Depends(get_current_user)):
    project = await get_owned_project(project_id, user)
    cursor = db.scans.find({"project_id": project["_id"]}).sort("created_at", -1)
    return [scan_out(s) async for s in cursor]


@router.get("/scans/{scan_id}", response_model=ScanOut)
async def get_scan(scan_id: str, user: dict = Depends(get_current_user)):
    return scan_out(await get_owned_scan(scan_id, user))


@router.get("/scans/{scan_id}/dependencies", response_model=list[DependencyOut])
async def list_dependencies(
    scan_id: str,
    direct_only: bool = False,
    search: str | None = None,
    limit: int = Query(500, ge=1, le=5000),
    skip: int = Query(0, ge=0),
    user: dict = Depends(get_current_user),
):
    scan = await get_owned_scan(scan_id, user)
    query: dict = {"scan_id": scan["_id"]}
    if direct_only:
        query["is_direct"] = True
    if search:
        query["name"] = {"$regex": re.escape(search), "$options": "i"}
    cursor = db.dependencies.find(query).sort([("depth", 1), ("name", 1)]).skip(skip).limit(limit)
    return [DependencyOut(**d) async for d in cursor]


@router.get("/scans/{scan_id}/tree")
async def dependency_tree(scan_id: str, user: dict = Depends(get_current_user)):
    scan = await get_owned_scan(scan_id, user)
    deps = [d async for d in db.dependencies.find({"scan_id": scan["_id"]})]
    return build_tree(deps)


@router.get("/scans/{scan_id}/findings", response_model=list[FindingOut])
async def list_findings(scan_id: str, severity: str | None = None, user: dict = Depends(get_current_user)):
    scan = await get_owned_scan(scan_id, user)
    query: dict = {"scan_id": scan["_id"]}
    if severity:
        query["severity"] = severity.upper()
    findings = [f async for f in db.findings.find(query)]
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["depth"], f["package"]))
    return [FindingOut(**f) for f in findings]


@router.get("/scans/{scan_id}/sbom")
async def download_sbom(scan_id: str, user: dict = Depends(get_current_user)):
    scan = await get_owned_scan(scan_id, user)
    project = await db.projects.find_one({"_id": scan["project_id"]})
    deps = [d async for d in db.dependencies.find({"scan_id": scan["_id"]})]
    findings = [f async for f in db.findings.find({"scan_id": scan["_id"]})]
    sbom = build_sbom(project, scan, deps, findings)
    return Response(
        content=json.dumps(sbom, indent=2),
        media_type="application/vnd.cyclonedx+json",
        headers={"Content-Disposition": f'attachment; filename="sbom-{scan_id}.cdx.json"'},
    )


@router.delete("/scans/{scan_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_scan(scan_id: str, user: dict = Depends(get_current_user)):
    scan = await get_owned_scan(scan_id, user)
    await db.findings.delete_many({"scan_id": scan["_id"]})
    await db.dependencies.delete_many({"scan_id": scan["_id"]})
    await db.scans.delete_one({"_id": scan["_id"]})
