from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, status

from app.database import db
from app.deps import get_current_user, to_object_id
from app.schemas import ProjectCreate, ProjectOut, ProjectUpdate

router = APIRouter(prefix="/api/projects", tags=["Projects"])


def project_out(p: dict) -> ProjectOut:
    return ProjectOut(id=str(p["_id"]), name=p["name"],
                      description=p.get("description", ""), created_at=p["created_at"])


async def get_owned_project(project_id: str, user: dict) -> dict:
    """Fetch a project only if it belongs to the current user (prevents access to others' data)."""
    project = await db.projects.find_one({"_id": to_object_id(project_id), "owner_id": user["_id"]})
    if not project:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Project not found")
    return project


@router.post("", response_model=ProjectOut, status_code=status.HTTP_201_CREATED)
async def create_project(data: ProjectCreate, user: dict = Depends(get_current_user)):
    doc = {**data.model_dump(), "owner_id": user["_id"], "created_at": datetime.now(timezone.utc)}
    result = await db.projects.insert_one(doc)
    doc["_id"] = result.inserted_id
    return project_out(doc)


@router.get("", response_model=list[ProjectOut])
async def list_projects(user: dict = Depends(get_current_user)):
    cursor = db.projects.find({"owner_id": user["_id"]}).sort("created_at", -1)
    return [project_out(p) async for p in cursor]


@router.get("/{project_id}", response_model=ProjectOut)
async def get_project(project_id: str, user: dict = Depends(get_current_user)):
    return project_out(await get_owned_project(project_id, user))


@router.patch("/{project_id}", response_model=ProjectOut)
async def update_project(project_id: str, data: ProjectUpdate, user: dict = Depends(get_current_user)):
    project = await get_owned_project(project_id, user)
    changes = data.model_dump(exclude_none=True)
    if changes:
        await db.projects.update_one({"_id": project["_id"]}, {"$set": changes})
        project.update(changes)
    return project_out(project)


@router.delete("/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_project(project_id: str, user: dict = Depends(get_current_user)):
    project = await get_owned_project(project_id, user)
    scan_ids = [s["_id"] async for s in db.scans.find({"project_id": project["_id"]}, {"_id": 1})]
    await db.dependencies.delete_many({"scan_id": {"$in": scan_ids}})
    await db.findings.delete_many({"scan_id": {"$in": scan_ids}})
    await db.scans.delete_many({"project_id": project["_id"]})
    await db.projects.delete_one({"_id": project["_id"]})
