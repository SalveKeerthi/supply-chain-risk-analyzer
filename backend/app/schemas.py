from datetime import datetime

from pydantic import BaseModel, EmailStr, Field


class UserCreate(BaseModel):
    name: str = Field(min_length=2, max_length=60)
    email: EmailStr
    password: str = Field(min_length=8, max_length=72)


class UserOut(BaseModel):
    id: str
    name: str
    email: EmailStr


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"


class ProjectCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    description: str = Field(default="", max_length=500)


class ProjectUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=80)
    description: str | None = Field(default=None, max_length=500)


class ProjectOut(BaseModel):
    id: str
    name: str
    description: str
    created_at: datetime


class ScanOut(BaseModel):
    id: str
    project_id: str
    filename: str
    ecosystem: str
    status: str
    created_at: datetime
    stats: dict
    notes: list[str] = []
    summary: dict | None = None
    error: str | None = None


class DependencyOut(BaseModel):
    purl: str
    name: str
    version: str | None
    version_spec: str | None = None
    ecosystem: str
    is_direct: bool
    is_dev: bool
    depth: int
    parents: list[str]
    children: list[str]


class FindingOut(BaseModel):
    purl: str
    package: str
    version: str
    ecosystem: str
    depth: int
    is_direct: bool
    vuln_id: str
    aliases: list[str]
    cves: list[str]
    summary: str
    severity: str
    cvss_vector: str | None = None
    fixed_versions: list[str]
    url: str
