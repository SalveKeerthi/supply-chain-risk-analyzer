from pymongo import AsyncMongoClient
from app.config import settings

client = AsyncMongoClient(settings.mongo_uri)
db = client[settings.db_name]


async def init_indexes():
    """Run once at startup. Unique email prevents duplicate accounts."""
    await db.users.create_index("email", unique=True)
    await db.projects.create_index("owner_id")
    await db.scans.create_index([("project_id", 1), ("created_at", -1)])
    await db.dependencies.create_index([("scan_id", 1), ("depth", 1)])
    await db.findings.create_index("scan_id")
