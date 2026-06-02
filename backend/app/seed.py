"""Create default admin user if missing. Run: python -m app.seed (from backend / container)."""

from __future__ import annotations

import asyncio
import os
from datetime import datetime, timezone
from pathlib import Path

from dotenv import load_dotenv
from motor.motor_asyncio import AsyncIOMotorClient

from app.auth.service import hash_password
from app.config import Settings


async def main() -> None:
    repo_root = Path(__file__).resolve().parent.parent.parent
    backend_env = Path(__file__).resolve().parent.parent / ".env"
    if backend_env.exists():
        load_dotenv(backend_env)
    if (repo_root / ".env").exists():
        load_dotenv(repo_root / ".env", override=False)

    s = Settings()
    email = os.environ.get("ADMIN_EMAIL", "admin@vulnwatch.local").lower().strip()
    password = os.environ.get("ADMIN_PASSWORD", "changeme-admin")
    full_name = os.environ.get("ADMIN_FULL_NAME", "Administrator")

    client: AsyncIOMotorClient | None = None
    try:
        client = AsyncIOMotorClient(s.mongo_url)
        db = client[s.mongo_db_name]
        await db.users.create_index("email", unique=True)

        now = datetime.now(timezone.utc)

        if not await db.users.find_one({"email": email}):
            await db.users.insert_one(
                {
                    "email": email,
                    "hashed_password": hash_password(password),
                    "full_name": full_name,
                    "role": "admin",
                    "created_at": now,
                    "last_login": None,
                    "is_active": True,
                }
            )
            print(f"Seeded admin user: {email}")
        else:
            print(f"Seed skip: user already exists ({email})")

        if not await db.policy_rules.find_one({"name": "Default — quiet low & informational noise"}):
            admin = await db.users.find_one({"email": email}) or await db.users.find_one({"role": "admin"})
            creator = str(admin["_id"]) if admin else "system"
            await db.policy_rules.insert_one(
                {
                    "name": "Default — quiet low & informational noise",
                    "description": (
                        "Automatically marks open findings with severity **low** or **informational** "
                        "as false positives so dashboards focus on medium+ risk. Adjust or disable if you need full noise."
                    ),
                    "rule_type": "severity_threshold",
                    "config": {"threshold": "medium", "action": "auto-close"},
                    "is_active": True,
                    "created_by": creator,
                    "created_at": now,
                    "updated_at": now,
                }
            )
            print("Seeded default policy rule (severity_threshold / auto-close below medium)")
    finally:
        if client is not None:
            client.close()


def cli() -> None:
    """Console entrypoint (see pyproject `vulnwatch-seed`)."""
    asyncio.run(main())


if __name__ == "__main__":
    cli()
