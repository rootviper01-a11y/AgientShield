"""One-time interactive bootstrap for the first AgentShield super admin.

Run from ``backend`` with the configured environment after applying Alembic
migrations. The password is prompted interactively and is never echoed.
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from pydantic import EmailStr, TypeAdapter, ValidationError
from sqlalchemy import select
from sqlalchemy.orm import Session

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.config import get_settings  # noqa: E402
from app.core.security import hash_password  # noqa: E402
from app.models.security_event import SecurityEvent  # noqa: E402
from app.models.organization import Organization  # noqa: E402
from app.models.user import Role, User, UserRole  # noqa: E402


def main() -> int:
    parser = argparse.ArgumentParser(description="Create the first AgentShield administrator")
    parser.add_argument("email", help="Administrator email address")
    args = parser.parse_args()
    try:
        email = str(TypeAdapter(EmailStr).validate_python(args.email)).lower()
    except ValidationError:
        parser.error("Provide a valid email address.")
    password = getpass.getpass("New administrator password (12+ characters): ")
    confirmation = getpass.getpass("Confirm password: ")
    if len(password) < 12 or password != confirmation:
        parser.error("Passwords must match and contain at least 12 characters.")

    from sqlalchemy import create_engine

    engine = create_engine(str(get_settings().database_url_sync), pool_pre_ping=True)
    try:
        with Session(engine) as session, session.begin():
            if session.scalar(select(UserRole).join(Role).where(Role.name == "super_admin").limit(1)):
                parser.error("A super_admin already exists; bootstrap is one-time only.")
            if session.scalar(select(User).where(User.email == email)):
                parser.error("That user already exists.")
            role = session.scalar(select(Role).where(Role.name == "super_admin"))
            if role is None:
                role = Role(name="super_admin", description="Initial system administrator")
                session.add(role)
                session.flush()
            organization = Organization(name="AgentShield Workspace")
            session.add(organization)
            session.flush()
            user = User(
                email=email,
                pw_hash=hash_password(password),
                full_name="Administrator",
                organization_id=organization.id,
            )
            session.add(user)
            session.flush()
            session.add(UserRole(user_id=user.id, role_id=role.id))
            session.add(
                SecurityEvent(
                    event_type="AUTH_ADMIN_BOOTSTRAPPED",
                    severity="HIGH",
                    actor_user_id=user.id,
                    metadata_json={},
                )
            )
        print("Initial super administrator created.")
        return 0
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
