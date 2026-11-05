"""Versioned administrative API router."""

from fastapi import APIRouter

from app.api.agents import router as agents_router
from app.api.console import router as console_router
from app.api.policies import router as policies_router
from app.api.registry import router as registry_router
from app.api.roles import router as roles_router
from app.api.users import router as users_router

router = APIRouter()
router.include_router(agents_router, tags=["Agents"])
router.include_router(console_router, tags=["Operations Console"])
router.include_router(policies_router, tags=["Policies"])
router.include_router(users_router, tags=["Users"])
router.include_router(roles_router, tags=["Roles"])
router.include_router(registry_router, prefix="/registry", tags=["Agent Registry"])
