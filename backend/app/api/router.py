"""Versioned administrative API router."""

from fastapi import APIRouter

from app.api.agents import router as agents_router
from app.api.approvals import router as approvals_router
from app.api.audit import router as audit_router
from app.api.policies import router as policies_router
from app.api.roles import router as roles_router
from app.api.tools import router as tools_router
from app.api.users import router as users_router

router = APIRouter()
router.include_router(agents_router, tags=["Agents"])
router.include_router(users_router, tags=["Users"])
router.include_router(roles_router, tags=["Roles"])
router.include_router(tools_router, tags=["Tools"])
router.include_router(policies_router, tags=["Policies"])
router.include_router(approvals_router, tags=["Approvals"])
router.include_router(audit_router, tags=["Audit"])
