"""Session authentication API."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from redis.asyncio import Redis

from app.core.dependencies import authenticated_user
from app.core.redis_client import get_redis
from app.db.session import DbSession
from app.models.user import User
from app.schemas.auth import (
    ChangePasswordRequest,
    LoginRequest,
    LoginResponse,
    MfaCodeRequest,
    MfaDisableRequest,
    MfaEnrollResponse,
    MfaPasswordRequest,
    MfaRecoveryCodesResponse,
    MfaStatusResponse,
    UserResponse,
)
from app.services import mfa as mfa_service
from app.services.auth import (
    change_password,
    clear_session_cookie,
    complete_mfa_login,
    issue_csrf_token,
    login,
    logout,
    refresh_session,
    resolve_pending_mfa_session,
    serialize_user,
)

router = APIRouter()


@router.post("/login", response_model=LoginResponse)
async def login_route(
    body: LoginRequest,
    request: Request,
    response: Response,
    session: DbSession,
    redis: Annotated[Redis, Depends(get_redis)],
) -> LoginResponse:
    response.headers["Cache-Control"] = "no-store"
    user, csrf_token = await login(
        session, redis, request, response, str(body.email), body.password.get_secret_value()
    )
    return LoginResponse(
        data=UserResponse.model_validate(serialize_user(user)),
        csrf_token=csrf_token,
        mfa_required=user.mfa_enabled,
    )


@router.post("/logout", status_code=204)
async def logout_route(
    request: Request,
    response: Response,
    session: DbSession,
    _user: Annotated[User, Depends(authenticated_user)],
    redis: Annotated[Redis, Depends(get_redis)],
) -> Response:
    await logout(session, redis, request, response, _user)
    response.status_code = 204
    return response


@router.get("/me", response_model=UserResponse)
async def me_route(
    response: Response, user: Annotated[User, Depends(authenticated_user)]
) -> UserResponse:
    response.headers["Cache-Control"] = "no-store"
    return UserResponse.model_validate(serialize_user(user))


@router.get("/csrf")
async def csrf_route(
    request: Request,
    response: Response,
    user: Annotated[User, Depends(authenticated_user)],
    redis: Annotated[Redis, Depends(get_redis)],
) -> dict[str, str]:
    response.headers["Cache-Control"] = "no-store"
    return {"csrf_token": await issue_csrf_token(redis, request, user)}


@router.post("/refresh", response_model=LoginResponse)
async def refresh_route(
    request: Request,
    response: Response,
    session: DbSession,
    user: Annotated[User, Depends(authenticated_user)],
    redis: Annotated[Redis, Depends(get_redis)],
) -> LoginResponse:
    response.headers["Cache-Control"] = "no-store"
    csrf = await refresh_session(session, redis, request, response, user)
    return LoginResponse(data=UserResponse.model_validate(serialize_user(user)), csrf_token=csrf)


@router.post("/change-password", status_code=204)
async def change_password_route(
    body: ChangePasswordRequest,
    request: Request,
    response: Response,
    session: DbSession,
    user: Annotated[User, Depends(authenticated_user)],
    redis: Annotated[Redis, Depends(get_redis)],
) -> Response:
    response.headers["Cache-Control"] = "no-store"
    await change_password(
        session,
        redis,
        request,
        response,
        user,
        body.current_password.get_secret_value(),
        body.new_password.get_secret_value(),
    )
    await session.commit()
    response.status_code = 204
    return response


# ---------------------------------------------------------------
# Multi-factor authentication (TOTP)
# ---------------------------------------------------------------
@router.post("/mfa/verify", response_model=LoginResponse)
async def mfa_verify_route(
    body: MfaCodeRequest,
    request: Request,
    response: Response,
    session: DbSession,
    redis: Annotated[Redis, Depends(get_redis)],
) -> LoginResponse:
    """Complete sign-in for a pending MFA session using a TOTP or recovery code."""
    response.headers["Cache-Control"] = "no-store"
    user, data, key, token = await resolve_pending_mfa_session(session, redis, request, response)
    await mfa_service.verify_login_code(session, redis, user, request, body.code)
    csrf = await complete_mfa_login(session, redis, request, response, user, data, key, token)
    return LoginResponse(
        data=UserResponse.model_validate(serialize_user(user)),
        csrf_token=csrf,
        mfa_required=False,
    )


@router.post("/mfa/enroll", response_model=MfaEnrollResponse)
async def mfa_enroll_route(
    request: Request,
    response: Response,
    session: DbSession,
    user: Annotated[User, Depends(authenticated_user)],
) -> MfaEnrollResponse:
    response.headers["Cache-Control"] = "no-store"
    result = await mfa_service.enroll(session, user, request)
    await session.commit()
    return MfaEnrollResponse(**result)


@router.post("/mfa/enable", response_model=MfaRecoveryCodesResponse)
async def mfa_enable_route(
    body: MfaCodeRequest,
    request: Request,
    response: Response,
    session: DbSession,
    user: Annotated[User, Depends(authenticated_user)],
) -> MfaRecoveryCodesResponse:
    response.headers["Cache-Control"] = "no-store"
    codes = await mfa_service.enable(session, user, request, body.code)
    return MfaRecoveryCodesResponse(recovery_codes=codes)


@router.post("/mfa/disable", status_code=204)
async def mfa_disable_route(
    body: MfaDisableRequest,
    request: Request,
    response: Response,
    session: DbSession,
    user: Annotated[User, Depends(authenticated_user)],
    redis: Annotated[Redis, Depends(get_redis)],
) -> Response:
    response.headers["Cache-Control"] = "no-store"
    await mfa_service.disable(
        session, redis, user, request, body.password.get_secret_value(), body.code
    )
    clear_session_cookie(response)
    response.status_code = 204
    return response


@router.post("/mfa/recovery-codes", response_model=MfaRecoveryCodesResponse)
async def mfa_recovery_codes_route(
    body: MfaPasswordRequest,
    request: Request,
    response: Response,
    session: DbSession,
    user: Annotated[User, Depends(authenticated_user)],
) -> MfaRecoveryCodesResponse:
    response.headers["Cache-Control"] = "no-store"
    codes = await mfa_service.regenerate_recovery_codes(
        session, user, request, body.password.get_secret_value()
    )
    return MfaRecoveryCodesResponse(recovery_codes=codes)


@router.get("/mfa/status", response_model=MfaStatusResponse)
async def mfa_status_route(
    response: Response,
    session: DbSession,
    user: Annotated[User, Depends(authenticated_user)],
) -> MfaStatusResponse:
    response.headers["Cache-Control"] = "no-store"
    return MfaStatusResponse(**await mfa_service.status(session, user))
