"""Session authentication API."""

from typing import Annotated

from fastapi import APIRouter, Depends, Request, Response
from redis.asyncio import Redis

from app.core.dependencies import authenticated_user
from app.core.redis_client import get_redis
from app.db.session import DbSession
from app.models.user import User
from app.schemas.auth import ChangePasswordRequest, LoginRequest, LoginResponse, UserResponse
from app.services.auth import (
    change_password,
    issue_csrf_token,
    login,
    logout,
    refresh_session,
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
        data=UserResponse.model_validate(serialize_user(user)), csrf_token=csrf_token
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
