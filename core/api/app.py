"""FastAPI management surface for OmniSwitch foundation services."""

from __future__ import annotations

from contextlib import asynccontextmanager
import sqlite3
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

from .store import PlatformStore, UserIdentity


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class LoginRequest(StrictModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=1, max_length=256)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_at: str


class UserCreate(StrictModel):
    username: str = Field(min_length=3, max_length=64, pattern=r"^[a-zA-Z0-9][a-zA-Z0-9._-]{2,63}$")
    password: str = Field(min_length=12, max_length=256)
    role: str = Field(min_length=2, max_length=32, pattern=r"^[a-z][a-z0-9_-]{1,31}$")


class RoleCreate(StrictModel):
    name: str = Field(min_length=2, max_length=32, pattern=r"^[a-zA-Z][a-zA-Z0-9_-]{1,31}$")
    description: str = Field(min_length=1, max_length=500)


class RoleCapabilitiesUpdate(StrictModel):
    capabilities: list[str] = Field(max_length=500)


class CapabilityCreate(StrictModel):
    name: str = Field(min_length=2, max_length=128, pattern=r"^[a-z][a-z0-9_.-]{1,127}$")
    description: str = Field(min_length=1, max_length=500)
    enabled: bool = True


class CapabilityUpdate(StrictModel):
    enabled: bool | None = None
    description: str | None = Field(default=None, min_length=1, max_length=500)


def create_app(store: PlatformStore | None = None) -> FastAPI:
    database = store or PlatformStore.from_environment()

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        database.initialize()
        yield

    app = FastAPI(
        title="OmniSwitch Management API",
        version="0.1.0",
        description="Private control plane for users, capabilities, policy, and audit events.",
        lifespan=lifespan,
    )
    bearer = HTTPBearer(auto_error=False)

    def current_user(
        credentials: HTTPAuthorizationCredentials | None = Depends(bearer),
    ) -> UserIdentity:
        if credentials is None or credentials.scheme.casefold() != "bearer":
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Bearer authentication required.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        user = database.authenticate_token(credentials.credentials)
        if user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid or expired session.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return user

    def admin_user(user: UserIdentity = Depends(current_user)) -> UserIdentity:
        if user.role != "admin":
            database.append_audit(
                actor=user,
                actor_username=None,
                action="authorization.denied",
                resource_type="admin_api",
                resource_id=None,
                outcome="denied",
            )
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Administrator role required.")
        return user

    def require_capability(capability_name: str):
        def dependency(user: UserIdentity = Depends(current_user)) -> UserIdentity:
            if not database.can_use_capability(capability_name, user.role):
                database.append_audit(
                    actor=user,
                    actor_username=None,
                    action="capability.denied",
                    resource_type="capability",
                    resource_id=capability_name,
                    outcome="denied",
                )
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Capability is disabled or not granted.")
            return user

        return dependency

    app.state.store = database
    app.state.require_capability = require_capability

    @app.get("/health")
    def health() -> dict[str, str]:
        return {"status": "ok"}

    @app.post("/api/auth/login", response_model=TokenResponse)
    def login(payload: LoginRequest) -> TokenResponse:
        user = database.authenticate_credentials(payload.username, payload.password)
        if user is None:
            database.append_audit(
                actor=None,
                actor_username=payload.username,
                action="auth.login",
                resource_type="session",
                resource_id=None,
                outcome="denied",
            )
            raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid username or password.")
        token, expires_at = database.create_session(user.id)
        database.append_audit(
            actor=user,
            actor_username=None,
            action="auth.login",
            resource_type="session",
            resource_id=None,
            outcome="success",
        )
        return TokenResponse(access_token=token, expires_at=expires_at.isoformat())

    @app.post("/api/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
    def logout(
        credentials: HTTPAuthorizationCredentials = Depends(bearer),
        user: UserIdentity = Depends(current_user),
    ) -> None:
        database.revoke_session(credentials.credentials)
        database.append_audit(
            actor=user,
            actor_username=None,
            action="auth.logout",
            resource_type="session",
            resource_id=None,
            outcome="success",
        )

    @app.get("/api/me")
    def who_am_i(user: UserIdentity = Depends(current_user)) -> dict[str, Any]:
        return {"id": user.id, "username": user.username, "role": user.role}

    @app.get("/api/users")
    def list_users(_: UserIdentity = Depends(admin_user)) -> list[dict[str, Any]]:
        return database.list_users()

    @app.post("/api/users", status_code=status.HTTP_201_CREATED)
    def create_user(
        payload: UserCreate,
        actor: UserIdentity = Depends(admin_user),
    ) -> dict[str, Any]:
        try:
            user = database.create_user(payload.username, payload.password, payload.role)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
        except sqlite3.IntegrityError as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Username already exists.") from exc
            raise
        database.append_audit(
            actor=actor,
            actor_username=None,
            action="user.create",
            resource_type="user",
            resource_id=user.username,
            outcome="success",
            details={"role": user.role},
        )
        return {"id": user.id, "username": user.username, "role": user.role}

    @app.get("/api/roles")
    def list_roles(_: UserIdentity = Depends(admin_user)) -> list[dict[str, Any]]:
        return database.list_roles()

    @app.post("/api/roles", status_code=status.HTTP_201_CREATED)
    def create_role(
        payload: RoleCreate,
        actor: UserIdentity = Depends(admin_user),
    ) -> dict[str, Any]:
        try:
            role = database.create_role(payload.name, payload.description)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
        except sqlite3.IntegrityError as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Role already exists.") from exc
            raise
        database.append_audit(
            actor=actor,
            actor_username=None,
            action="role.create",
            resource_type="role",
            resource_id=role["name"],
            outcome="success",
        )
        return role

    @app.put("/api/roles/{role}/capabilities")
    def update_role_capabilities(
        role: str,
        payload: RoleCapabilitiesUpdate,
        actor: UserIdentity = Depends(admin_user),
    ) -> dict[str, Any]:
        try:
            database.set_role_capabilities(role, payload.capabilities)
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
        database.append_audit(
            actor=actor,
            actor_username=None,
            action="role.capabilities.update",
            resource_type="role",
            resource_id=role.casefold(),
            outcome="success",
            details={"capabilities": sorted(set(payload.capabilities))},
        )
        return {"role": role.casefold(), "capabilities": sorted(set(payload.capabilities))}

    @app.get("/api/capabilities")
    def list_capabilities(_: UserIdentity = Depends(current_user)) -> list[dict[str, Any]]:
        return database.list_capabilities()

    @app.post("/api/capabilities", status_code=status.HTTP_201_CREATED)
    def create_capability(
        payload: CapabilityCreate,
        actor: UserIdentity = Depends(admin_user),
    ) -> dict[str, Any]:
        try:
            database.create_capability(payload.name, payload.description, enabled=payload.enabled)
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
        except sqlite3.IntegrityError as exc:
            if "UNIQUE constraint failed" in str(exc):
                raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="Capability already exists.") from exc
            raise
        database.append_audit(
            actor=actor,
            actor_username=None,
            action="capability.create",
            resource_type="capability",
            resource_id=payload.name,
            outcome="success",
            details={"enabled": payload.enabled},
        )
        return {
            "name": payload.name,
            "description": payload.description.strip(),
            "enabled": payload.enabled,
            "admin_allowed": payload.enabled,
            "granted_roles": [],
        }

    @app.patch("/api/capabilities/{name}")
    def update_capability(
        name: str,
        payload: CapabilityUpdate,
        actor: UserIdentity = Depends(admin_user),
    ) -> dict[str, Any]:
        try:
            database.update_capability(name, enabled=payload.enabled, description=payload.description)
        except KeyError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=status.HTTP_422_UNPROCESSABLE_ENTITY, detail=str(exc)) from exc
        database.append_audit(
            actor=actor,
            actor_username=None,
            action="capability.update",
            resource_type="capability",
            resource_id=name,
            outcome="success",
            details=payload.model_dump(exclude_unset=True),
        )
        return next(item for item in database.list_capabilities() if item["name"] == name)

    @app.get("/api/audit")
    def list_audit(
        _: UserIdentity = Depends(admin_user),
        limit: int = Query(default=100, ge=1, le=500),
    ) -> list[dict[str, Any]]:
        return database.list_audit_events(limit)

    return app


app = create_app()
