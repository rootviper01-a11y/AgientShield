"""Constrained role and permission schemas."""

from __future__ import annotations

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

PERMISSIONS: dict[str, set[str]] = {
    "agents": {"read", "create", "update", "delete", "suspend"},
    "users": {"read", "create", "update", "assign_role"},
    "roles": {"read", "create", "update"},
    "tools": {"read", "create", "update", "delete"},
    "policies": {"read", "create", "update", "delete", "simulate"},
    "audit_log": {"read", "export"},
    "approvals": {"read", "approve", "reject"},
    "organizations": {"read"},
}


class PermissionGrant(BaseModel):
    model_config = ConfigDict(extra="forbid")

    resource: str = Field(min_length=1, max_length=100)
    permission: str = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def permission_is_supported(self) -> PermissionGrant:
        if self.resource not in PERMISSIONS or self.permission not in PERMISSIONS[self.resource]:
            raise ValueError("Unsupported resource permission.")
        return self


class RoleCreate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str = Field(min_length=2, max_length=50, pattern=r"^[a-z][a-z0-9_]*$")
    description: str | None = Field(default=None, max_length=500)
    permissions: list[PermissionGrant] = Field(default_factory=list, max_length=100)

    @field_validator("name")
    @classmethod
    def reserved_admin_role(cls, value: str) -> str:
        if value == "super_admin":
            raise ValueError("The super_admin role is reserved for bootstrap.")
        return value

    @model_validator(mode="after")
    def grants_are_unique(self) -> RoleCreate:
        pairs = [(item.resource, item.permission) for item in self.permissions]
        if len(pairs) != len(set(pairs)):
            raise ValueError("Permission grants must be unique.")
        return self


class RoleUpdate(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")

    name: str | None = Field(
        default=None, min_length=2, max_length=50, pattern=r"^[a-z][a-z0-9_]*$"
    )
    description: str | None = Field(default=None, max_length=500)
    permissions: list[PermissionGrant] | None = Field(default=None, max_length=100)

    @field_validator("name")
    @classmethod
    def reserved_admin_role(cls, value: str | None) -> str | None:
        if value == "super_admin":
            raise ValueError("The super_admin role is reserved for bootstrap.")
        return value

    @model_validator(mode="after")
    def grants_are_unique(self) -> RoleUpdate:
        if self.permissions is not None:
            pairs = [(item.resource, item.permission) for item in self.permissions]
            if len(pairs) != len(set(pairs)):
                raise ValueError("Permission grants must be unique.")
        return self


class PermissionResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    resource: str
    permission: str


class RoleResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str | None
    permissions: list[PermissionResponse]


class RolePage(BaseModel):
    data: list[RoleResponse]
    meta: dict[str, int]
