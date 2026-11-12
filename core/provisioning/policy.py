"""Configurable capability allow-list for trusted platform callers."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable, Mapping


PACKAGE_INSTALL = "package.install"
PACKAGE_UPGRADE = "package.upgrade"
PACKAGE_REMOVE = "package.remove"
OS_TUNE = "os.tune"
DOTFILES_SYNC = "dotfiles.sync"
MAINTENANCE_SCHEDULE = "maintenance.schedule"

ALL_CAPABILITIES = frozenset(
    {
        PACKAGE_INSTALL,
        PACKAGE_UPGRADE,
        PACKAGE_REMOVE,
        OS_TUNE,
        DOTFILES_SYNC,
        MAINTENANCE_SCHEDULE,
    }
)


@dataclass(frozen=True)
class PolicyDecision:
    allowed: bool
    reason: str


class PolicyEngine:
    """Checks registered capabilities against caller roles.

    By default, administrators can invoke every registered provisioning
    capability. Other roles are denied. Role identity must come from the
    platform's authenticated authorization layer; this class is not an
    authentication mechanism.
    """

    def __init__(
        self,
        role_capabilities: Mapping[str, Iterable[str]] | None = None,
        capabilities: Iterable[str] = ALL_CAPABILITIES,
    ) -> None:
        self._capabilities = set(capabilities)
        if role_capabilities is None:
            self._role_capabilities = {"admin": {"*"}}
        else:
            self._role_capabilities = {
                role.casefold(): set(allowed)
                for role, allowed in role_capabilities.items()
            }

    @property
    def capabilities(self) -> frozenset[str]:
        return frozenset(self._capabilities)

    def register_capability(self, capability: str) -> None:
        if not capability.strip():
            raise ValueError("Capability names must not be empty.")
        self._capabilities.add(capability)

    def set_role_capabilities(self, role: str, capabilities: Iterable[str]) -> None:
        if not role.strip():
            raise ValueError("Role names must not be empty.")
        requested = set(capabilities)
        unknown = requested - {"*"} - self._capabilities
        if unknown:
            raise ValueError(f"Unregistered capabilities: {', '.join(sorted(unknown))}")
        self._role_capabilities[role.casefold()] = requested

    def evaluate(self, capability: str, *, role: str) -> PolicyDecision:
        if capability not in self._capabilities:
            return PolicyDecision(False, f"Capability '{capability}' is not registered.")
        allowed = self._role_capabilities.get(role.casefold(), set())
        if "*" in allowed or capability in allowed:
            return PolicyDecision(True, "Capability is allowed by the role policy.")
        return PolicyDecision(False, f"Role '{role}' is not allowed to use '{capability}'.")
