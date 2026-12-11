"""R2-01 y R2-02: decision de acceso rol -> recurso (matriz role_permissions del portal)."""
from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Dict, Iterable, Tuple


class Decision(str, Enum):
    PERMIT = "PERMIT"
    DENY = "DENY"


@dataclass(frozen=True)
class Resource:
    code: str
    ip: str
    port: int
    transport: str = "tcp"
    privileged: bool = False
    protection: str = "minima"   # minima | intermedia | critica


@dataclass(frozen=True)
class AccessDecision:
    decision: Decision
    role: str
    resource: str
    reason: str


class AccessMatrix:
    """Roles, inventario de recursos y permisos (rol, recurso, permitido)."""

    def __init__(self, roles: Iterable[str], resources: Iterable[Resource],
                 permissions: Iterable[Tuple[str, str, bool]]):
        self.roles = frozenset(roles)
        self.resources: Dict[str, Resource] = {r.code: r for r in resources}
        self._allow: Dict[Tuple[str, str], bool] = {}
        for role, code, allowed in permissions:
            key = (role, code)
            # Si hay un permiso y una denegacion para el mismo par, gana la denegacion.
            self._allow[key] = self._allow.get(key, True) and bool(allowed)

    def entry(self, role: str, code: str):
        return self._allow.get((role, code))


def evaluate_access(matrix: AccessMatrix, role: str, resource: str) -> AccessDecision:
    """PERMIT solo si el rol y el recurso existen y la matriz lo permite; todo lo demas es DENY."""
    if role not in matrix.roles:
        return AccessDecision(Decision.DENY, role, resource, "Rol no registrado")
    res = matrix.resources.get(resource)
    if res is None:
        return AccessDecision(Decision.DENY, role, resource, "Recurso fuera del inventario")
    allowed = matrix.entry(role, resource)
    if allowed:
        return AccessDecision(Decision.PERMIT, role, resource, "Permitido por la matriz de roles")
    if allowed is False:
        return AccessDecision(Decision.DENY, role, resource, "Denegado explicitamente en la matriz")
    if res.protection == "critica":
        return AccessDecision(Decision.DENY, role, resource, "Rol sin permiso sobre recurso critico")
    return AccessDecision(Decision.DENY, role, resource, "Rol sin permiso sobre el recurso")
