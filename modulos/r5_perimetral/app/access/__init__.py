"""Funciones de R1 (autenticacion) y R2 (autorizacion) extraidas del portal para probarlas.

Reproducen la logica que hoy esta dentro de las rutas Flask del portal
(/opt/sdn-portal-paso4) sin depender de Flask ni de MySQL: el acceso a datos
se inyecta. El portal puede importarlas en la integracion.

- validate_credentials        -> access.auth      (R1-01, R1-02)
- register_failed_attempt /
  is_locked                   -> access.lockout   (R1-03)
- evaluate_access             -> access.authz     (R2-01, R2-02)
- translate_policy            -> access.translate (R2-03)
"""

from .auth import GENERIC_ERROR, AuthResult, validate_credentials
from .authz import AccessDecision, AccessMatrix, Decision, Resource, evaluate_access
from .lockout import LoginGuard
from .passwords import hash_password, verify_password
from .translate import Client, PolicyEntry, effective_actions, translate_policy

__all__ = [
    "AccessDecision", "AccessMatrix", "AuthResult", "Client", "Decision", "GENERIC_ERROR",
    "LoginGuard", "PolicyEntry", "Resource", "effective_actions", "evaluate_access",
    "hash_password", "translate_policy", "validate_credentials", "verify_password",
]
