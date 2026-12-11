"""Datos ficticios para las pruebas de R1 y R2 (nunca la base de datos de la maqueta)."""
from access import AccessMatrix, Resource, hash_password

TEST_PASSWORD = "Clave-de-prueba-2026"


class MemoryUserStore:
    """Sustituto de las tablas users + roles del portal."""

    def __init__(self):
        self.users = {
            "est01": {"id": 101, "password_hash": hash_password(TEST_PASSWORD), "role": "Estudiante", "active": True},
            "doc01": {"id": 201, "password_hash": hash_password(TEST_PASSWORD, method="pbkdf2:sha256:1000"),
                      "role": "Docente", "active": True},
            "baja01": {"id": 301, "password_hash": hash_password(TEST_PASSWORD), "role": "Estudiante", "active": False},
        }
        self.lookups = []

    def get_user(self, username):
        self.lookups.append(username)
        return self.users.get(username)


LMS = Resource("lms", "192.168.10.101", 443)
NOTAS = Resource("notas", "192.168.10.102", 443, privileged=True, protection="intermedia")
CONSOLA = Resource("consola_dti", "192.168.0.20", 8443, privileged=True, protection="critica")


def make_matrix(extra_permissions=()):
    return AccessMatrix(
        roles=["Estudiante", "Docente", "Administrador DTI"],
        resources=[LMS, NOTAS, CONSOLA],
        permissions=[("Estudiante", "lms", True), ("Docente", "lms", True), ("Docente", "notas", True),
                     ("Administrador DTI", "consola_dti", True), *extra_permissions],
    )
