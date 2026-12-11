"""R2-01 y R2-02 evaluate_access: PERMIT/DENY por rol y recurso, DENY por defecto."""
import unittest

from access import Decision, evaluate_access

from .access_helpers import make_matrix


class EvaluateAccess(unittest.TestCase):
    def test_2_1_1_admin_permit_teacher_deny(self):
        """2.1.1 Normal / invalido (R2-01): el Administrador DTI accede a la consola; el Docente no, con motivo."""
        m = make_matrix()
        admin = evaluate_access(m, "Administrador DTI", "consola_dti")
        docente = evaluate_access(m, "Docente", "consola_dti")
        self.assertEqual(admin.decision, Decision.PERMIT)
        self.assertEqual(docente.decision, Decision.DENY)
        self.assertEqual(docente.reason, "Rol sin permiso sobre recurso critico")

    def test_2_1_2_unknown_role_or_resource_denied(self):
        """2.1.2 Limite (R2-02): un rol inexistente o un recurso fuera del inventario se deniegan por defecto."""
        m = make_matrix()
        invitado = evaluate_access(m, "Invitado", "lms")
        fuera = evaluate_access(m, "Docente", "servidor_x")
        self.assertEqual((invitado.decision, invitado.reason), (Decision.DENY, "Rol no registrado"))
        self.assertEqual((fuera.decision, fuera.reason), (Decision.DENY, "Recurso fuera del inventario"))

    def test_2_1_3_explicit_deny_beats_permit_in_matrix(self):
        """2.1.3 Normal: si la matriz tiene un permiso y una denegacion para el mismo par, gana la denegacion."""
        m = make_matrix(extra_permissions=[("Docente", "notas", False)])
        result = evaluate_access(m, "Docente", "notas")
        self.assertEqual((result.decision, result.reason), (Decision.DENY, "Denegado explicitamente en la matriz"))

    def test_2_1_4_least_privilege(self):
        """2.1.4 Normal: el Estudiante solo accede al LMS; ni a notas ni a la consola."""
        m = make_matrix()
        got = {r: evaluate_access(m, "Estudiante", r).decision for r in ("lms", "notas", "consola_dti")}
        self.assertEqual(got, {"lms": Decision.PERMIT, "notas": Decision.DENY, "consola_dti": Decision.DENY})


if __name__ == "__main__":
    unittest.main()
