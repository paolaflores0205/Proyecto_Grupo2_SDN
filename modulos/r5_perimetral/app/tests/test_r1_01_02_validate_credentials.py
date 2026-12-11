"""R1-01 y R1-02 validate_credentials: usuario valido admitido; invalidos rechazados igual."""
import unittest

from access import GENERIC_ERROR, hash_password, validate_credentials, verify_password

from .access_helpers import TEST_PASSWORD, MemoryUserStore

try:
    from werkzeug.security import generate_password_hash
except ImportError:  # en la PC no esta instalado; en la VM app si
    generate_password_hash = None


class ValidCredentials(unittest.TestCase):
    def test_1_1_1_valid_user_gets_id_and_role(self):
        """1.1.1 Normal (R1-01): un usuario activo con clave correcta obtiene su id y su rol."""
        result = validate_credentials(MemoryUserStore(), "est01", TEST_PASSWORD)
        self.assertTrue(result.ok)
        self.assertEqual((result.user_id, result.role), (101, "Estudiante"))

    def test_1_1_3_username_is_normalized(self):
        """1.1.3 Limite: el usuario se compara en minusculas y sin espacios, como en el portal."""
        result = validate_credentials(MemoryUserStore(), "  DOC01 ", TEST_PASSWORD)
        self.assertEqual((result.ok, result.role), (True, "Docente"))


class InvalidCredentials(unittest.TestCase):
    def test_1_1_2_all_invalid_attempts_rejected_alike(self):
        """1.1.2 Invalido (R1-02): clave erronea, usuario inexistente, vacios e inyeccion -> mismo rechazo."""
        store = MemoryUserStore()
        cases = [("est01", "clave-equivocada"), ("noexiste", TEST_PASSWORD), ("", ""), ("est01", ""),
                 ("", TEST_PASSWORD), ("' OR '1'='1", "' OR '1'='1"), ("est01' --", TEST_PASSWORD),
                 (None, None), ("est01", "x" * 257)]
        for user, pwd in cases:
            with self.subTest(user=user, pwd=str(pwd)[:20]):
                result = validate_credentials(store, user, pwd)
                self.assertFalse(result.ok)
                self.assertIsNone(result.role)
                self.assertIsNone(result.user_id)
                self.assertEqual(result.message, GENERIC_ERROR)

    def test_1_1_4_inactive_user_rejected(self):
        """1.1.4 Invalido: una cuenta desactivada con la clave correcta se rechaza con el mismo mensaje."""
        result = validate_credentials(MemoryUserStore(), "baja01", TEST_PASSWORD)
        self.assertEqual((result.ok, result.message), (False, GENERIC_ERROR))

    def test_1_1_5_injection_never_reaches_the_store(self):
        """1.1.5 Invalido: un usuario con caracteres de SQL se rechaza antes de consultar la base."""
        store = MemoryUserStore()
        validate_credentials(store, "' OR '1'='1", "x")
        validate_credentials(store, "noexiste", "x")
        self.assertEqual(store.lookups, ["noexiste"])


class PasswordHashes(unittest.TestCase):
    def test_1_1_6_malformed_hash_is_false(self):
        """1.1.6 Invalido: un hash dañado o de metodo desconocido nunca autentica ni lanza excepcion."""
        for stored in ("", "sin-separadores", "md5$sal$abc", "scrypt:x:y:z$sal$abc", None):
            with self.subTest(stored=stored):
                self.assertFalse(verify_password(stored, TEST_PASSWORD))

    @unittest.skipIf(generate_password_hash is None, "Werkzeug no instalado (se ejecuta en la VM app)")
    def test_1_1_7_compatible_with_werkzeug_hashes(self):
        """1.1.7 Integracion: verifica hashes creados por Werkzeug, el formato real de la base del portal."""
        for method in ("scrypt", "pbkdf2:sha256:1000"):
            with self.subTest(method=method):
                stored = generate_password_hash(TEST_PASSWORD, method=method)
                self.assertTrue(verify_password(stored, TEST_PASSWORD))
                self.assertFalse(verify_password(stored, "otra"))
        self.assertTrue(verify_password(hash_password(TEST_PASSWORD), TEST_PASSWORD))


if __name__ == "__main__":
    unittest.main()
