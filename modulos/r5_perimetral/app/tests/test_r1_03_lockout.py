"""R1-03 register_failed_attempt / is_locked: bloqueo al llegar a N fallos."""
import unittest
from datetime import datetime, timedelta, timezone

from access import LoginGuard

T0 = datetime(2026, 11, 19, 19, 0, tzinfo=timezone.utc)
H1, H2 = "192.168.10.1", "192.168.10.2"


def fail(guard, n, user="est01", ip=H1, start=T0, step=timedelta(seconds=10)):
    for i in range(n):
        guard.register_failed_attempt(user, ip, start + i * step)
    return start + (n - 1) * step


class Lockout(unittest.TestCase):
    def test_1_2_1_lock_at_exactly_n(self):
        """1.2.1 Limite (R1-03): con N-1 fallos la cuenta sigue habilitada; al N-esimo queda bloqueada."""
        guard = LoginGuard()  # N = 8 en 15 minutos, igual que el portal
        last = fail(guard, 7)
        self.assertFalse(guard.is_locked(last, username="est01"))
        guard.register_failed_attempt("est01", H1, last + timedelta(seconds=10))
        self.assertTrue(guard.is_locked(last + timedelta(seconds=10), username="est01"))

    def test_1_2_2_unlocks_after_window(self):
        """1.2.2 Limite: pasados 15 minutos desde los fallos, la cuenta vuelve a estar habilitada."""
        guard = LoginGuard()
        last = fail(guard, 8)
        self.assertTrue(guard.is_locked(last, username="est01"))
        self.assertFalse(guard.is_locked(T0 + timedelta(minutes=15, seconds=71), username="est01"))

    def test_1_2_3_account_locked_from_any_terminal(self):
        """1.2.3 Normal: los fallos de una cuenta desde varios terminales suman (bloqueo por cuenta)."""
        guard = LoginGuard()
        fail(guard, 4, ip=H1)
        last = fail(guard, 4, ip=H2, start=T0 + timedelta(minutes=1))
        self.assertTrue(guard.is_locked(last, username="est01"))
        self.assertFalse(guard.is_locked(last, terminal_ip=H1))  # cada terminal solo tiene 4

    def test_1_2_4_terminal_locked_for_password_spraying(self):
        """1.2.4 Normal: un terminal que prueba muchas cuentas queda bloqueado (regla actual del portal)."""
        guard = LoginGuard()
        for i in range(8):
            guard.register_failed_attempt(f"usuario{i}", H1, T0 + timedelta(seconds=i))
        now = T0 + timedelta(seconds=8)
        self.assertTrue(guard.is_locked(now, username="otro", terminal_ip=H1))
        self.assertFalse(guard.is_locked(now, username="usuario0"))

    def test_1_2_5_other_accounts_unaffected(self):
        """1.2.5 Falso positivo: el bloqueo de una cuenta no afecta a otra desde otro terminal."""
        guard = LoginGuard()
        last = fail(guard, 8)
        self.assertFalse(guard.is_locked(last, username="doc01", terminal_ip=H2))


if __name__ == "__main__":
    unittest.main()
