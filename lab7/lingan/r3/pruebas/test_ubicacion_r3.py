"""Validador de identidad de R3: ubicación del origen en el switch (verified_port).

Complementa las 5 unitarias de check_binding (test_binding.py: IP, MAC y puerto contra la concesión).
Aquí se prueba la segunda mitad del vínculo: que Floodlight ubique la MAC en un único punto,
en el switch y puerto del inventario, y con una ubicación reciente. La antigüedad máxima
(device_max_age_s) es el cambio de A3: 300 s por omisión y 3600 s en el perfil G2.

Datos sintéticos (MAC de documentación); no toca la red ni Floodlight.
Uso, desde esta carpeta:
    python -m unittest -v test_ubicacion_r3
El código de R3 se busca en R3_SRC; si no está definida, en PROYECTOSDN/sdn-r3
(en la VM app: R3_SRC=/opt/sdn-p03 para probar el código desplegado).
"""
import os
import sys
import unittest
from pathlib import Path

SRC = os.environ.get("R3_SRC") or str(Path(__file__).resolve().parents[4] / "sdn-r3")
sys.path.insert(0, SRC)

from r3_access import Access, verified_port  # noqa: E402

SW2 = "00:00:00:00:00:00:00:02"
MAC = "02:00:00:00:00:03"
AHORA = 1_800_000_000
LIMITE_G2 = 3600


def floodlight(*dispositivos):
    """Simula GET /wm/device/ del Device Manager de Floodlight."""
    return lambda ruta: {"devices": list(dispositivos)} if ruta == "/wm/device/" else None


def dispositivo(visto_hace_s, puntos=((SW2, 5),), mac=MAC):
    return {"mac": [mac], "lastSeen": int((AHORA - visto_hace_s) * 1000),
            "attachmentPoint": [{"switchDPID": s, "port": p, "errorStatus": None} for s, p in puntos]}


class UbicacionDelOrigen(unittest.TestCase):
    h3 = Access(mac=MAC, switch=SW2, port=5)

    def verificar(self, *dispositivos, limite=LIMITE_G2):
        return verified_port(floodlight(*dispositivos), self.h3, AHORA, limite)

    def test_1_ubicacion_reciente_y_coincidente_es_verificable(self):
        """Visto hace 60 s en sw2 puerto 5, como dice el inventario: origen verificable."""
        self.assertTrue(self.verificar(dispositivo(60)))

    def test_2_ubicacion_vencida_no_es_verificable(self):
        """La misma ubicación, pero vista hace 2 h (más de 3600 s): R3 no bloquea."""
        self.assertFalse(self.verificar(dispositivo(7200)))

    def test_3_el_limite_configurado_decide_entre_reciente_y_vencida(self):
        """Visto hace 900 s: vencida con 300 s (antes de A3); reciente con 3600 s (perfil G2)."""
        self.assertFalse(self.verificar(dispositivo(900), limite=300))
        self.assertTrue(self.verificar(dispositivo(900), limite=3600))

    def test_4_ubicacion_ambigua_no_es_verificable(self):
        """Floodlight ubica la MAC en dos puntos a la vez: ubicación ambigua, sin bloqueo."""
        self.assertFalse(self.verificar(dispositivo(60, puntos=((SW2, 5), (SW2, 4)))))

    def test_5_puerto_distinto_al_inventario_no_es_verificable(self):
        """La MAC aparece en el puerto 4 de sw2 y el inventario dice 5: sin bloqueo."""
        self.assertFalse(self.verificar(dispositivo(60, puntos=((SW2, 4),))))

    def test_6_origen_que_floodlight_no_conoce_no_es_verificable(self):
        """Floodlight no tiene la MAC (falta el puerto observado): sin bloqueo."""
        self.assertFalse(self.verificar(dispositivo(60, mac="02:00:00:00:00:99")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
