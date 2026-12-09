"""Datos de prueba de la medición de tráfico.

REAL_SW2 es una respuesta real de Floodlight 1.2 para sw2 (22/11/2026), recortada a tres
puertos: p1 troncal, 'local' (bridge) y p6 espejo GRE (receiveDropped = -1: no soportado).
"""
from medicion import PortSample

SW2 = "00:00:00:00:00:00:00:02"
SW1 = "00:00:00:00:00:00:00:01"
SW5 = "00:00:00:00:00:00:00:05"

REAL_SW2 = {"port_reply": [{"version": "OF_13", "port": [
    {"portNumber": "1", "receivePackets": "261424", "transmitPackets": "494738", "receiveBytes": "123924276",
     "transmitBytes": "712899242", "receiveDropped": "0", "transmitDropped": "0", "receiveErrors": "0",
     "transmitErrors": "0", "durationSec": "267988", "durationNsec": "723000000"},
    {"portNumber": "local", "receivePackets": "716", "transmitPackets": "0", "receiveBytes": "47256",
     "transmitBytes": "0", "durationSec": "634679", "durationNsec": "22000000"},
    {"portNumber": "6", "receivePackets": "0", "transmitPackets": "1431729", "receiveBytes": "0",
     "transmitBytes": "969358385", "receiveDropped": "-1", "transmitDropped": "-1",
     "durationSec": "267990", "durationNsec": "0"}]}]}

INVENTORY = {"switches": {
    SW1: {"borde": {}, "troncal": ["1", "3"], "espejo": []},
    SW2: {"borde": {"3": "h1", "4": "h2"}, "troncal": ["1"], "espejo": ["6"]},
    SW5: {"borde": {"4": "app"}, "troncal": ["1"], "espejo": ["6"]},
}}


def sample(dpid=SW2, port="3", rx=0, tx=0, rxp=0, txp=0, dur=100.0, at=0.0):
    return PortSample(dpid, port, rx, tx, rxp, txp, dur, at)
