"""DNS minimo (solo registros A) para el escenario E5, sin dependencias.

Lo usan el servidor falso del exterior (e5_exterior.py) y el cliente de h1 (e5_client.py).
"""
from __future__ import annotations

import random
import socket
import struct
from typing import Dict, List, Optional, Tuple


def encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("ascii")
        if not 0 < len(raw) < 64:
            raise ValueError(f"Etiqueta DNS invalida: {label!r}")
        out += bytes([len(raw)]) + raw
    return out + b"\0"


def decode_name(data: bytes, offset: int) -> Tuple[str, int]:
    """Lee un nombre (con punteros de compresion). Devuelve (nombre, posicion siguiente)."""
    labels, jumped, end, seen = [], False, offset, 0
    while True:
        if offset >= len(data) or seen > 64:
            raise ValueError("Nombre DNS truncado o en bucle")
        length = data[offset]
        seen += 1
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack("!H", data[offset:offset + 2])[0] & 0x3FFF
            if not jumped:
                end = offset + 2
            offset, jumped = pointer, True
            continue
        if length == 0:
            if not jumped:
                end = offset + 1
            return ".".join(labels), end
        labels.append(data[offset + 1:offset + 1 + length].decode("ascii", errors="replace"))
        offset += 1 + length


def build_query(name: str, qid: Optional[int] = None) -> bytes:
    qid = random.randint(0, 0xFFFF) if qid is None else qid
    return struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0) + encode_name(name) + struct.pack("!HH", 1, 1)


def parse_query(data: bytes) -> Tuple[int, str, int]:
    """(id, nombre, tipo) de una consulta."""
    if len(data) < 12:
        raise ValueError("Consulta DNS demasiado corta")
    qid, _flags, qd = struct.unpack("!HHH", data[:6])
    if qd < 1:
        raise ValueError("Consulta sin pregunta")
    name, pos = decode_name(data, 12)
    qtype, _ = struct.unpack("!HH", data[pos:pos + 4])
    return qid, name.lower(), qtype


def build_response(query: bytes, zone: Dict[str, str], ttl: int = 60) -> bytes:
    """Responde A si el nombre (o un padre comodin '*.dominio') esta en la zona; si no, NXDOMAIN."""
    qid, name, qtype = parse_query(query)
    question_end = 12 + len(encode_name(name)) + 4
    question = query[12:question_end]
    ip = zone.get(name)
    if ip is None:
        parts = name.split(".")
        for i in range(1, len(parts)):
            ip = zone.get("*." + ".".join(parts[i:]))
            if ip:
                break
    if ip is None or qtype != 1:
        flags = 0x8183 if ip is None else 0x8180  # NXDOMAIN o respuesta vacia
        return struct.pack("!HHHHHH", qid, flags, 1, 0, 0, 0) + question
    answer = struct.pack("!HHHLH", 0xC00C, 1, 1, ttl, 4) + socket.inet_aton(ip)
    return struct.pack("!HHHHHH", qid, 0x8180, 1, 1, 0, 0) + question + answer


def parse_response(data: bytes) -> Tuple[int, int, List[str]]:
    """(id, rcode, IPs A) de una respuesta."""
    qid, flags, qd, an = struct.unpack("!HHHH", data[:8])
    pos = 12
    for _ in range(qd):
        _, pos = decode_name(data, pos)
        pos += 4
    ips = []
    for _ in range(an):
        _, pos = decode_name(data, pos)
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHLH", data[pos:pos + 10])
        pos += 10
        if rtype == 1 and rdlen == 4:
            ips.append(socket.inet_ntoa(data[pos:pos + 4]))
        pos += rdlen
    return qid, flags & 0x000F, ips
