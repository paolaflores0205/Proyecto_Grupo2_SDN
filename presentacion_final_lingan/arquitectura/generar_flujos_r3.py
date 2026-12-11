#!/usr/bin/env python3
"""Genera los diagramas de secuencia de las pruebas de R3 con el estilo de la diapositiva de R4.

Uso: python generar_flujos_r3.py   (escribe r3_prueba1_flujo.html y r3_prueba2_flujo.html)
"""
from html import escape
from pathlib import Path

W = 1600
LANES = {  # clave: (x, título, subtítulo, color de cabecera)
    "t": (110, "Testigo", "(h1)", "#1f3c88"),
    "a": (340, "Atacante", "(h3)", "#1f3c88"),
    "s": (570, "Switch acceso", "(sw2)", "#1f3c88"),
    "p": (800, "Portal", "(app :443)", "#1f3c88"),
    "i": (1030, "Suricata IDS", "(VM ids)", "#1f3c88"),
    "r": (1260, "Módulo R3", "(VM app)", "#b3261e"),
    "f": (1490, "Floodlight", "(VM ctrl)", "#6a3fb5"),
}
COL = {"azul": "#2a5bd7", "turq": "#1aa3a3", "rojo": "#c62828", "morado": "#7b4fc9", "verde": "#2e9e57", "gris": "#5b6472"}
BAND = {  # relleno, borde, texto
    "azul": ("#eaf1fb", "#9db8e6", "#1f3c88"),
    "morado": ("#f2ecfb", "#bba5e3", "#4b2c8f"),
    "rojo": ("#fdeceb", "#e7a19a", "#9c1f17"),
    "verde": ("#eaf6ee", "#9bd0ad", "#1d6b3a"),
}


def t(x, y, s, size=12.5, color="#1d2330", anchor="middle", weight="400", halo=True):
    h = ' stroke="#ffffff" stroke-width="5" stroke-linejoin="round" paint-order="stroke"' if halo else ""
    return (f'<text x="{x}" y="{y}" text-anchor="{anchor}" font-size="{size}" font-weight="{weight}" '
            f'fill="{color}"{h}>{escape(s)}</text>')


def render(spec):
    out = []
    H = spec["alto"]
    fin_vidas = H - 70
    out.append(f'<svg viewBox="0 0 {W} {H}" role="img" aria-label="{escape(spec["titulo"])}" '
               f'font-family="Arial, Segoe UI, sans-serif">')
    out.append("<defs>" + "".join(
        f'<marker id="m-{k}" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" '
        f'orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="{c}"/></marker>' for k, c in COL.items()) + "</defs>")
    out.append(f'<rect width="{W}" height="{H}" fill="#ffffff"/>')
    out.append(t(24, 40, spec["titulo"], 23, "#1d2330", "start", "700", False))
    out.append(t(24, 64, "Datos en azul · Copia al IDS en turquesa · Alerta y bloqueo en rojo · "
                 "Control REST / OpenFlow en morado · Tráfico legítimo en verde", 12.5, COL["gris"], "start", "400", False))
    # carriles
    for k, (x, nom, sub, c) in LANES.items():
        nom = spec.get("nombres", {}).get(k, nom)
        sub = spec.get("subtitulos", {}).get(k, sub)
        out.append(f'<line x1="{x}" y1="140" x2="{x}" y2="{fin_vidas}" stroke="#c5cbd6" stroke-width="1.25" stroke-dasharray="3 4"/>')
        out.append(f'<rect x="{x - 95}" y="88" width="190" height="52" rx="7" fill="{c}"/>')
        out.append(t(x, 110, nom, 14.5, "#ffffff", "middle", "700", False))
        out.append(t(x, 128, sub, 12.5, "#ffffff", "middle", "400", False))
    # elementos
    for e in spec["pasos"]:
        kind = e[0]
        if kind == "fase":
            _, y, color, texto = e
            f, b, tc = BAND[color]
            out.append(f'<rect x="20" y="{y}" width="{W - 40}" height="26" rx="5" fill="{f}" stroke="{b}" stroke-width="1.25"/>')
            out.append(t(34, y + 18, texto, 13, tc, "start", "700", False))
        elif kind == "msg":
            _, y, de, a, color, texto, *resto = e
            opc = resto[0] if resto else {}
            x1, x2 = LANES[de][0], LANES[a][0]
            dash = ' stroke-dasharray="7 5"' if opc.get("punteada") else ""
            fin = x2 - (6 if x2 > x1 else -6)
            if opc.get("corte"):
                fin = x2 - (14 if x2 > x1 else -14)
            out.append(f'<line x1="{x1}" y1="{y}" x2="{fin}" y2="{y}" stroke="{COL[color]}" stroke-width="2"{dash}'
                       + ("" if opc.get("corte") else f' marker-end="url(#m-{color})"') + "/>")
            if opc.get("corte"):
                cx = x2
                out.append(f'<path d="M{cx - 9} {y - 9}L{cx + 9} {y + 9}M{cx + 9} {y - 9}L{cx - 9} {y + 9}" '
                           f'stroke="{COL["rojo"]}" stroke-width="3" stroke-linecap="round"/>')
            ax = opc.get("x", (x1 + x2) / 2)
            out.append(t(ax, y - 8, texto, 13, COL[color] if color != "azul" else "#1f3c88",
                         opc.get("ancla", "middle"), "700"))
            if opc.get("nota"):
                out.append(t(ax, y + 18, opc["nota"], 12, COL["gris"], opc.get("ancla", "middle"), "400"))
        elif kind == "caja":
            _, y, x1, x2, color, lineas = e
            alto = 14 + 18 * len(lineas)
            out.append(f'<rect x="{x1}" y="{y}" width="{x2 - x1}" height="{alto}" rx="7" fill="#ffffff" '
                       f'stroke="{COL[color]}" stroke-width="1.75"/>')
            for n, ln in enumerate(lineas):
                out.append(t((x1 + x2) / 2, y + 21 + 18 * n, ln, 13, "#1d2330", "middle", "700" if n == 0 else "400", False))
    # leyenda
    ly = H - 30
    out.append(f'<line x1="20" y1="{ly - 26}" x2="{W - 20}" y2="{ly - 26}" stroke="#dfe3e8"/>')
    items = [("azul", False, "Tráfico de datos"), ("turq", True, "Copia al IDS (GRE)"), ("rojo", True, "Alerta / bloqueo DROP"),
             ("morado", False, "Control REST / OpenFlow"), ("verde", False, "Tráfico legítimo (200 OK)")]
    for n, (c, punt, nom) in enumerate(items):
        x = 30 + n * 312
        dash = ' stroke-dasharray="7 5"' if punt else ""
        out.append(f'<line x1="{x}" y1="{ly - 4}" x2="{x + 44}" y2="{ly - 4}" stroke="{COL[c]}" stroke-width="2.5"{dash}/>')
        out.append(t(x + 54, ly, nom, 13, "#1d2330", "start", "400", False))
    out.append("</svg>")
    return "\n".join(out)


def pagina(spec, svg):
    return f"""<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{escape(spec["pestana"])}</title>
<meta name="claude:search" content="Diagrama de secuencia de una prueba de seguridad en una red SDN: carriles por componente (host, switch, portal, IDS, módulo de respuesta y controlador), fases de color y mensajes numerados desde el ataque hasta el bloqueo y la recuperación. Parecido a un diagrama de secuencia UML.">
<style>
/*
VOICE: técnico y sobrio, igual que la diapositiva de R4 del grupo.
IDEA: el diagrama de secuencia de un informe de pruebas.
PICTURE: el diagrama completo a todo el ancho.
COLOUR and TYPE: cabeceras azul marino, módulo en rojo, controlador en morado; Arial.
LAYOUT: una sola figura sobre blanco.
*/
:root{{color-scheme:light dark;--bg:light-dark(#eceef1,#15171b)}}
:root[data-theme=light]{{color-scheme:light}}:root[data-theme=dark]{{color-scheme:dark}}
*{{box-sizing:border-box;min-width:0}}
body{{margin:0;background:var(--bg);overflow-x:clip}}
figure{{margin:0 auto;max-width:{W}px;background:#fff}}
figure svg{{display:block;width:100%;height:auto}}
</style>
</head>
<body>
<figure>
{svg}
</figure>
</body>
</html>
"""


PRUEBA2 = {
    "archivo": "r3_prueba2_flujo.html",
    "pestana": "R3 · Prueba 2 · Todos a uno",
    "titulo": "Prueba 2 (R3) — Flujo de «todos a uno»: bloqueo selectivo por origen",
    "alto": 896,
    "nombres": {"a": "Atacantes"},
    "subtitulos": {"a": "(h2 / h3)"},
    "pasos": [
        ("fase", 158, "azul", "FASE 1 — Ataque coordinado y alerta"),
        ("msg", 222, "a", "p", "azul", "1. h2 y h3 abren 80 conexiones HTTPS cada uno al portal en 10 s"),
        ("msg", 266, "s", "i", "turq", "2. sw2 copia el tráfico al IDS por GRE (t5tx31 → t5rx31)", {"punteada": True}),
        ("msg", 310, "i", "r", "rojo", "3. Suricata alerta y el colector envía los EVE por mTLS :9443", {"punteada": True}),
        ("fase", 334, "morado", "FASE 2 — Correlación y verificación de identidad en R3"),
        ("caja", 376, 960, 1560, "rojo", ["4. R3 agrupa por servicio: h2 y h3 superan 30 conexiones",
                                          "cada uno en 10 s → un solo incidente ataque_coordinado"]),
        ("msg", 462, "r", "f", "morado", "5. Consulta DeviceManager (+ Kea)"),
        ("msg", 496, "f", "r", "morado", "h2 en sw2 p4 · h3 en sw2 p5 ✓", {"punteada": True}),
        ("fase", 518, "rojo", "FASE 3 — Mitigación selectiva en sw2: una regla por origen"),
        ("msg", 580, "r", "f", "morado", "6. R3 pide 2 DROP prio 30000 por mTLS :9444 · 30 s (60 s si reincide)",
         {"x": 1484, "ancla": "end"}),
        ("msg", 624, "f", "s", "morado", "7. Floodlight instala DROP en sw2 p4 (h2) y sw2 p5 (h3) · OpenFlow 1.3"),
        ("msg", 668, "a", "s", "rojo", "8. sw2 descarta a h2 y h3",
         {"corte": True, "nota": "los bots ven 30–50 de 80 respondidas", "x": 440}),
        ("fase", 700, "verde", "FASE 4 — Continuidad del portal y vencimiento"),
        ("msg", 756, "t", "p", "verde", "9. h1 (testigo) sigue entrando al portal: HTTP 200 durante todo el bloqueo"),
        ("caja", 784, 520, 1560, "verde", ["10. Al cumplirse el hard_timeout, sw2 borra las reglas solo · el incidente queda en incidentes.jsonl"]),
    ],
}

PRUEBA1 = {
    "archivo": "r3_prueba1_flujo.html",
    "pestana": "R3 · Prueba 1 · Escaneo",
    "titulo": "Prueba 1 (R3) — Flujo de escaneo de puertos: bloqueo y recuperación",
    "alto": 950,
    "pasos": [
        ("fase", 158, "azul", "FASE 1 — Escaneo y alerta"),
        ("msg", 222, "a", "p", "azul", "1. h3 prueba 40 puertos TCP del portal (9000–9039) en ~1 s"),
        ("msg", 266, "s", "i", "turq", "2. sw2 copia el tráfico al IDS por GRE (t5tx31 → t5rx31)", {"punteada": True}),
        ("msg", 310, "i", "r", "rojo", "3. Suricata alerta y el colector envía los EVE por mTLS :9443", {"punteada": True}),
        ("fase", 334, "morado", "FASE 2 — Detección del patrón y verificación de identidad en R3"),
        ("caja", 376, 960, 1560, "rojo", ["4. R3 cuenta puertos distintos por origen: h3 tocó",
                                          "≥20 puertos del mismo host en 10 s → escaneo_puertos"]),
        ("msg", 462, "r", "f", "morado", "5. Consulta DeviceManager (+ Kea)"),
        ("msg", 496, "f", "r", "morado", "h3 = …e0:26:a7 en sw2 p5 ✓", {"punteada": True}),
        ("fase", 518, "rojo", "FASE 3 — Mitigación en el puerto del atacante"),
        ("msg", 580, "r", "f", "morado", "6. R3 pide un DROP prio 30000 por mTLS :9444 · 30 s",
         {"x": 1484, "ancla": "end"}),
        ("msg", 624, "f", "s", "morado", "7. Floodlight instala DROP en sw2 p5 (solo h3) · OpenFlow 1.3"),
        ("msg", 668, "a", "s", "rojo", "8. h3 pierde el portal",
         {"corte": True, "nota": "alertas repetidas → mitigacion_activa", "x": 440}),
        ("fase", 700, "verde", "FASE 4 — Continuidad y recuperación"),
        ("msg", 756, "t", "p", "verde", "9. h1 (testigo) sigue entrando al portal: HTTP 200"),
        ("caja", 784, 520, 1560, "verde", ["10. A los 30 s vence el hard_timeout y sw2 borra la regla solo · R3 la marca como retirada"]),
        ("msg", 862, "a", "p", "verde", "11. h3 vuelve a entrar al portal: HTTP 200"),
    ],
}

if __name__ == "__main__":
    aqui = Path(__file__).resolve().parent
    for spec in (PRUEBA1, PRUEBA2):
        (aqui / spec["archivo"]).write_text(pagina(spec, render(spec)), encoding="utf-8", newline="\n")
        print("escrito", spec["archivo"])
