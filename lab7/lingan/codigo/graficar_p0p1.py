"""Figura de P0 frente a P1 a partir de la serie y la comparación de medir_vnrt (se ejecuta en la PC).

  python graficar_p0p1.py serie.json comparacion.json fig_p0_p1.png

Requiere matplotlib. Solo dibuja: no recalcula nada.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402

SURFACE, INK, INK2, MUTED = "#fcfcfb", "#0b0b0b", "#52514e", "#898781"
P0_COLOR, P1_COLOR = "#2a78d6", "#eb6834"   # posiciones 1 y 2 de la paleta categórica
LABELS = {"reposo": "Reposo", "rafaga": "Ráfaga", "sostenida": "Carga sostenida"}


def main(serie_path: str, comparacion_path: str, out_path: str) -> int:
    serie = json.loads(Path(serie_path).read_text(encoding="utf-8"))
    comp = json.loads(Path(comparacion_path).read_text(encoding="utf-8"))
    pts = [p for p in serie["puntos"] if p["estado"] == "ok"]
    t = [0.0] + [p["t"] for p in pts]
    p0 = [pts[0]["p0_bps"] / 1e3] + [p["p0_bps"] / 1e3 for p in pts]
    p1 = [pts[0]["p1_bps"] / 1e3] + [p["p1_bps"] / 1e3 for p in pts]
    umbral = comp["umbral_bps"] / 1e3

    fig, ax = plt.subplots(figsize=(10, 4.4), dpi=150)
    fig.patch.set_facecolor(SURFACE)
    ax.set_facecolor(SURFACE)
    top = max(p0) * 1.12
    for name, w in comp["ventanas"].items():
        ax.axvspan(w["desde_s"], w["hasta_s"], color="#f0efec", zorder=0, lw=0)
        ax.text((w["desde_s"] + w["hasta_s"]) / 2, top * 0.97, LABELS.get(name, name), ha="center", va="top",
                fontsize=9, color=INK2)
    ax.step(t, p0, where="pre", color=P0_COLOR, lw=1.5, label="P0: tasa directa de cada intervalo (2 s)", zorder=3)
    ax.plot(t, p1, color=P1_COLOR, lw=1.5, label=f"P1: EWMA con τ = {serie['tau_s']:g} s", zorder=4)
    ax.axhline(umbral, color=MUTED, lw=1, ls=(0, (4, 3)), zorder=2)
    ax.text(1, umbral + top * 0.015, f"Umbral {umbral:g} kbit/s", fontsize=8.5, color=INK2, va="bottom")

    r, s = comp["ventanas"]["rafaga"], comp["ventanas"]["sostenida"]
    ax.annotate(f"P1 llega a {r['pico_p1'] / 1e3:.0f} kbit/s:\nsin alerta", xy=(24.1, r["pico_p1"] / 1e3),
                xytext=(31, 420), fontsize=8.5, color=INK2,
                arrowprops={"arrowstyle": "-", "color": MUTED, "lw": 0.8})
    retraso = f"{s['retraso_p1_s']:.1f}".replace(".", ",")
    ax.annotate(f"P1 cruza {retraso} s\ndespués que P0", xy=(s["primer_cruce_p1"], umbral),
                xytext=(76, 120), fontsize=8.5, color=INK2,
                arrowprops={"arrowstyle": "-", "color": MUTED, "lw": 0.8})

    ax.set_xlim(0, max(t))
    ax.set_ylim(0, top)
    ax.set_xlabel("Tiempo desde el inicio de la serie (s)", color=INK2, fontsize=9)
    ax.set_ylabel("Tasa recibida por h1 (kbit/s)", color=INK2, fontsize=9)
    ax.tick_params(colors=MUTED, labelcolor=INK2, labelsize=8.5)
    for side in ("top", "right"):
        ax.spines[side].set_visible(False)
    for side in ("left", "bottom"):
        ax.spines[side].set_color(MUTED)
    ax.grid(axis="y", color="#e6e5e0", lw=0.6)
    ax.legend(loc="upper left", bbox_to_anchor=(0.0, 0.9), frameon=False, fontsize=8.5, labelcolor=INK)
    ax.set_title("Medición en sw2 p3 (h1): tasa directa (P0) frente a tasa suavizada (P1)", loc="left",
                 fontsize=10.5, color=INK)
    fig.tight_layout()
    fig.savefig(out_path, facecolor=SURFACE)
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:4]))
