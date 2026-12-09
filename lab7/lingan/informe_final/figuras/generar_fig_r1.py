"""Genera fig_r1_flujo_login.png (diagrama de secuencia del login de R1, sección 4.1)."""
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
from matplotlib.patches import FancyBboxPatch
P = [("Terminal\n(h1)", 0), ("Portal\n(app:443)", 1), ("Floodlight", 2), ("MySQL\nsdn_g2", 3), ("Adaptador\nsdn-r1", 4)]
X = {n.split("\n")[0]: x * 2.2 for n, x in P}
fig, ax = plt.subplots(figsize=(11, 6.6), dpi=150)
ax.set_xlim(-1.2, 10.0); ax.set_ylim(-13.6, 1.4); ax.axis("off")
ink, navy, red = "#1f2937", "#1f3864", "#9b1c1c"
for n, x in P:
    xx = x * 2.2
    ax.add_patch(FancyBboxPatch((xx - 0.8, 0.25), 1.6, 0.95, boxstyle="round,pad=0.02", fc=navy, ec=navy))
    ax.text(xx, 0.72, n, ha="center", va="center", color="white", fontsize=10, fontweight="bold", family="serif")
    ax.plot([xx, xx], [0.2, -13.4], color="#9ca3af", lw=1, ls=(0, (4, 3)))
def msg(y, a, b, t, dash=False):
    xa, xb = X[a], X[b]
    ax.annotate("", xy=(xb, y), xytext=(xa, y), arrowprops=dict(arrowstyle="-|>", color=ink, lw=1.3, ls="--" if dash else "-"))
    ax.text((xa + xb) / 2, y + 0.12, t, ha="center", va="bottom", fontsize=8.6, color=ink, family="serif")
y = -0.5
msg(y, "Terminal", "Portal", "1. GET /"); y -= 0.9
msg(y, "Portal", "Terminal", "2. formulario + token CSRF (cookie de sesión)", True); y -= 0.9
msg(y, "Terminal", "Portal", "3. POST /login (csrf, usuario, contraseña)"); y -= 0.75
ax.text(X["Portal"] + 0.15, y, "4. valida CSRF (400) y terminal registrado (403)", ha="left", va="center", fontsize=8.6, color=ink, family="serif", style="italic")
y -= 0.75
msg(y, "Portal", "Floodlight", "5. ¿IP + MAC en el switch y puerto esperados? (503 si no)"); y -= 0.9
msg(y, "Portal", "MySQL", "6. locks por cuenta y terminal; LoginGuard (429 si ≥ 8 fallos en 900 s)"); y -= 0.9
msg(y, "Portal", "MySQL", "7. usuario + rol; verificación scrypt"); y -= 0.55
ax.add_patch(FancyBboxPatch((X["Terminal"] - 0.9, y - 0.75), X["MySQL"] - X["Terminal"] + 1.8, 0.6, boxstyle="round,pad=0.02", fc="#fdecec", ec=red, lw=0.8))
ax.text(X["Terminal"] - 0.8, y - 0.45, "Si son inválidas: auditoría «invalid» y 401 «Usuario o contraseña inválidos.» (mismo mensaje para todos los casos)", fontsize=8.4, color=red, va="center", family="serif")
y -= 1.55
msg(y, "Portal", "MySQL", "8. revoca sesiones previas del terminal; crea sesión (pendiente, 15 min)"); y -= 0.9
msg(y, "Portal", "Adaptador", "9. {\"action\":\"sync\"} por socket UNIX"); y -= 0.9
msg(y, "Adaptador", "Floodlight", "10. instala y verifica reglas de sesión en sw2 (tablas 10/20/30)"); y -= 0.9
msg(y, "Adaptador", "Portal", "11. ok (si falla: sesión revocada y 503)", True); y -= 0.9
msg(y, "Portal", "MySQL", "12. auditoría «valid_r1»"); y -= 0.9
msg(y, "Portal", "Terminal", "13. 303 → /panel + cookie sdn_portal (Secure, HttpOnly, SameSite=Strict)", True)
plt.tight_layout(pad=0.3)
plt.savefig("fig_r1_flujo_login.png", dpi=150, facecolor="white")
