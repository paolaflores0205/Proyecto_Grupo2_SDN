# Pantalla testigo R3 (segunda laptop)

Muestra **en vivo**, desde una segunda laptop conectada por **SSH** al VNRT, que el
ataque lanzado desde el **celular** está pegando de verdad — igual que en el examen
final, cuando corríamos los `ver_*.sh` y mirábamos qué pasaba.

Todo es **solo lectura, con llave SSH, sin sudo**. Reutiliza los mismos scripts del
examen (`~/r3_demo/ver_*.sh`, ya presentes en los hosts).

## Qué se ve

En **una sola ventana**, cada línea etiquetada y con color:

| Etiqueta | Dónde corre | Qué muestra |
|---|---|---|
| `[R3-INCID]` (amarillo) | app (`:5810`) | Cada **detección** de R3: amenaza, origen → destino, acción, latencia alerta→regla. |
| `[R3-REGLAS]` (rojo) | controlador (`:5800`) | La **regla DROP** de R3 (prioridad 30000) en sw2/sw3: segundos restantes y paquetes descartados. |
| `[PORTAL-hX]` (cyan) | h2/h3 (`:5812`/`:5813`) | El **portal** desde cada host (`000` = sin respuesta = ese host está bloqueado). |

Así, cuando el celular lanza un escaneo desde h3, en la pantalla verás, en segundos:
el **incidente** detectado → la **regla DROP** aparecer en sw2 → el **portal de h3**
cayendo a `000`. Esa es la prueba de que el ataque y la mitigación son reales.

## Requisitos en la segunda laptop

1. **SSH** disponible:
   - Windows → Git for Windows (trae `ssh` y `bash`), o WSL.
   - Linux/Mac → ya lo tienen.
2. La **misma llave SSH** del lab y poder alcanzar `10.20.12.231` (prueba:
   `ssh -p 5810 ubuntu@10.20.12.231 hostname`).
3. Los `~/r3_demo/ver_*.sh` presentes en los hosts (ya estaban en el examen).

## Cómo usarla

**Windows (Git Bash):** doble clic a `Pantalla-Testigo.cmd`.

**Linux / Mac / WSL / Git Bash:**

```bash
bash pantalla_testigo.sh          # detecciones + reglas + portal de h3 y h2
bash pantalla_testigo.sh h3       # solo el host atacante h3
```

`Ctrl+C` para salir (cierra todas las sesiones SSH).

### Variables opcionales

- `JUMP` — usuario@host del jump (por defecto `ubuntu@10.20.12.231`).

```bash
JUMP=ubuntu@10.20.12.231 bash pantalla_testigo.sh
```

## Puertos usados (DNAT del jump host, los mismos del examen)

| Nodo | Puerto |
|---|---|
| Controlador (Floodlight) | 5800 |
| app (receptor R3) | 5810 |
| h1 / h2 / h3 | 5811 / 5812 / 5813 |

## Notas

- No lanza ataques ni toca la red: **solo observa**. El ataque se dispara desde el
  celular (con el check de "ataque real" marcado y el runner reiniciado).
- Si prefieres el formato de **varias terminales** (estilo examen, una ventana por
  monitor) en vez de una sola ventana combinada, se puede añadir un modo con `tmux`.
