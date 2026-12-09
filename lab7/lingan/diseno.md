# Medición de tráfico — textos para el informe del Grupo 2 (Lab 7)

Responsable: Luis Lingán. Según el reparto del documento del grupo, le tocan 1.1 (su fila), 1.2 (su párrafo), 1.6.2, 2.1 (su párrafo), 2.6.2, 2.7 (su fila), los anexos y el cierre de su aporte. Cada bloque lleva el número de sección del documento del grupo
(`LAB7-GRUPO2`) donde se pega. Cifras de las ejecuciones del 23/11/2026, 04:44 UTC
(22/11, 23:44 en Lima) y, para la comparación P0/P1, del 24/11/2026, 02:44 UTC (23/11, 21:44 en Lima).
Figuras: `evidencias/fig_medicion_flujo.png` (1.6.2) y `evidencias/fig_p0_p1.png` (2.6.2, caso 4.7).

**Agregado del 24/11:** la revisión del grupo indicó que el reparto también pedía la comparación
P0/P1 con suavizado EWMA (ráfagas frente a tráfico sostenido). Se agregó `medicion/suavizado.py`,
los comandos `serie` y `comparar`, 7 pruebas (4.6.1 a 4.6.7) y 3 casos en VNRT (4.7.1 a 4.7.3).
Los bloques que cambian están marcados con **(actualizado 24/11)**.

---

## 1.1 Tecnologías y restricciones — fila «Medición — Lingan» (actualizado 24/11)

| Componente | Tecnología | Justificación | Restricción |
| :---- | :---- | :---- | :---- |
| Medición — Lingan | Python 3.12 (stdlib: urllib, json, dataclasses), API REST de Floodlight 1.2 (`/wm/core/switch/<dpid>/port/json`, contadores de puerto de OpenFlow 1.3) y Open vSwitch. Pruebas: unittest + trace. | Usa contadores que los switches ya mantienen: no instala agentes en los hosts ni reglas nuevas. El intervalo se toma del reloj del propio switch (`durationSec`), no del momento en que llega la respuesta REST. La tasa suavizada (EWMA) distingue ráfagas de carga sostenida guardando un solo valor por host. | Solo lectura. La resolución es el intervalo entre lecturas (mínimo 0,5 s). Mide por puerto, no por flujo. Depende de un inventario de puertos actualizado (borde, troncal y espejo). La tasa suavizada reacciona con retraso (6 s con τ = 10 s). |

## 1.2 Despliegue y mantenimiento — párrafo de Lingan (va después de «Aporte de coherencia») (actualizado 24/11)

Aporte de medición. En app se ejecuta bajo demanda `~/lab7/lingan/codigo/medir_vnrt.py`, que solo lee por el túnel REST local los contadores de puerto de los cinco switches (`GET /wm/core/switch/<dpid>/port/json`); no instala reglas ni requiere sudo. La carga de ensayo se genera desde h1 con `carga_h1.py`. Para actualizar, se conserva una copia de la versión anterior, se reemplaza `codigo/`, se ejecutan las 25 unitarias y una ventana de 30 s. Si la validación falla, se recupera la copia anterior. Las huellas y los comandos se registran en el Anexo A.

## 1.6.2 Medición de tráfico (actualizado 24/11)

**Responsable:** Lingan

| Elemento | Contenido |
| :---- | :---- |
| Objetivo y criterio | Medir cuánto tráfico envía y recibe cada equipo (bit/s y paquetes/s) a partir de dos lecturas de los contadores de puerto, sin contar dos veces el mismo paquete, y comparar esa tasa directa (P0) con la misma tasa suavizada por EWMA (P1) para distinguir ráfagas cortas de carga sostenida. Aporta el cálculo de tasa de R4-01 (`compute_rate`), el criterio de R5 «consumo de recursos: ancho de banda» (permite medir lo que copian los espejos hacia el IDS) y el de R2 «sobrecarga del sistema». La comparación P0/P1 aporta el criterio de R4-02: un pico momentáneo no debe alertar y un exceso sostenido sí. |
| Funciones y contratos | `parse_port_stats(payload, dpid, taken_at)` en `medicion/contadores.py`: recibe la respuesta de Floodlight y devuelve una muestra por puerto físico; ignora `local` y descarta, con su motivo, contadores negativos, no numéricos o de más de 64 bits. `compute_rate(t0, t1)` en `medicion/tasas.py`: devuelve bit/s y paquetes/s por sentido; nunca divide por cero ni da valores negativos y marca `mismo_instante`, `contador_reiniciado`, `desborde` o `puertos_distintos`. `aggregate(rates, inventory)` en `medicion/agregacion.py`: suma por host solo los puertos de borde (rx = lo que envía, tx = lo que recibe), informa troncales, espejos y puertos desconocidos, y calcula el ingreso a la red y el factor de doble conteo. `read_snapshot(url, dpids)` en `medicion/floodlight_stats.py`: lee los cinco switches; un switch caído queda en `errors` y no detiene la lectura. `ewma_series(samples, tau)` en `medicion/suavizado.py`: convierte la serie de P0 en P1 con α = 1 − e^(−Δt/τ), usando el intervalo real de cada lectura; un intervalo sin tasa conserva el último P1. `compare(points, umbral, inicio, fin)`: informa, por ventana, picos, intervalos sobre el umbral, primer cruce de P0 y de P1, atenuación y retraso. |
| Diagrama | Figura `fig_medicion_flujo.png`: Floodlight entrega dos lecturas (t0 y t1); `parse_port_stats` las valida; `compute_rate` obtiene la tasa por puerto con el reloj del switch; `aggregate` usa el inventario para quedarse con los puertos de borde y descarta troncales y espejos, que repiten el mismo tráfico; el resultado es un JSON por host con el ingreso a la red contado una vez. |
| Despliegue y operación | Herramienta bajo demanda en la VM `app`, en `~/lab7/lingan/codigo`, con Python 3.12.3 y sin sudo: `python3 medir_vnrt.py ventana --segundos 30 --inventario inventario_g2.json --out resultado.json` (o `leer` antes y después de una carga y luego `calcular`). Para P0/P1: `python3 medir_vnrt.py serie --segundos 130 --periodo 2 --tau 10 --host h1 --sentido recibe --inventario inventario_g2.json --out serie.json` y luego `comparar` con un umbral y las ventanas de cada fase. Consulta Floodlight por el túnel REST local (127.0.0.1:8080). Para actualizarla se reemplaza la carpeta `codigo/`, se corren las 25 pruebas y una ventana de 30 s; los hashes SHA-256 están en `resultados/resumen_ejecucion.json`. |
| Fundamento | SPHINX (Dhawan et al., NDSS 2015), secciones IV-C y V-A: lee los STATS_REPLY de los switches y compara los bytes que reporta cada switch a lo largo del camino de un flujo para detectar inconsistencias. Adaptación: en lugar de estadísticas por flujo se usan los contadores de puerto; cada paquete se cuenta una sola vez en su puerto de borde, y la comparación entre puntos del camino (switch frente a la tarjeta del host, h1 frente a app) sirve para comprobar que la medición es consistente. El cálculo de tasa sigue la prueba referencial R4-01 del enunciado del Lab 7. El suavizado usa el promedio móvil exponencial de los gráficos de control (Roberts, 1959), el mismo que TCP aplica al tiempo de ida y vuelta (RFC 6298). Adaptación: el peso α se calcula con el intervalo real entre lecturas (α = 1 − e^(−Δt/τ)), porque las lecturas por REST no llegan a intervalos exactos. |
| Cambios y alcance | Se implementaron la lectura, la tasa, la agregación sin doble conteo y el suavizado EWMA, con 25 pruebas unitarias y de integración simulada (99,7 % de las líneas de `medicion/`). En VNRT se midió el reposo y una carga conocida de h1 al portal: lo que mide sw2 coincide con la tarjeta de h1 con menos de 0,01 % de diferencia, y el tráfico se cuenta una vez aunque cruce tres switches. En la comparación P0/P1, una ráfaga de 3,6 s superó el umbral en P0 pero no en P1, y una carga sostenida lo superó en ambas, con 6 s de retraso en P1. No mide por flujo ni detecta ataques por sí misma: entrega las tasas que usaría R4. |

Figura. Flujo de la medición de tráfico por contadores de puerto.

## 2.1 Metodología y entorno — párrafo de Lingan (va después de «Coherencia») (actualizado 24/11)

Medición. Las unitarias usan una respuesta real de Floodlight y muestras sintéticas con contadores y duraciones conocidos, y se ejecutan en la PC y en app; la integración simulada usa un Floodlight falso por HTTP. En VNRT se compara lo que mide el puerto de h1 en sw2 con los contadores de la tarjeta `ens4` de h1 durante una carga conocida. Se aprueba cuando la diferencia es menor a 0,1 % y el tráfico se cuenta una sola vez. Para P0/P1 se fija antes del ensayo un umbral de 300 kbit/s y se lee cada 2 s mientras h1 genera una ráfaga de 3 s y luego 60 s de carga sostenida; se aprueba si P1 no alerta en la ráfaga y sí en la carga sostenida. Las salidas originales y los comandos figuran en los anexos.

## 2.6.2 Medición de tráfico (actualizado 24/11: se agregan 4.6 y 4.7)

**Responsable:** Lingan

#### 4.1 Lectura de contadores

| Campo | Desarrollo |
| :---- | :---- |
| Número de caso | 4.1.1 a 4.1.3 — Lectura de contadores de puerto (complementario) |
| Tipo de prueba | Unitaria: normal (4.1.1, 4.1.2) e inválido (4.1.3) |
| Objetivos | Verificar que `parse_port_stats()` extrae los contadores de una respuesta real de Floodlight y descarta las entradas dañadas sin lanzar excepciones. |
| Prerrequisitos | Python 3.10 o superior, la carpeta `codigo/` y la respuesta real de sw2 del 22/11/2026 guardada en `tests/helpers.py`. |
| Procedimiento | Ejecutar `python -m unittest tests.test_m4_1_contadores -v` en `codigo/`. 4.1.1 respuesta real (puertos 1, local y 6); 4.1.2 nombres snake_case y sin duración; 4.1.3 cinco respuestas rotas y cinco entradas con contadores negativos, no numéricos, de 2^64, sin puerto o que no son objeto. |
| Resultados esperados | Una muestra por puerto físico, sin `local`, con bytes, paquetes y duración exactos; las entradas dañadas se rechazan con su motivo. |
| Resultado obtenido | PASS (3 de 3). Puerto 1 de sw2: 123 924 276 B recibidos y 712 899 242 B enviados, duración 267 988,723 s. |
| Evidencias | `resultados/unittest_lingan_pc.txt` y `resultados/unittest_lingan_app.txt`. |
| Comentarios u observaciones | El puerto 6 de sw2 es el espejo GRE hacia el IDS: Floodlight informa `receiveDropped = -1` (no soportado) y el lector no lo toma como contador. |

#### 4.2 Cálculo de la tasa (equivalente a R4-01)

| Campo | Desarrollo |
| :---- | :---- |
| Número de caso | 4.2.1 a 4.2.6 — Tasa entre dos lecturas (`compute_rate`) |
| Tipo de prueba | Unitaria: normal (4.2.1, 4.2.6), límite (4.2.2 a 4.2.4) e inválido (4.2.5) |
| Objetivos | Verificar que la tasa en bit/s y paquetes/s es exacta y que los casos especiales del enunciado (mismo instante, contador reiniciado) no detienen la ejecución ni dan valores negativos. |
| Prerrequisitos | Muestras sintéticas con contadores y duraciones conocidos. |
| Procedimiento | `python -m unittest tests.test_m4_2_tasas -v`. 4.2.1 +1 250 000 B en 10 s; 4.2.2 lecturas del mismo instante y separadas 0,2 s; 4.2.3 puerto recreado y contador a cero; 4.2.4 contador de 2^64 − 1000 a 4000; 4.2.5 puertos distintos; 4.2.6 reloj del switch de 4 s frente a 9 s de llegada REST. |
| Resultados esperados | 1 Mbit/s y 100 paquetes/s en 4.2.1; sin tasa en 4.2.2, 4.2.3 y 4.2.5; desborde corregido (5000 B) en 4.2.4; intervalo de 4 s en 4.2.6. |
| Resultado obtenido | PASS (6 de 6). |
| Evidencias | `resultados/unittest_lingan_pc.txt` y `resultados/unittest_lingan_app.txt`. |
| Comentarios u observaciones | El intervalo sale de `durationSec`/`durationNsec` del puerto; así la demora de la API REST no altera la tasa, y una duración menor delata que el puerto se recreó. |

#### 4.3 Agregación por host sin doble conteo

| Campo | Desarrollo |
| :---- | :---- |
| Número de caso | 4.3.1 a 4.3.5 — Agregación por host (`aggregate`, `load_inventory`) |
| Tipo de prueba | Unitaria: normal (4.3.1, 4.3.2), límite (4.3.3, 4.3.4) e inválido (4.3.5) |
| Objetivos | Verificar que cada paquete se cuenta una sola vez y que los puertos que no son de borde no se suman a ningún host. |
| Prerrequisitos | Inventario de prueba con h1 y h2 en sw2, app en sw5, troncales y espejos. |
| Procedimiento | `python -m unittest tests.test_m4_3_agregacion -v`. 4.3.2 simula 1 MB de h1 a app que cruza sw2, sw1 y sw5 y sus copias a los espejos. |
| Resultados esperados | Ingreso de 1 MB frente a 3 MB de la suma ingenua (factor 3); troncal, espejo y desconocido informados; total incompleto si un borde no tiene tasa; inventarios inconsistentes rechazados. |
| Resultado obtenido | PASS (5 de 5). |
| Evidencias | `resultados/unittest_lingan_pc.txt` y `resultados/unittest_lingan_app.txt`. |
| Comentarios u observaciones | Así se evita contar varias veces el mismo tráfico: un paquete entra a la red por un solo puerto de borde, aunque luego pase por troncales y espejos. |

#### 4.4 Integración simulada con Floodlight

| Campo | Desarrollo |
| :---- | :---- |
| Número de caso | 4.4.1 a 4.4.4 — Lector REST y cálculo de punta a punta |
| Tipo de prueba | Integración simulada: contingencia (4.4.1, 4.4.2) y normal (4.4.3, 4.4.4) |
| Objetivos | Verificar el lector contra un Floodlight falso por HTTP, incluido un switch que falla y el controlador apagado. |
| Prerrequisitos | Servidor HTTP local que imita `/wm/core/switch/<dpid>/port/json`. |
| Procedimiento | `python -m unittest tests.test_m4_4_lector -v`. |
| Resultados esperados | Un switch con HTTP 500 queda en errores y los demás se leen; con Floodlight apagado no hay excepción; dos lecturas por la API dan 1 Mbit/s enviados y 2 Mbit/s recibidos para h1. |
| Resultado obtenido | PASS (4 de 4). |
| Evidencias | `resultados/unittest_lingan_pc.txt` y `resultados/unittest_lingan_app.txt`. |
| Comentarios u observaciones | La medición nunca detiene a la red ni a los otros módulos: solo hace consultas GET. |

#### 4.5 Medición en VNRT

| Campo | Desarrollo |
| :---- | :---- |
| Número de caso | 4.5.1 reposo, 4.5.2 carga conocida y 4.5.3 doble conteo |
| Tipo de prueba | Integración real en VNRT, funcional |
| Objetivos | Comprobar que lo que mide el switch coincide con lo que la tarjeta del host dice haber enviado y recibido, y que el tráfico se cuenta una sola vez. |
| Prerrequisitos | Código en `app:~/lab7/lingan/codigo` (hashes en `resultados/resumen_ejecucion.json`), Floodlight con los 5 switches y `carga_h1.py` en h1. Todo sin sudo y solo lectura. |
| Procedimiento | 4.5.1: `medir_vnrt.py ventana --segundos 30`. 4.5.2: `medir_vnrt.py leer` (t0), en h1 `carga_h1.py --peticiones 1500 --hilos 4` (descargas del portal, guarda los contadores de `ens4`), `medir_vnrt.py leer` (t1) y `calcular`. 4.5.3: misma ventana. |
| Resultados esperados | Reposo con lectura completa y sin errores; diferencia menor a 0,1 % entre sw2 p3 y la tarjeta de h1; factor de doble conteo cercano a 3 (h1 → sw2 → sw1 → sw5 → app). |
| Resultado obtenido | PASS. 4.5.1: 30,1 s, 7 hosts con estado ok, máximo 187 bit/s (LLDP de fondo). 4.5.2: 1500/1500 descargas en 123,6 s; h1 envió 2 162 420 B según sw2 frente a 2 162 354 B según su tarjeta (+0,003 %) y recibió 11 538 950 B frente a 11 538 126 B (+0,007 %). 4.5.3: ingreso a la red 13 700 314 B frente a 41 107 054 B de la suma de todos los puertos (factor 3,0004). |
| Evidencias | `evidencias/medicion_reposo-20261123-044420.json`, `evidencias/medicion_carga-20261123-044503.json`, lecturas crudas `..._t0.json` y `..._t1.json`, y `evidencias/carga-20261123-044503_h1.json`. |
| Comentarios u observaciones | En la misma ventana el espejo de sw2 copió 13 710 834 B hacia el IDS (1,002 veces el tráfico de h1; 809 kbit/s): la detección de R5 duplica el ancho de banda del tráfico vigilado en el enlace hacia el sensor. El espejo de sw5 casi no copió (2,8 kB) porque solo replica el puerto del exterior. |

#### 4.6 Tasa suavizada con EWMA (P1) frente a la tasa directa (P0)

| Campo | Desarrollo |
| :---- | :---- |
| Número de caso | 4.6.1 a 4.6.7 — Suavizado EWMA (`alpha_for`, `ewma_series`, `compare`) |
| Tipo de prueba | Unitaria: normal (4.6.1, 4.6.3, 4.6.4), límite (4.6.2, 4.6.6) y contingencia (4.6.5); integración simulada (4.6.7) |
| Objetivos | Verificar que P1 sigue una carga sostenida pero amortigua una ráfaga de un intervalo, que el peso depende del intervalo real y que un intervalo sin dato no rompe la serie. |
| Prerrequisitos | Series sintéticas con lecturas cada 2 s, τ = 10 s y umbral de 0,5 Mbit/s; inventario de prueba para 4.6.7. |
| Procedimiento | `python -m unittest tests.test_m4_6_suavizado -v`. 4.6.2 un intervalo de 1 Mbit/s entre ceros; 4.6.3 quince intervalos seguidos de 1 Mbit/s; 4.6.5 intervalos None, negativo y NaN; 4.6.6 lecturas de 1 s y 3 s frente a una de 4 s; 4.6.7 cinco lecturas de sw2 p3 por `series_from_snapshots`. |
| Resultados esperados | α = 0,1813 con Δt = 2 s; en la ráfaga P0 alerta y P1 no (sube solo el 18 %); con carga sostenida alertan los dos y P1 llega al 95 % a los 3 τ; los intervalos sin dato conservan P1. |
| Resultado obtenido | PASS (7 de 7). Ráfaga: pico de P1 0,18 Mbit/s. Carga sostenida: P0 cruza en t = 4 s y P1 en t = 10 s (6 s después). |
| Evidencias | `resultados/unittest_lingan_pc.txt` y `resultados/unittest_lingan_app.txt`. |
| Comentarios u observaciones | α sale del intervalo del reloj del switch: una lectura que llega tarde pesa lo que corresponde a su intervalo y no como una lectura normal. |

#### 4.7 P0 frente a P1 en VNRT: ráfaga y carga sostenida

| Campo | Desarrollo |
| :---- | :---- |
| Número de caso | 4.7.1 ráfaga, 4.7.2 carga sostenida y 4.7.3 reposo y salida |
| Tipo de prueba | Integración real en VNRT: límite (4.7.1) y funcional (4.7.2 y 4.7.3) |
| Objetivos | Comprobar con tráfico real que la tasa suavizada no alerta por una ráfaga corta y sí por una carga sostenida, como pide R4-02 (pico momentáneo sin alerta, exceso sostenido con alerta). |
| Prerrequisitos | Código en `app:~/lab7/lingan/codigo` (hashes en `resultados/resumen_ejecucion.json`), `carga_h1.py` en h1 y umbral fijado antes del ensayo en 300 kbit/s (cerca del 45 % de lo que h1 recibió con 4 hilos en 4.5.2). |
| Procedimiento | En app: `medir_vnrt.py serie --segundos 130 --periodo 2 --tau 10 --host h1 --sentido recibe`. En h1, a los 20 s: `carga_h1.py --duracion 3 --hilos 4`; a los 60 s: `carga_h1.py --duracion 60 --hilos 4`. Después, `medir_vnrt.py comparar --umbral 300000` con las ventanas reposo (0 a 19 s), ráfaga (20 a 59 s) y sostenida (61 a 122 s). |
| Resultados esperados | Ráfaga: P0 sobre el umbral y P1 no. Carga sostenida: los dos sobre el umbral, P1 con algunos segundos de retraso y cerca del nivel real. Reposo: sin alertas. Bytes del switch iguales a los de la tarjeta de h1. |
| Resultado obtenido | PASS. 66 lecturas sin errores. 4.7.1: 35 descargas en 3,6 s; P0 llegó a 577 kbit/s (2 intervalos sobre el umbral) y P1 a 179 kbit/s (atenuación 0,31), sin alerta. 4.7.2: 688 descargas en 60,3 s; P0 cruzó en t = 62,4 s y P1 en t = 68,5 s (6,0 s después); P1 terminó en 731 kbit/s frente a una media de P0 de 697 kbit/s; el switch contó 5 295 511 B frente a 5 299 364 B de la tarjeta (−0,07 %). 4.7.3: en reposo el pico de P0 fue 626 bit/s, sin alertas; P1 volvió bajo el umbral 9,2 s después del fin de la carga. |
| Evidencias | `evidencias/serie-p0p1-20261124-024402.json`, `comparacion-p0p1-20261124-024402.json`, lecturas crudas `lecturas-p0p1-20261124-024402.json`, cargas de h1 `rafaga-p0p1-20261124-024402.json` y `sostenida-p0p1-20261124-024402.json`, y la figura `fig_p0_p1.png`. |
| Comentarios u observaciones | El suavizado cambia rapidez por estabilidad: con τ = 10 s ignora la ráfaga, pero tarda 6 s en alertar por la carga sostenida y 9 s en retirarse. Un τ menor responde antes y deja pasar ráfagas más cortas. En la ráfaga el switch contó 1,03 % más bytes que la tarjeta de h1, probablemente por los paquetes de cierre que llegan después de que h1 lee sus contadores; en la carga larga la diferencia baja a −0,07 %. |

Figura. Tasa directa (P0) y tasa suavizada con EWMA (P1) de h1 durante una ráfaga y una carga sostenida.

## 2.7 Resultados y cobertura — fila «Medición — Lingan» (actualizado 24/11)

| Módulo | Versión y ejecución | Casos únicos y estado | Cobertura y alcance |
| :---- | :---- | :---- | :---- |
| Medición — Lingan | PC: Windows, Python 3.14. app: Python 3.12.3, `~/lab7/lingan/codigo` (hashes en `resumen_ejecucion.json`). 23 y 24/11/2026. VNRT: runs `reposo-20261123-044420`, `carga-20261123-044503` y `p0p1-20261124-024402`. | 25 casos unitarios y de integración simulada (4.1.1 a 4.4.4 y 4.6.1 a 4.6.7): 25 PASS en PC y en app, 0 FAIL, 0 omitidos. 6 casos en VNRT (4.5.1 a 4.5.3 y 4.7.1 a 4.7.3): PASS. | `python -m trace` (líneas): `medicion/` 313 de 314 líneas (99,7 %; la única línea marcada es la continuación de la firma de `ewma_series`). `medir_vnrt.py` 51 % (línea de comandos validada en VNRT). |

## 2.8 Integración entre módulos — fila sugerida

| Escenario | Condición y resultado observado | Evidencia y alcance |
| :---- | :---- | :---- |
| Medición de tráfico (h1 ↔ portal) | 1500 descargas del portal desde h1 (23/11/2026). El puerto de h1 en sw2 coincide con su tarjeta (+0,003 % y +0,007 %); el tráfico se cuenta una vez aunque cruce sw2, sw1 y sw5 (factor 3,0004); el espejo de sw2 copió 1,002 veces ese tráfico hacia el IDS. Sin bloqueos ni cambios en la red. | `evidencias/medicion_carga-20261123-044503.json` y `carga-20261123-044503_h1.json`. Solo lectura de contadores. |

## Anexo A — filas de Lingan (actualizado 24/11)

| Dato | Registro |
| :---- | :---- |
| Código y configuración | `lab7/lingan/codigo` (SHA-256 en `resultados/resumen_ejecucion.json`), inventario `inventario_g2.json`, 23 y 24/11/2026. |
| Identificador de ejecución | Unitarias: `unittest_lingan_pc.txt` y `unittest_lingan_app.txt`. VNRT: `reposo-20261123-044420`, `carga-20261123-044503` y `p0p1-20261124-024402`. |
| Comandos reproducibles | En `codigo/`: `python -m unittest discover -s tests -t . -v`; en app: `python3 medir_vnrt.py ventana --segundos 30 --inventario inventario_g2.json --out r.json`; en h1: `python3 carga_h1.py --peticiones 1500 --hilos 4 --out carga.json`; P0/P1: en app `python3 medir_vnrt.py serie --segundos 130 --periodo 2 --tau 10 --host h1 --sentido recibe --inventario inventario_g2.json --out serie.json`, en h1 `carga_h1.py --duracion 3` y luego `--duracion 60`, y `medir_vnrt.py comparar serie.json --umbral 300000 --ventana rafaga:20:59 --ventana sostenida:61:122 --out c.json`. |

## Anexo B — línea de Lingan (actualizado 24/11)

Medición de tráfico: salidas completas de las pruebas en `lab7/lingan/resultados/` (`unittest_lingan_pc.txt`, `unittest_lingan_app.txt`, `coverage_trace_lingan.txt`) y lecturas crudas y resultados de VNRT en `lab7/lingan/evidencias/` (casos 4.5.1 a 4.5.3 y 4.7.1 a 4.7.3). Código relevante: `compute_rate()` en `medicion/tasas.py`, `aggregate()` en `medicion/agregacion.py` y `ewma_series()` en `medicion/suavizado.py`.

## Anexo C — línea de Lingan (actualizado 24/11)

Figura `fig_medicion_flujo.png` (sección 1.6.2): flujo de la medición; se generó el 23/11/2026 a partir del diseño del módulo, sin datos. Figura `fig_p0_p1.png` (sección 2.6.2, caso 4.7): P0 y P1 de h1; se generó el 24/11/2026 con `graficar_p0p1.py` a partir de `serie-p0p1-20261124-024402.json` y `comparacion-p0p1-20261124-024402.json`.

## Cierre del desarrollo — frase de Lingan (actualizado 24/11)

Medición de tráfico: se comprobó que la tasa por host coincide con los contadores de la tarjeta del host (diferencia menor a 0,01 %) y que el tráfico se cuenta una sola vez aunque cruce tres switches (factor 3,0004 frente a la suma de todos los puertos); no se encontraron fallos. En la comparación P0/P1, el suavizado EWMA (τ = 10 s) no alertó por una ráfaga de 3,6 s y sí por una carga sostenida, 6 s después que la tasa directa. Quedan fuera del alcance la medición por flujo y la detección de ataques a partir de las tasas, que corresponde a R4.

## Referencias (actualizado 24/11)

- M. Dhawan, R. Poddar, K. Mahajan y V. Mann, «SPHINX: Detecting Security Attacks in Software-Defined Networks», NDSS 2015, doi:10.14722/ndss.2015.23064 (secciones IV-C y V-A).
- Open Networking Foundation, *OpenFlow Switch Specification 1.3*, mensaje de estadísticas de puerto (contadores de 64 bits y `duration_sec`/`duration_nsec`).
- TEL354 2026-2, *Informe previo del Lab 7*: prueba referencial R4-01 `compute_rate(sample_t0, sample_t1)`.
- S. W. Roberts, «Control Chart Tests Based on Geometric Moving Averages», *Technometrics*, vol. 1, n.º 3, pp. 239-250, 1959 (promedio móvil exponencial).
- V. Paxson, M. Allman, J. Chu y M. Sargent, *RFC 6298: Computing TCP's Retransmission Timer*, IETF, 2011 (suavizado exponencial del tiempo de ida y vuelta).
- TEL354 2026-2, *Informe previo del Lab 7*: prueba referencial R4-02 `detect_ddos(rates)` (pico momentáneo sin alerta, exceso sostenido con alerta).
