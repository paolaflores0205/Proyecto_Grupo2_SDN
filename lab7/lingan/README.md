# Entrega Lab 7 — Luis Lingán (Medición de tráfico)

## Estado de la entrega
- **Pruebas: 25/25 PASS** en la PC (Python 3.14) y en la VM `app` (Python 3.12.3), 0 FAIL, 0 omitidos. Cobertura de líneas de `medicion/`: **313 de 314 (99,7 %)**; la única línea marcada es la continuación de la firma de `ewma_series`.
- **VNRT (23/11/2026, 04:44 UTC):** reposo de 30 s sin errores; carga conocida desde h1 (1500 descargas del portal): lo que mide sw2 coincide con la tarjeta de h1 con **+0,003 %** (enviado) y **+0,007 %** (recibido); el tráfico se cuenta una vez aunque cruce tres switches (**factor 3,0004** frente a la suma de todos los puertos).
- **P0 frente a P1 en VNRT (24/11/2026, 02:44 UTC):** lecturas cada 2 s, EWMA con τ = 10 s y umbral de 300 kbit/s fijado antes. Una **ráfaga de 3,6 s** lleva P0 a 577 kbit/s (alerta) y P1 solo a 179 kbit/s (sin alerta). Una **carga sostenida de 60 s** supera el umbral en ambas; P1 cruza **6,0 s** después que P0 y termina en 731 kbit/s frente a una media de P0 de 697 kbit/s. Bytes del switch frente a la tarjeta de h1: −0,07 %.
- **Solo lectura:** no instala reglas, no usa sudo y no cambia la red.

## Estructura
```text
lab7/lingan/
  codigo/
    medicion/           contadores.py (4.1), tasas.py (4.2), agregacion.py (4.3), floodlight_stats.py (4.4),
                        suavizado.py (4.6: EWMA y comparación P0/P1)
    tests/              25 pruebas (4.1.1 a 4.4.4 y 4.6.1 a 4.6.7)
    medir_vnrt.py       Línea de comandos en app: leer, calcular, ventana, serie y comparar
    carga_h1.py         Carga desde h1 (por número de peticiones o por duración) con los contadores de su tarjeta
    graficar_p0p1.py    Figura P0/P1 a partir de la serie (en la PC, requiere matplotlib)
    inventario_g2.json  Rol de cada puerto: borde, troncal o espejo
  resultados/
    unittest_lingan_pc.txt, unittest_lingan_app.txt   Salida completa de unittest
    coverage_trace_lingan.txt                         Cobertura con python -m trace
    resumen_ejecucion.json                            Resumen, cifras de VNRT y SHA-256 del código
  evidencias/
    medicion_reposo-20261123-044420.json              4.5.1
    medicion_carga-20261123-044503.json               4.5.2 y 4.5.3
    carga-20261123-044503_t0.json / _t1.json          Lecturas crudas de los 5 switches
    carga-20261123-044503_h1.json                     Carga y contadores de ens4 en h1
    serie-p0p1-20261124-024402.json                   4.7: P0 y P1 de h1 cada 2 s (65 intervalos)
    comparacion-p0p1-20261124-024402.json             4.7.1 a 4.7.3: resumen por ventana
    lecturas-p0p1-20261124-024402.json               Lecturas crudas de los 5 switches (66)
    rafaga-/sostenida-p0p1-20261124-024402.json       Cargas en h1 y contadores de ens4
    fig_medicion_flujo.png                            Figura para 1.6.2
    fig_p0_p1.png                                     Figura para 2.6.2 (caso 4.7)
  diseno.md     Textos listos para el informe del grupo (1.1, 1.2, 1.6.2, 2.1, 2.6.2, 2.7, anexos, cierre)
  casos.csv     31 casos trazables (X.Y.Z, función, entrada, esperado, obtenido, evidencia)
```

## Cómo reproducir
```bash
cd codigo && python -m unittest discover -s tests -t . -v                                   # PC o app
python3 medir_vnrt.py ventana --segundos 30 --inventario inventario_g2.json --out r.json    # app
python3 medir_vnrt.py leer --out t0.json                                                    # app, antes
python3 carga_h1.py --peticiones 1500 --hilos 4 --out carga.json                            # h1
python3 medir_vnrt.py leer --out t1.json                                                    # app, después
python3 medir_vnrt.py calcular t0.json t1.json --inventario inventario_g2.json --out r.json # app

# P0 frente a P1 (casos 4.7.1 a 4.7.3)
python3 medir_vnrt.py serie --segundos 130 --periodo 2 --tau 10 --host h1 --sentido recibe \
        --inventario inventario_g2.json --out serie.json --crudo lecturas.json              # app, en segundo plano
python3 carga_h1.py --duracion 3 --hilos 4 --out rafaga.json                                # h1, a los 20 s
python3 carga_h1.py --duracion 60 --hilos 4 --out sostenida.json                            # h1, a los 60 s
python3 medir_vnrt.py comparar serie.json --umbral 300000 --ventana reposo:0:19 \
        --ventana rafaga:20:59 --ventana sostenida:61:122 --out comparacion.json            # app o PC
python graficar_p0p1.py serie.json comparacion.json fig_p0_p1.png                          # PC
```

## Informe final (diciembre 2026)
```text
lab7/lingan/
  r1/                     Medición en vivo de R1 (medicion_r1.py: latencia, capacidad, bloqueo distribuido,
                          auditoría) y corrida del 09/12/2026; diagnóstico de los 503 con logins simultáneos
  r3/                     Pruebas de R3: campañas de escaneo, capacidad, «todos a uno» (observación y bloqueo),
                          parche A3 aplicado en coordinación con Adrián y propuesta de capacidad del portal
  r3/demo/                Guion de la demo (GUIA_DEMO_R3.md) y scripts de cada terminal; ensayar_demo.sh la repite
  informe_final/          Evidencias citadas en el informe: esquema y permisos de la BD, unittest de R1, figura R1
  chequeos_demo/          Salidas de verificar_antes_demo.py (chequeo de solo lectura de todas las VMs)
```
Ningún script usa sudo ni guarda contraseñas: las cuentas de prueba se piden con getpass y no se escriben en disco.
