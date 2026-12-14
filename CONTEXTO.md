# Orkestra Net · Contexto para continuar el proyecto

**Grupo 2 · TEL354 · XPOSTEM · 14 de diciembre de 2026**

Rama de trabajo `expo_xpostem`. El [README](README.md) describe la arquitectura del campus y sus cinco requerimientos.

## Qué quiere demostrar el equipo

La presentación está dirigida a empresas. El expositor conduce la demostración desde una sola pantalla y el público puede seguir qué ocurrió en la red, qué detectó el sistema y qué decisión tomó. La topología debe mantenerse visible sin exigir que alguien escriba comandos en el stand.

**La prioridad pendiente es la experiencia de En vivo para R3, R4 y R5.** El equipo quiere elegir un escenario con la misma facilidad que en el simulador, iniciar una prueba desde un botón y seguir la actividad del VNRT hasta la recuperación. Hoy el panel compartido permite observar la red. Todavía no ofrece esa ejecución para todos los escenarios. Las consultas al Portal, LMS y Notas corresponden a R1/R2.

## Cómo abrir la versión compartida

| Situación | Punto de entrada |
|---|---|
| Solo el panel en Windows | [Ver-Orkestra-Lab.cmd](orkestra/Ver-Orkestra-Lab.cmd) |
| Stand con teléfono y supervisión | [Iniciar-Stand.cmd](stand/Iniciar-Stand.cmd) y [Estado-Stand.cmd](stand/Estado-Stand.cmd) |
| Cierre del stand | [Detener-Stand.cmd](stand/Detener-Stand.cmd) |

El stand requiere Python, OpenSSH, permisos propios en el VNRT y el hotspot activo. En la laptop abre [el panel del stand](http://127.0.0.1:58605/). Usa un solo lanzador por sesión. El supervisor puede recuperar procesos que se cierren, pero la conectividad depende de la laptop y del laboratorio. Consulta la [guía del stand](stand/README.md).

### Dos formas de usar un teléfono

- **Sala de Orkestra.** Desde Celulares se comparte el QR de la sala. Al reservar H1, H2 o H3, las solicitudes salen desde ese equipo interno. Las reservas se coordinan entre laptops. Véase la [guía de Orkestra](orkestra/README.md).
- **Acceso exterior por el hotspot.** El navegador del teléfono abre directamente el servicio HTTPS. La laptop retransmite la conexión por SSH al gateway, que traduce el destino y la encamina por SW5. Con el hotspot configurado en `192.168.137.1`, el Portal usa el puerto `8443` y LMS el `9447`. Esa dirección pertenece al adaptador del hotspot. El diseño actual admite una identidad exterior a la vez. Véase [acceso exterior](exterior-real/README.md).

## Qué muestra cada vista

| Vista | Cómo interpretar lo que se ve |
|---|---|
| Simulador | Calcula los eventos en la laptop. En R3 el escenario adapta los campos y el mapa, por ejemplo un origen y varios destinos para barrido de hosts. |
| En vivo | Consulta telemetría del VNRT. Las líneas de tráfico representan actividad agregada por puerto. Por sí solas no identifican qué solicitud provocó cada incremento. |
| Repetir evidencia | Reproduce registros anteriores. La fecha y la fuente distinguen un evento histórico de una medida activa. |
| Presentación | Simplifica la pantalla para proyectarla. Volver al panel recupera los controles del expositor. |

## Qué se ha implementado

| Área | Estado y archivos relevantes |
|---|---|
| Interfaz | [lab.html](orkestra/lab.html) organiza el panel lateral, mapa, inspector y eventos. [El lanzador](orkestra/orkestra_lab_runner.py) integra controles y API locales. La vista de [sala](orkestra/sala_panel.html) añade la participación móvil. |
| R1/R2 · Acceso | Consultas HTTPS desde H1–H3, navegador, sesiones y permisos. Los botones de acceso todavía aparecen en la barra general de En vivo. Una solicitud sin respuesta HTTP no demuestra por sí sola un bloqueo. |
| R3 · Interior | El simulador agrupa reconocimiento, suplantación, coordinación, anomalías TCP y HTTP. [El monitor](orkestra/r3_live.py) consulta Suricata, decisiones de R3 y reglas de SW2/SW3 en modo de lectura. Una alerta, una decisión y una regla activa son datos distintos. |
| R4 · Sobrecarga | El panel presenta caudal y medidas. El [módulo de protección](modulos/r4_volumetrico/) se ejecuta en el laboratorio. Una versión local anterior tenía controles de ensayo R4 que no se integraron en el lanzador compartido. |
| R5 · Perímetro | [El monitor](orkestra/r5_live.py) relaciona datos de Suricata, decisiones de R5 y reglas de SW5. Queda documentar una validación completa desde el teléfono con alerta, medida y recuperación. |

### Decisiones que conviene conservar

1. Mantener el panel lateral y el mapa como centro de la explicación. Mostrar solo los campos que tienen sentido para el escenario elegido.
2. Separar los controles R1/R2 de R3–R5 sin perder el acceso al navegador ni las consultas de servicios. Es una tarea pendiente de interfaz.
3. Diferenciar siempre telemetría actual, última decisión histórica, falta de datos y simulación. Confirmar una medida con el estado del switch y mostrar cuándo termina.
4. Antes de cambiar un lanzador, comparar las funciones de ambas versiones. Abrir el HTML directamente omite funciones que incorpora el servidor local.

## Próximos pasos de R3

Las fases 0 a 2 cubrieron el respaldo inicial, la organización del simulador y el monitor en vivo. Las siguientes que se discutieron siguen abiertas.

| Fases | Entregable pendiente |
|---|---|
| 3 y 4 | Reproducir evidencia del barrido con varios destinos y comparar identidad esperada y observada en suplantación. |
| 5 y 6 | Explicar las anomalías TCP y HTTP y distinguir las firmas disponibles de incidentes realmente observados. |
| 7 y 8 | Revisar la vista móvil y añadir filtros de historial por equipo, fecha y decisión. |
| 9 | Ensayar el recorrido completo del stand, registrar resultados y publicar la versión validada. |

## Trabajo compartido y comprobaciones

El equipo puede editar una misma carpeta en H3 mediante cuentas separadas. Compartir archivos no sincroniza conversaciones de Codex. La copia de Windows que abre el stand y los servicios instalados en el VNRT tienen ciclos de actualización independientes. Revisar la rama y los cambios de ambos compañeros antes de sincronizar. Véase [desarrollo en H3](h3-desarrollo/README.md).

En esta entrega se comprobaron en Windows 56 pruebas de Orkestra, 4 del supervisor y 30 del acceso exterior. Pasaron 86 y se omitieron 4. En H3 pasaron las 10 pruebas de reservas compartidas, incluida la que requiere bloqueo de archivos Unix. Estas pruebas de software dejan pendiente el ensayo físico de extremo a extremo.

La carpeta de entrega contiene los archivos versionados. Cada integrante mantiene sus claves, cuentas, configuración privada y registros locales fuera de la entrega.
