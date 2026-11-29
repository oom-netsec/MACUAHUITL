# UI de la revisión antes de mandar a TAC

Estado: plan de Front sobre el contrato de Backend (`2026-11-28-revision-antes-de-tac.md`, «Contrato» y «Para Front»).

## Dónde vive

- **Módulo nuevo `review`**:
  - va en el grupo «Análisis», al final del manifiesto;
  - su etiqueta es `nav.review`: «Revisión pre-TAC» en español y «Pre-TAC review» en inglés;
  - alias para la paleta: `tac evidencia evidence mask secretos secrets`.
- **Desde Patrol**: en la sección «Paquete» del detalle de un trabajo terminado (`JobDetail`, donde ya se muestra
  `outputDir`) hay un botón «Revisar antes de mandar a TAC». Lleva a `go("review", outputDir, "review-path")`. La vista
  recibe la ruta por `useInbox("review-path")` y arranca sola si no hay otra revisión corriendo.
- **Terminal**: no se toca (regla del dueño sobre `TerminalView`). Una grabación se elige a mano en la vista, desde
  `outputs/terminal/`.

## Vista

- **Ruta**:
  - un `PathField` con dos botones: «Carpeta», que es `pickPath({directory: true})`, y «Archivo», que es `pickPath({})`
    sin filtro, porque el archivo puede ser un `.zip` o un archivo suelto;
  - sin plataforma: el contrato la deja opcional y vacía deduce como al capturar.
- **Acciones**:
  - «Revisar» es el botón primario, con Ctrl+Enter;
  - «Cancelar» aparece mientras corre;
  - mientras corre se muestra la cuenta de archivos revisados.
- **Resumen**: llega con `review:summary`, o se calcula de los archivos si se canceló.
  - `findingsRule > 0`: `Notice` de peligro, «N a la vista: la regla de hoy lo taparía».
  - Si solo hay heurísticos: `Notice` de aviso, «N para revisar (no son fugas seguras)».
  - Si no hay nada: `Notice` de éxito, «Nada a la vista».
  - Además: archivos, líneas, saltados y lo tapado por tipo, en chips con su cuenta.
- **Archivos**: una tabla con nombre, líneas, tapado (suma), a la vista, para revisar y estado (`skipped`).
  - **Orden**: primero los que tienen hallazgos de regla, después los de heurística, después los saltados y al final los
    limpios. Dentro de cada grupo, en el orden en que llegaron.
  - **Filtro**: por omisión solo se ven los que tienen hallazgos o están saltados. «Mostrar los N limpios» enseña el
    resto.
  - **Expandir una fila**: muestra sus hallazgos, uno por línea, «línea:columna · N caracteres · ruleText». Llevan la
    insignia «a la vista» (`rule`, color de peligro) o «revisar» (`heuristic`, color de aviso, nunca de fuga). Una línea
    0 se muestra como «y N más a la vista» o «y N más para revisar».
  - **Copiar**: botón «Copiar ubicación» con `nombre:línea:columna`. No hay «abrir en la línea» porque no existe un
    visor de archivos arbitrarios; queda para después.
- **Errores**:
  - Al iniciar: `errorText` con los `reason_code` `review.err.*` traducidos.
  - `review:done` con error: `Notice` «Revisión incompleta: …», y lo ya recibido se queda.
  - Cancelada: «Revisión cancelada», con lo parcial.
- **Varios archivos**: los eventos `review:file` se juntan y se vuelcan una vez por cuadro (`requestAnimationFrame`), no
  con un `setState` por evento. Un show tech de miles de archivos no debe congelar la vista.
- **Solo la revisión vigente**: se ignoran los eventos de otro `runId`, también los de una revisión anterior que siga
  emitiendo.

## Seguridad

El núcleo nunca manda el texto. La UI tampoco arma texto del archivo: solo el nombre saneado, la ubicación, la regla y
su texto. Nada va a `localStorage` ni a registros.

## Pruebas (Vitest, con el fake)

- Estado inicial: «Revisar» dice qué falta si no hay ruta.
- Inicio:
  - `reviewStart(path, "")`;
  - los eventos de otro `runId` se ignoran;
  - un error al iniciar se traduce.
- Orden de las filas y filtro de limpios.
- Expandir una fila:
  - hallazgos de regla con «a la vista»;
  - heurísticos con «revisar»;
  - `line: 0` como «y N más»;
  - copiar la ubicación.
- Resumen: peligro, aviso y éxito.
- `review:done`:
  - con error, el aviso de incompleta, conservando lo recibido;
  - cancelada, sin resumen.
- Cancelar llama a `reviewCancel(runId)`.
- Desde Patrol: el botón lleva a `review` con la ruta y la revisión arranca.
- i18n en los dos idiomas, sin texto fijo.
