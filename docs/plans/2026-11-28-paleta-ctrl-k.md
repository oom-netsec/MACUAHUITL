# Paleta de comandos Ctrl+K: subpestañas, acciones y libreta

Estado: plan, sin código. Solo UI; no hace falta contrato nuevo del núcleo.

## Punto de partida

Ya existe `ui/frontend/src/app/CommandPalette.tsx`, abierta con Ctrl+K o Cmd+K desde `App.tsx`. Hoy:

- busca módulos (`modules/index.ts`) y algunas acciones del shell, como tema, idioma, barra lateral, cerrar la bóveda y atajos;
- busca en es y en a la vez, sin acentos ni mayúsculas;
- muestra los recientes;
- sigue el patrón combobox + listbox.

Este plan la extiende; no la reescribe.

## 1. De dónde sale el índice

| Tipo | Fuente | Al elegirlo |
|---|---|---|
| Módulo | `modules` (ya está) | `go(id)` |
| Subpestaña | nuevo campo `tabs` en `ModuleDef` | `go(id, tab, "<id>-tab")` |
| Acción | lista estática en `app/paletteActions.ts` | navega y enfoca (ver §4) |
| Equipo | `inventory.listHosts({ query })` del núcleo, ya existente | submenú con las acciones del menú de equipo |

### Subpestañas

Los ids de pestaña ya viven como constantes dentro de cada vista: `subs` en Transfer, Calc, Visibility, Fleet, Analysis, Change, Security y Forensic, y las pestañas de Scripts. Esas listas se mueven a un archivo chico por módulo, `modules/<x>/tabs.ts`, con pares `[id, Key]`.

- Lo importan la vista y el manifiesto. Así la paleta conoce las pestañas sin cargar la vista, porque las vistas son perezosas (ADR 0009 §6), y las dos listas no pueden divergir.
- Cada vista con pestañas agrega una línea, `useInbox("<id>-tab", setSub)`, con el mismo mecanismo que ya usan Fleet, Settings y Ping.
- Calc tiene dos niveles, grupo y calculadora: el grupo se deduce de la calculadora elegida.

Ejemplos de lo que aparece: «Calculadoras › Subred», «Transferencias › Servidor», «Visibilidad › NetFlow».

### Equipos de la libreta

- Con dos o más caracteres se consulta `listHosts({ query })`, con espera de 150 ms y como máximo 8 resultados. Una respuesta vieja no pisa a una nueva: se guarda el número de petición.
- Bóveda cerrada o núcleo caído: la sección «Equipos» no aparece. No hay error, porque la paleta sigue sirviendo para navegar.
- Se muestran nombre, dirección y protocolo. Nunca la credencial ni las notas.
- Elegir un equipo abre, dentro de la misma paleta, un segundo nivel con estas acciones:
  - **Abrir terminal**: SSH o Telnet según el host.
  - **Consola**, **Ping**, **Traceroute**, **Respaldo** y **Flota**: las mismas del menú de equipo.
  - **Copiar IP**.
- Para no duplicar el menú de equipo, la lista `ACTIONS` y su función `pick` se sacan de `components/DeviceMenu.tsx` a una función compartida que usan los dos.
- Retroceso con la búsqueda vacía o Escape vuelven al primer nivel. Un segundo Escape cierra.
- «Abrir terminal» desde un host guardado debe abrir el host, no solo escribir la dirección. Por eso entra un canal nuevo `terminal-host` con el id del host, que hace lo mismo que `HostPicker.onPick`: Telnet o credencial tecleada abren directo; con contraseña guardada se llena el formulario. Es un `useInbox` más en `TerminalView`; no toca el formulario (ver la nota de optimización UI).

## 2. Cómo se busca

- Se normaliza igual que hoy (NFD, sin marcas, minúsculas) y se busca en los textos es + en de cada entrada.
- Puntuación difusa simple, sin dependencias:
  1. el nombre empieza con la búsqueda;
  2. alguna palabra del nombre empieza con ella;
  3. la búsqueda está contenida;
  4. subsecuencia, letras en orden, p. ej. «clsub» encuentra «Calculadoras › Subred».

  Entre empates, primero los recientes y después el orden del manifiesto.
- Varias palabras: cada palabra debe encontrar algo, como hoy.
- Alias: cada entrada puede llevar `aliases` en inglés técnico que no se traducen. Por ejemplo:
  - tftp, ftp, scp, sftp, http → Transferencias
  - ssh, telnet → Terminal
  - snmp, netflow, gnmi, lldp, cdp → Visibilidad o su pestaña
  - radius, tacacs, ike, ipsec, pki → Seguridad o su pestaña
  - vlsm, cidr, wildcard → Calculadoras
  - credenciales, secretos → Bóveda

  Los alias viven junto al manifiesto, en `modules/aliases.ts`. Son datos, no claves i18n, porque son términos de protocolo.
- Orden de las secciones con búsqueda: Módulos y subpestañas juntos, luego Acciones y al final Equipos, porque llegan después de forma asíncrona y no deben mover lo que ya se ve.

## 3. Teclado y accesibilidad

Ya está:

- `role="dialog"` con `aria-modal` y `aria-label`;
- búsqueda `role="combobox"` con `aria-controls`, `aria-activedescendant` y `aria-expanded`;
- `listbox` con grupos;
- el foco se queda en la búsqueda (Tab se bloquea);
- al cerrar, el foco vuelve al elemento que lo tenía.

Se agrega:

- **Inicio** y **Fin** van al primero y al último; **Re Pág** y **Av Pág** saltan de 8 en 8.
- El elemento activo se desplaza a la vista con `scrollIntoView({ block: "nearest" })`.
- Región `aria-live="polite"` con el número de resultados, p. ej. «12 resultados», y «Buscando equipos…» mientras llega la libreta.
- En el submenú de equipo, el título dice «Acciones para <nombre>» y el combobox cambia su `aria-label`. Retroceso o Escape regresan.
- El texto del pie se ajusta a cada nivel: «↵ abrir», «← volver».
- Cmd en macOS: el atajo ya acepta `metaKey`. El texto «Ctrl K» del botón y del pie muestra «⌘K» en macOS, con el mismo detector que ya usen los atajos; si no hay uno, `navigator.platform`.
- Si el foco de origen ya no existe al cerrar, porque la navegación desmontó el control, se enfoca el `<h1>` de la vista nueva y no se pierde en el `body`.

## 4. Qué NO entra

- **Nada destructivo ni con efectos en equipos desde la paleta.** Las acciones de la paleta solo navegan y enfocan:
  - «Nuevo trabajo de Patrol» abre Patrol y enfoca `#patrol-new-job`, con el mismo `focusTick` que ya existe, vía `go("patrol", "new", "patrol-focus")`.
  - «Exportar respaldo de la bóveda» abre la Bóveda y desplaza y enfoca la sección de respaldo. No pide la contraseña en la paleta ni exporta.
  - La lista se queda corta y con verbos de ir. No hay «Borrar…», «Aplicar…», «Reiniciar…», «Ejecutar…», ni lotes, cambios, rotación de credenciales o push de configuración.
- Las acciones de shell que ya están se quedan (tema, idioma, barra, atajos, cerrar la bóveda). Cerrar la bóveda no destruye nada y se puede deshacer.
- La paleta nunca pide ni guarda secretos. Sus búsquedas no van a `localStorage`: solo se guardan los ids de los recientes, como hoy.
- No entra buscar dentro del contenido de las vistas (trabajos, respaldos, auditoría), ni comandos con argumentos tipo «ping 10.0.0.1».
- No hay contrato nuevo del núcleo: `listHosts` ya existe.

## 5. Pruebas (Vitest + Testing Library, con el fake)

- `CommandPalette.test.tsx`, nuevo:
  - **Búsqueda:** «subred», «subnet» y «clsub» encuentran Calculadoras › Subred; «tftp» lleva a Transferencias; «boveda» y «vault» encuentran Bóveda.
  - **Orden de resultados:** el prefijo va antes que la subsecuencia; los recientes ganan los empates.
  - **Teclado:** flechas, Inicio, Fin y Av Pág; Enter elige; Escape cierra y devuelve el foco; Tab no saca el foco.
  - **ARIA:** el combobox tiene `aria-activedescendant` apuntando a una opción existente, y el `aria-live` cuenta los resultados.
  - **Libreta:**
    - con 1 carácter no se consulta;
    - con 2 sí, con la espera;
    - una respuesta vieja no pisa la nueva;
    - con la bóveda cerrada o un error no hay sección ni mensaje de error;
    - el DOM del resultado no contiene `credentialLabel` ni las notas.
  - **Submenú de equipo:** lista las acciones; Retroceso vuelve; «Abrir terminal» entrega `terminal-host` con el id.
  - **Sin efectos:** «Exportar respaldo» y «Nuevo trabajo de Patrol» no llaman a ninguna función del núcleo, porque el fake registra llamadas; solo navegan.
- `tabs.test.ts`: cada `ModuleDef.tabs` corresponde a una vista que llama `useInbox("<id>-tab")`, y cada pestaña tiene clave en es y en. Es una prueba de manifiesto, como la de las claves i18n.
- Prueba por vista con pestañas: una entrega en `<id>-tab` cambia la pestaña visible. Basta una prueba parametrizada sobre Calc, que tiene dos niveles, Transfer y Visibility.
- `DeviceMenu.test.tsx` sigue verde con las acciones compartidas.
- `TerminalView`: la entrega `terminal-host` de un host Telnet abre la sesión igual que `HostPicker`.
- Fuera de Vitest:
  - `verify.sh` completo;
  - una pasada manual en WebKitGTK con la vista previa: abrir, buscar y navegar con teclado, y probar con Orca si está disponible;
  - una captura de la vista previa, nunca del escritorio del dueño.

## Entregas

Un solo PR de Front, `front/paleta-ctrl-k`, con commits separados:

1. mover los `subs` a `tabs.ts` y agregar `useInbox` por vista;
2. paleta: subpestañas, alias y puntuación;
3. acciones de navegar y enfocar;
4. libreta, submenú de equipo y `terminal-host`.

Revisión independiente con Opus. El PR se abre en la ventana de 17:00 a 07:00.
