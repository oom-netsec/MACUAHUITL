# Servidor de transferencias unificado (ServerPanel)

Estado: implementado en `front/transfer-unificado` sobre el contrato de Backend (#365).

## Hoy

`modules/transfer/ServerPanel.tsx` abre **un** servidor por clic. Tiene:

- un `Select` de protocolo con TFTP, FTP, SCP, SFTP y HTTP;
- un campo «Escuchar en»;
- el modo enviar/recibir;
- un `Advanced` con el puerto, los minutos y las IP permitidas;
- una tarjeta (`Card`) por servidor, con avisos, credencial efímera, órdenes IOS, redirección nft, sesiones en vivo (`LivePanel`) y registro.

Cada `transferServe` es un stream. Si el bind falla (puerto ocupado o negado), el error llega como `done` sin `ready` y hoy se muestra en el único aviso de error del formulario.

## 1. Formulario

### Casillas de protocolo

Cuatro casillas: **TFTP**, **FTP**, **SSH (SCP/SFTP)** y **HTTP**. Ninguna viene marcada. Sin ninguna, el botón «Abrir» lo dice con su lista `missing` («Elige al menos un protocolo»).

Cada casilla marcada muestra debajo su aviso y sus opciones propias. Lo que no se ve, no se valida ni se envía, como hoy con el modo.

| Casilla | Aviso | Opciones propias |
|---|---|---|
| TFTP | en claro y sin autenticación; acepta cualquier origen salvo que se limite por IP (`transfer.udpWarn` + nuevo) | puerto |
| FTP | en claro (`transfer.ftpWarn`) | puerto; rango pasivo mín–máx (`passiveMin/passiveMax`, vacío = el del núcleo) |
| SSH (SCP/SFTP) | — | puerto; «SSH antiguo para IOS 15» (`legacySsh`, con su ayuda) |
| HTTP | solo lectura: con «Recibir» elegido lo dice y no se abre en modo escritura | puerto |

El puerto de cada protocolo empieza en el estándar (`portFor`) y vive dentro de un `Advanced` de su casilla. Así hay un puerto por protocolo y no uno compartido que choque.

### Compartido, una vez para todos

- **Escuchar en** (`ListenField`): nunca «Todas» por omisión. Su aviso `transfer.any.warn` se queda.
- **Modo**, enviar o recibir: se queda el `Segmented` de hoy.
  - Enviar: carpeta (`fromDir`) o archivos.
  - Recibir: carpeta de recepción (`recvDir`).

  Esto es «si acepta subidas». HTTP solo envía: con «Recibir», la casilla HTTP se deshabilita con la ayuda `transfer.mode.httpRo`, y si estaba marcada se desmarca.
- **Duración** en minutos y **IP permitidas**, dentro del `Advanced` general. Con TFTP marcado y «Recibir», las IP permitidas son obligatorias y salen del `Advanced`, a la vista, como hoy (`allowVisible`).

### Validación

Antes de abrir nada se corre `serveProblem` por cada protocolo marcado. Si alguno no pasa, no se abre ninguno: el error dice de cuál protocolo es y abre el `Advanced` donde está el campo. Los errores de campo nunca dejan algo a medio abrir.

## 2. Al iniciar

- Un `transferServe` por protocolo marcado, en paralelo (`Promise.allSettled`). Cada protocolo tiene su puerto, así que no chocan entre sí.
- Se atribuye cada resultado a su protocolo:
  - **Rechazo de la promesa** (validación del núcleo): directo.
  - **`done` con error y sin `ready`** (bind negado u ocupado): se sabe por `runId`.

  `transferServe` devuelve el `runId`, pero un evento puede llegar antes de que la promesa resuelva. Por eso los `done` huérfanos se guardan en un `Map<runId, {error, info}>` y se reconcilian cuando llega el `runId`; si llega primero el `runId`, se reconcilia al llegar el evento.
- **Resultado parcial:** los que abrieron siguen; los que fallaron salen en una lista bajo el botón, uno por línea, «FTP · puerto 21: <motivo>». Si el motivo trae orden para copiar (sysctl de puerto negado, chmod o icacls de la carpeta), se muestra la `Console` de ese protocolo. Es lo mismo que hoy con `errCmd`, pero por protocolo.
- Un clic nuevo en «Abrir» limpia la lista de fallos anterior. `starting` bloquea el botón hasta que todas las promesas terminen.

## 3. Tablero de servicios activos, arriba

Va arriba de la sección del formulario y solo aparece si hay al menos un servidor abierto. Es una tabla (`table-wrap flat`) con una fila por servidor abierto:

| Protocolo | IP:puerto | Subidas | Hasta | Transferencias | |
|---|---|---|---|---|---|
| FTP | 192.0.2.10:21 (copiar) | Sí/No | 13:42 (en 18 min) | 3 (1 rechazada) | «Detener» |

- **Hasta:** `started + seconds`, con el campo `expires` del contrato (§6).
- **Transferencias:** contador local por servidor que suben los eventos `line`; las repetidas no cuentan. No usa las 500 líneas visibles, que se recortan.
- **«Detener todo»** en el encabezado del tablero: llama `transferStop` para cada servidor activo, con `allSettled`. Si alguno falla, se dice cuál.
- Las tarjetas de detalle (`Card`) se quedan debajo, igual que hoy: credencial efímera, huellas, órdenes IOS, nft, `LivePanel` y registro. El tablero no las reemplaza; cada fila lleva un enlace «Ver detalle» que desplaza y enfoca su tarjeta.
- Los servidores cerrados salen del tablero pero su tarjeta se queda, para seguir quitándola a mano como hoy.

## 4. SSH unificado

- `TransferProto` cambia `scp | sftp` por `ssh`, según el contrato de Backend.
- En la tarjeta la etiqueta es «SSH (SCP/SFTP)».
- Las órdenes IOS (`ios.ts`) muestran las dos formas, `copy scp://…` y `copy sftp://…`, con el mismo usuario y la misma IP.
- `validate.ts`: `defaultPort.ssh = "22"`, `oldHighPort.ssh = 2222`. El caso `scp/sftp → ["scp","sftp"]` pasa a `["ssh"]`.
- `transferHint("ssh", …)` lo resuelve el núcleo, según el contrato.
- **Cliente** (`ClientPanel` y `validate.ts:57`): las URL `scp://` y `sftp://` del cliente no cambian. Son el esquema del equipo remoto, no el servidor local.

## 5. Accesibilidad e i18n

- Las casillas van en un `<fieldset>` con su `legend` («Protocolos»). El aviso y las opciones de cada casilla se asocian con `aria-describedby` o como contenido que sigue a la casilla en el orden de tabulación.
- La lista de fallos es `role="alert"`.
- El tablero tiene `<caption>`. «Detener» lleva un `aria-label` con protocolo y dirección («Detener FTP 192.0.2.10:21»).
- Ctrl+Enter sigue abriendo (botón primario). «Detener todo» no es primario.
- Claves nuevas al final de `es.ts` y `en.ts`. Las que dejan de usarse (`transfer.proto` del `Select`) se borran en el mismo PR.

## 6. Contrato que necesito de Backend

1. `protocol: "ssh"` en `TransferServeParams`, `TransferReady`, `TransferServer`, `transferHint`, sesiones y rechazos. ¿Se siguen aceptando `scp` y `sftp` por compatibilidad o se rechazan? Front deja de mandarlos.
2. `expires` (unix ms) en `TransferReady`, y también en `TransferServer`. Si no, Front calcula «Hasta» con la hora local de `ready` más los segundos pedidos; funciona, pero no ve una extensión o recorte del núcleo.
3. Confirmar que varios servidores a la vez desde la misma ventana no tienen un tope del núcleo distinto al de hoy. Si lo hay, ¿qué `reason` devuelve?
4. Para el SSH unificado: ¿`ready.user/password/fingerprints` siguen igual (una sola credencial para scp y sftp)?

Sin (1) no se puede mergear. (2), (3) y (4) solo cambian detalles.

### Respuesta de Backend (2026-11-28, plan `2026-11-28-servidor-ssh-unificado.md`)

1. El núcleo responde siempre `ssh`. Ajuste del mismo día: `scp` y `sftp` abren solo el suyo y `ssh` abre los dos; Front manda solo `ssh`. `subprotocol` también va en ServerReady y ServerInfo: dice cuál está encendido, y vacío significa los dos. La tarjeta y el tablero muestran «SSH (SCP/SFTP)», o «SSH (SCP)» si el servidor tiene uno solo, por ejemplo uno abierto desde mctl. Campo nuevo `subprotocol` (`scp` o `sftp`) en sesiones, rechazos y líneas; va vacío fuera de SSH o antes de elegir. Front lo muestra como «SSH · SFTP», y vacío como «SSH».
2. `expires` (unix ms) en ServerReady y ServerInfo. No cambia mientras el servidor vive. «Hasta» lo usa directo.
3. El tope sigue en 4 servidores por núcleo. El que no cabe rechaza la promesa con `ResourceExhausted`, `reason = transfer.svc.max_servers` y `max = 4`. Entra en la lista de fallos del protocolo que no cupo.
4. Una credencial efímera y las mismas huellas para SCP y SFTP. `legacySsh` aplica al servidor entero.

## 7. Fuera de alcance

- Reusar el último formulario al reabrir la app.
- Abrir el mismo protocolo dos veces desde un solo clic.
- Cambiar `LivePanel` (solo se le agrega el subprotocolo de SSH) o el registro.
- Cambiar el cliente de transferencias.

## 8. Pruebas (Vitest, con el fake)

- **Estado inicial:** ninguna casilla marcada; «Abrir» dice qué falta; «Escuchar en» no está en «Todas».
- **Avisos:** marcar cada casilla muestra su aviso y opciones; desmarcarla los quita. Las opciones ocultas no viajan: el fake registra los params de `transferServe` (FTP desmarcado → nada de `passiveMin`; SSH desmarcado → `legacySsh` en false).
- **Varios protocolos:** con TFTP, FTP y SSH marcados salen tres `transferServe`, cada uno con su puerto y los campos compartidos iguales.
- **HTTP con «Recibir»:** la casilla queda deshabilitada y desmarcada, y no se envía HTTP.
- **Validación:** un error en un protocolo no abre ninguno.
- **Fallo parcial:**
  - el fake hace que FTP termine con `done` + `errorInfo` `port_denied` y sin `ready`, y que TFTP abra;
  - el tablero muestra TFTP y la lista de fallos dice «FTP · 21: …» con su `Console`;
  - variante con el `done` antes de que resuelva la promesa del `runId`.
- **Tablero:**
  - columnas;
  - el contador sube con `line` y no cuenta las repetidas;
  - «Detener» de una fila llama `transferStop` con su `serverId`;
  - «Detener todo» las llama todas y reporta la que falle;
  - «Ver detalle» enfoca la tarjeta.
- **SSH:** etiqueta «SSH (SCP/SFTP)» y órdenes IOS con scp y sftp (`ios.test.ts`).
- Las pruebas existentes de `TransferView.test.tsx` y `hostile.test.tsx` se adaptan a las casillas sin perder lo que cubren: repetidas, rechazos, nft y orden de sysctl.
- `verify.sh` completo y una pasada en la vista previa de WebKitGTK.

## Entregas

Una rama `front/transfer-unificado`, con el PR después del de la paleta Ctrl+K y cuando el contrato de Backend esté en main:

1. el formulario con casillas y validación por protocolo;
2. el inicio múltiple con fallos parciales;
3. el tablero con «Detener todo»;
4. SSH unificado sobre el contrato.

Revisión independiente con Opus. PR en la ventana de 17:00 a 07:00.
