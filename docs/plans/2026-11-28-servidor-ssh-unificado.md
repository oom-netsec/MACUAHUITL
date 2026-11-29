# Servidor SSH unificado (SCP y SFTP en un solo servidor)

Estado: mini-plan, sin código. Va dentro del PR de implementación. Backend. Es el contrato que pide Front en §6 de su plan del ServerPanel unificado
(rama `front/transfer-unificado`).

## Hoy

- `StartServer` abre un servidor por protocolo: `scp` o `sftp`, cada uno en el puerto 22 por omisión.
- `internal/diag/fileserve/sshsrv.go` atiende las dos cosas con el mismo código. Pero `session` solo acepta
  `exec scp …` si `Proto == "scp"` y `subsystem sftp` si `Proto == "sftp"`, así que abrir los dos a la vez
  exige dos puertos.
- Tope: `maxServers = 4` servidores abiertos a la vez por núcleo (`internal/service/transfer/transfer.go`). El quinto
  recibe `ResourceExhausted` con `reason_code = transfer.svc.max_servers`.

## Contrato

### 1. Protocolo `ssh`

- **`StartServerRequest.protocol`** acepta `ssh`, que abre un servidor con los dos subprotocolos.
  - `scp` y `sftp` siguen aceptados y abren solo el suyo, como hoy: quien pide uno no expone el otro sin saberlo.
  - Puerto por omisión 22 en los tres.
- **`subprotocol` del servidor:** en `ServerReady` (13) y `ServerInfo` (11). Dice cuál está encendido: `scp` o `sftp`
  si se pidió uno solo, vacío si es `ssh` con los dos.
- **Lo que responde el núcleo dice siempre `ssh`**, también cuando se pidió `scp` o `sftp`:
  - `ServerReady.protocol`;
  - `ServerInfo.protocol`;
  - `TransferSession.protocol`;
  - `TransferRejection.protocol`;
  - el JSON de `transfer_json`.
- **Subprotocolo:** en cada transferencia y cada rechazo, campo nuevo `subprotocol` con `scp` o `sftp` en:
  - `TransferSession` (campo 15);
  - `TransferRejection` (campo 11);
  - el JSON de `transfer_json`.

  Queda vacío si no es SSH, o si el rechazo en un servidor `ssh` llegó antes de elegir subprotocolo (origen negado,
  cupo, autenticación). En un servidor abierto como `scp` o `sftp` es siempre ese.
- **Rechazos agrupados:** el grupo es (IP, causa, subprotocolo): un `not_found` por scp y otro por sftp van aparte.
- **Auditoría:** cada transferencia de un servidor `ssh` lleva `sub=scp` o `sub=sftp` (los rechazos no se auditan, se
  cuentan, como hoy). `transfer.serve.open` y `transfer.serve.close` dicen `proto=ssh`, con `sub=` si se abrió uno solo.
- **Regla de redirección:** la tabla nft y la regla de Windows se llaman con el nombre canónico (`macuahuitl_ssh_<puerto>`,
  `MACUAHUITL ssh …`) también si se pidió `scp` o `sftp`: la regla que da el hint, la de `RedirectHint` y la que se quita
  al cerrar son la misma.
- **`RedirectHintRequest.protocol`** acepta `ssh`, con estándar 22. `scp` y `sftp` siguen como alias.
- **`mctl`:**
  - `transfer serve --proto ssh` y `transfer hint ssh PUERTO`;
  - `scp` y `sftp` siguen y la ayuda los marca como alias;
  - `transfer list` muestra `ssh`.

### 2. `expires` (unix ms)

Campo nuevo `expires` en `ServerReady` (12) y en `ServerInfo` (10). Vale el arranque más la duración efectiva:
- `duration_seconds` acotado a 24 h;
- 30 min si vino en 0.

Hoy el núcleo no extiende ni recorta un servidor abierto, así que el valor no cambia en su vida. Si algún día lo hace,
`ListServers` dará el nuevo.

### 3. Tope de servidores

- **Sigue en 4.** Con el SSH unificado, las cuatro casillas del formulario (TFTP, FTP, SSH y HTTP) caben justas.
- **Si ya hay alguno abierto,** el que no cabe falla al iniciar, antes de `ready`:
  - código `ResourceExhausted`;
  - `reason_code = transfer.svc.max_servers`;
  - `max = 4` en los argumentos.
- **Lo que hace Front:** lo atribuye por el rechazo de la promesa, como cualquier error de validación.
- **No hay otro tope** por ventana ni por protocolo. Abrir el mismo protocolo dos veces es válido mientras no pase
  de 4.

### 4. Credenciales y huellas

- `ready.user`, `ready.password` y `ready.fingerprints` siguen igual: una sola credencial efímera y las mismas llaves
  de host para SCP y SFTP.
- `legacy_ssh` aplica al servidor `ssh` entero.
- El hint del núcleo muestra las dos formas con el mismo usuario e IP: `copy scp://…` y `copy sftp://…`, más la nota
  de SFTP de hoy.

## Implementación (Backend, un PR)

- `fileserve`:
  - `Proto` acepta `ssh`;
  - `session` atiende `exec scp` y `subsystem sftp` en el mismo servidor, cada uno solo si está encendido;
  - `Transfer` gana `Sub`;
  - `standard`, `RedirectHint` y los hints conocen `ssh`.
- `service/transfer`:
  - pasa `scp` y `sftp` a `ssh` con su subprotocolo al validar;
  - `defaultPort["ssh"] = 22`;
  - `expires` en `ready` y en `ListServers`;
  - `subprotocol` en sesiones, rechazos y JSON;
  - auditoría con `sub=`.
- `proto`: los campos nuevos (`buf lint` y `buf generate`).
- `mctl`: `--proto ssh`, `hint ssh` y la ayuda.
- El puente pasa los campos nuevos.

Pruebas, que fallan primero:
- un servidor `ssh` acepta un `scp` y un `sftp` reales en el mismo puerto, y cada sesión y su auditoría dicen su `sub`;
- `scp` responde `protocol=ssh`, `subprotocol=scp` y rechaza `subsystem sftp` (y al revés), con su rechazo auditado;
- `expires` vale arranque + duración, con la acotada a 24 h y la de 0 → 30 min;
- el quinto servidor da `transfer.svc.max_servers`;
- `hint ssh` da la regla del 22;
- noegress y archcheck en verde.

## UI (en el mismo PR, acordado con Front)

Lo mínimo para que el panel de hoy no se rompa con `protocol=ssh` hasta el PR del panel unificado:
- el aviso de algoritmos antiguos también con `ssh`;
- `nftLeftoverCmd("ssh")` quita las tablas viejas del 2222 (`macuahuitl_scp_2222` y `macuahuitl_sftp_2222`);
- las órdenes IOS de `ssh` usan el subprotocolo encendido (`scp` si están los dos);
- `TransferProto`, `subprotocol` y `expires` en `api.ts`.

## Fuera de alcance

- Extender o recortar un servidor abierto.
- Subir el tope de 4.
- Cambiar el cliente de transferencias: `scp://` y `sftp://` en `transfer get/put/ls` son el esquema del equipo
  remoto, no el servidor local.
