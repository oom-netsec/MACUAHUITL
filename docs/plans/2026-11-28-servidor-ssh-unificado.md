# Servidor SSH unificado (SCP y SFTP en un solo servidor)

Estado: mini-plan, sin código. Backend. Es el contrato que pide Front en §6 de su plan del ServerPanel unificado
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

- **`StartServerRequest.protocol`** acepta `ssh`.
  - `scp` y `sftp` siguen aceptados como alias de `ssh`: no se rechazan, para no romper scripts de `mctl`.
  - Un alias abre el mismo servidor unificado, con los dos subprotocolos.
  - Puerto por omisión 22, como hoy.
- **Lo que responde el núcleo dice siempre `ssh`**, también cuando se pidió con un alias:
  - `ServerReady.protocol`;
  - `ServerInfo.protocol`;
  - `TransferSession.protocol`;
  - `TransferRejection.protocol`;
  - el JSON de `transfer_json`.
- **Subprotocolo:** en cada transferencia, campo nuevo `subprotocol` con `scp` o `sftp` en:
  - `TransferSession` (campo 15);
  - `TransferRejection` (campo 11);
  - el JSON de `transfer_json`.

  Queda vacío si no es SSH, o si el rechazo llegó antes de elegir subprotocolo (origen negado, autenticación).
- **Auditoría:** cada transferencia y cada rechazo de un servidor `ssh` lleva `sub=scp` o `sub=sftp`.
  `transfer.serve.open` dice `proto=ssh`.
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
  - `session` atiende `exec scp` y `subsystem sftp` en el mismo servidor;
  - `Transfer` gana `Sub`;
  - `standard`, `RedirectHint` y los hints conocen `ssh`.
- `service/transfer`:
  - normaliza los alias a `ssh` al validar;
  - `defaultPort["ssh"] = 22`;
  - `expires` en `ready` y en `ListServers`;
  - `subprotocol` en sesiones, rechazos y JSON;
  - auditoría con `sub=`.
- `proto`: los campos nuevos (`buf lint` y `buf generate`).
- `mctl`: `--proto ssh`, `hint ssh` y la ayuda.
- El puente pasa los campos nuevos.

Pruebas, que fallan primero:
- un servidor `ssh` acepta un `scp` y un `sftp` reales en el mismo puerto, y cada sesión y su auditoría dicen su `sub`;
- el alias `scp` responde `protocol=ssh`;
- `expires` vale arranque + duración, con la acotada a 24 h y la de 0 → 30 min;
- el quinto servidor da `transfer.svc.max_servers`;
- `hint ssh` da la regla del 22;
- noegress y archcheck en verde.

## Fuera de alcance

- Extender o recortar un servidor abierto.
- Subir el tope de 4.
- Cambiar el cliente de transferencias: `scp://` y `sftp://` en `transfer get/put/ls` son el esquema del equipo
  remoto, no el servidor local.
