# Repositorio dnf/apt firmado en GitHub Pages

Estado: plan aprobado por Release (2026-11-28), sin código; entra en su PR de implementación. Backend + Release. Pedido del dueño (2026-11-28): que `dnf upgrade` y `apt upgrade` traigan
MACUAHUITL.

## Hoy

- `release.yml` (tag `v*`) arma con nfpm un `.rpm` y un `.deb` sin firmar, los sube al release de GitHub con
  `SHA256SUMS` y firma la procedencia (`attest-build-provenance`).
- Se instalan a mano: `dnf install ./macuahuitl-….rpm` o `apt install ./macuahuitl_….deb`.
- Ya hay un secreto de Actions de firma: `MPACK_SIGNING_KEY` (Ed25519, solo para los .mpack).
- El README promete «No telemetry, no update checks» (§ 177) y «no automatic updates» (§ 186).
- El modelo de amenazas cuenta «no update checks» como mitigación (THREAT_MODEL.md:37).

## Objetivo

- Un repositorio dnf y uno apt en `https://oom-netsec.github.io/MACUAHUITL/`, firmados con una llave nueva.
- Quien lo agregue recibe las versiones nuevas con el actualizador de su sistema. La app no hace nada nuevo.

## Llave de firma

- **Nueva y exclusiva del repo.** Nunca se usa, se lee ni se copia `~/.config/macuahuitl-firma` (la de los .mpack). La
  llave del repo no firma .mpack, y la de los .mpack no firma paquetes.
- **Tipo:** OpenPGP RSA 4096, solo firma (sin subllaves) y **sin caducidad** (decisión de Release, 2026-11-28). No
  Ed25519: el rpm de RHEL 8 (4.14) no verifica firmas EdDSA, y RSA lo verifican todos los dnf y apt soportados. Sin
  caducidad porque una llave vencida rompe `apt update` (EXPKEYSIG) y dnf a todos los que ya instalaron, haya o no
  release nuevo, y la rotación no les llega: bajaron el `.repo`, el `.sources` y la llave una sola vez.
- **Generación:** la hace el dueño, una sola vez, con `tools/packaging/repo-key.sh`, que este plan agrega. El script:
  - crea un `GNUPGHOME` temporal (`mktemp -d`, 0700);
  - genera la llave con `gpg --batch --quick-gen-key "MACUAHUITL repo <190461823+oom-netsec@users.noreply.github.com>" rsa4096 sign never`;
  - exporta la pública armada a `deploy/repo/macuahuitl.asc`, que se sube al repo, e imprime la huella;
  - manda la privada armada directo a `gh secret set REPO_SIGNING_KEY --env repo`, por tubería: nunca toca disco fuera
    del temporal ni se imprime;
  - guarda el certificado de revocación que gpg genera solo al crear la llave (`openpgp-revocs.d`, sin pedir nada al
    dueño; trae un «:» delante del BEGIN que se quita antes de importarlo). Lo deja en
    `~/macuahuitl-repo-revocacion-<huella>.asc` (0600) y al terminar dice, en una línea que no se puede pasar por alto,
    qué archivo es y que se mueve fuera de la máquina (USB o papel) y se borra de ahí. Sin ese paso el script no da por
    terminada la generación;
  - borra el `GNUPGHOME` temporal.

  Ninguna sesión de Claude corre el script ni ve la llave privada.
- **Dónde vive:** el secreto `REPO_SIGNING_KEY` vive en el entorno de Actions `repo`. Ese entorno exige aprobación
  manual (Release o el dueño) y solo acepta tags `v*`. Así un workflow de PR nunca la ve.
- **Comprobaciones del script antes de generar nada:** sesión de `gh`, que el entorno `repo` exista, exija aprobación
  manual (required reviewers) y esté limitado a tags `v*`; que ninguna ruta (destino, HOME, GNUPGHOME, TMPDIR, aunque
  se llegue por un enlace) sea `macuahuitl-firma`. La pública se escribe solo después de subir la privada.
- **Si hay fuga:** se publica la revocación (el certificado guardado fuera de línea), se genera otra llave con el mismo
  script y su pública se agrega a `macuahuitl.asc` sin quitar la anterior; el aviso va en el release.
- **Trabajo futuro (opción B, no ahora):** rotación que llegue sola a quien ya instaló: que el `.deb` y el `.rpm`
  instalen la llave del repo (`/usr/share/keyrings/macuahuitl.asc`, y el `.asc` de `gpgkey` con las dos llaves durante
  la transición), y una prueba de CI que avise antes de cualquier vencimiento. Solo tiene sentido si algún día se
  vuelve a una llave con caducidad.

## Qué se firma

- **dnf:**
  - cada `.rpm` (firma de cabecera, `gpgcheck=1`);
  - el `repodata/repomd.xml`, con firma separada `repomd.xml.asc` (`repo_gpgcheck=1`).
- **apt:** el `Release` del repo, como `InRelease` (clearsign) y `Release.gpg`. El `.deb` no se firma: apt confía en los
  hashes del `Release` firmado.
- **El mismo artefacto en todos lados (decisión de Release):** el job `release` sigue automático y sin la llave: arma y
  publica el release como hoy, con el `.rpm` sin firmar. El job `repo` (con la llave) firma ese `.rpm` y lo pone en lugar
  del suelto del release, así el `.rpm` del release, `SHA256SUMS`, la procedencia y el repositorio son el mismo archivo.
  Si el job `repo` no se aprueba, el release queda como hoy (`.rpm` sin firmar) y nada se rompe.
- **Cómo se firma:** nfpm ya firma el `.rpm` con `rpm.signature.key_file` (comprobado con rpm 6.1 de Fedora); evita
  instalar rpmsign en ubuntu, a cambio de un archivo temporal con la privada en el runner, que se borra al terminar.
  Alternativa: `rpm --addsign` con la llave en un `GNUPGHOME` temporal. Se decide en la entrega 3.

## Publicación (job nuevo `repo` en release.yml)

- **Dependencia y permisos:** `needs: release`, `environment: repo` (aprobación manual, solo tags `v*`),
  `permissions: contents: write, pages: write, id-token: write, attestations: write`. `MPACK_SIGNING_KEY` sigue siendo
  un secreto del repo para `release`; `REPO_SIGNING_KEY` solo existe en el entorno `repo`.
- **Orden exacto, para que `SHA256SUMS` y los assets nunca queden desparejados:**
  1. Baja del release el `.rpm`, el `.deb` y `SHA256SUMS`; verifica las sumas y la procedencia (`gh attestation verify`).
  2. Firma el `.rpm` en el runner y lo verifica (`rpm -K` con la llave publicada).
  3. Atestigua el `.rpm` firmado (`actions/attest-build-provenance`) y arma el `SHA256SUMS` nuevo (el viejo con la línea
     del `.rpm` cambiada).
  4. Reemplaza en el release el `.rpm` y `SHA256SUMS` (`gh release upload --clobber`, uno tras otro). Si algo falla
     antes de este paso, el release queda intacto. Si falla entre los dos uploads, el job sale con error y al volver a
     correrlo parte de lo publicado: un `.rpm` ya firmado (`rpm -K` lo dice) no se vuelve a firmar y `SHA256SUMS` se
     recalcula desde los assets, así que la segunda corrida deja el par coherente. Nunca se borra un asset sin haber
     subido su reemplazo.
  5. Arma el sitio (los dos repositorios, más `deploy/repo/macuahuitl.repo`, `macuahuitl.sources` y `macuahuitl.asc` en
     la raíz) y lo despliega a Pages. Si el despliegue falla, el release ya está bien y el job se reintenta.
- **Paquetes que publica:**
  - los `.rpm` y `.deb` de este release, del artefacto de `build`;
  - los de los **dos releases anteriores**, con `gh release download`, verificados contra su `SHA256SUMS` y con
    `gh attestation verify`. Así queda para volver una versión atrás sin que el sitio crezca sin tope.
- **dnf:** `createrepo_c rpm/` y luego `gpg --detach-sign --armor rpm/repodata/repomd.xml`.
- **apt:**
  - `apt-ftparchive packages` y `release` sobre `apt/pool/main/`, suite `stable` y componente `main`;
  - después, `gpg --clearsign` para `InRelease` y `gpg -abs` para `Release.gpg`.
- **Despliegue:** `actions/upload-pages-artifact` y `actions/deploy-pages`. Las versiones se fijan por SHA, como el
  resto del workflow. No hay rama `gh-pages`: los binarios no entran al historial de git.
- **Tamaño:** 3 versiones × (rpm + deb) quedan muy por debajo del límite de 1 GB de Pages.

## Archivos para el usuario

En el sitio y en `deploy/repo/`:

```ini
# /etc/yum.repos.d/macuahuitl.repo
[macuahuitl]
name=MACUAHUITL
baseurl=https://oom-netsec.github.io/MACUAHUITL/rpm/
enabled=1
gpgcheck=1
repo_gpgcheck=1
gpgkey=https://oom-netsec.github.io/MACUAHUITL/macuahuitl.asc
```

```
# /etc/apt/sources.list.d/macuahuitl.sources
Types: deb
URIs: https://oom-netsec.github.io/MACUAHUITL/apt/
Suites: stable
Components: main
Signed-By: /usr/share/keyrings/macuahuitl.asc
```

- El README explica cómo agregar el repo y bajar la llave, y da su huella para cotejarla a mano antes de confiar en ella.
- Los `.rpm` y `.deb` sueltos siguen en cada release, como hoy, para quien no quiera agregar el repo. El `.rpm` ya
  viene firmado y se verifica con `rpm -K`.

## Verificación

En el job `repo`, antes de desplegar, se sirve el sitio armado en un `python3 -m http.server` local y se corre:
- **Instalación limpia:** en un contenedor `fedora:latest` y en uno `debian:stable`, se agrega el repo con la llave
  publicada y se corre `dnf install macuahuitl` o `apt-get install macuahuitl`. Las dos tienen que pasar con la
  verificación de firma activa.
- **Firma rota:** se altera un byte del `.rpm` y del `Packages`. `dnf` y `apt` deben negarse. Si aceptan, el despliegue
  no sigue.
- **Firma del rpm:** `rpm -K` del `.rpm` firmado con la llave publicada.

## Aviso de «versión nueva» dentro de la app (opcional)

**Recomendación: no hacerlo.**

- **Choca con lo publicado:**
  - el README promete «no update checks» y «no automatic updates»;
  - el modelo de amenazas lo cuenta como mitigación;
  - la promesa de portada es «100% local».
- **Ya lo cubre el sistema:** con el repo agregado, GNOME Software, `dnf check-update` o `apt list --upgradable`
  avisan sin que la app salga a la red. Es cero código nuevo.

**Si aun así el dueño lo quiere, el diseño mínimo:**
- **Apagado por omisión.** Se prende en Ajustes («Avisar cuando haya versión nueva») o con
  `mctl prefs set update-check on`, y se apaga igual.
- **Endpoint:** un archivo estático, `https://oom-netsec.github.io/MACUAHUITL/latest.json` (`{"version":"v1.4.5"}`),
  que publica el job `repo`.
  - Sin API de GitHub, sin token ni identificador, sin cookies, User-Agent fijo `MACUAHUITL`. No manda la versión
    instalada: la comparación es local.
  - Como mucho una vez al día.
- **Dónde vive el código:** la salida va por `internal/diag` con `EgressGuard` (`Allow`/`Revoke`) y queda en la
  auditoría (`update.check`, destino y resultado). Así noegress sigue pasando: `net` solo se importa donde ya se permite.
- **Privacidad:** GitHub ve la IP y la hora de la consulta. El texto del ajuste lo dice.
- **ADR:** pide un ADR nuevo, «Consulta de versión opt-in», que cambie la promesa del README y el modelo de amenazas. No
  choca con los ADR vigentes (ninguno prohíbe una salida opt-in auditada), pero sí con la promesa pública. Por eso la
  decisión es del dueño.

## Entregas

1. `tools/packaging/repo-key.sh` y `deploy/repo/` (`.repo`, `.sources`, README). Sin llave todavía.
2. El dueño crea el entorno `repo` (aprobación manual, solo tags `v*`), activa Pages con la fuente «GitHub Actions» y
   corre el script; se sube `macuahuitl.asc` con su huella en `deploy/repo/README.md`.
3. Job `repo` en release.yml (firma, reemplazo del `.rpm` y de `SHA256SUMS`, sitio y verificación). Primera
   publicación con el siguiente tag.
4. README: sección «Instalar desde el repositorio».

Cada entrega va en su PR, con revisión de Opus, y los cambios de `release.yml` además los revisa Release.

## Decisiones tomadas

- Sin caducidad; revocación solo si hay fuga (Release, 2026-11-28).
- Sin aviso de versión nueva dentro de la app (Release, 2026-11-28; se le plantea al dueño).
- Job `repo` aparte con aprobación, que reemplaza el `.rpm` del release por el firmado (Release, 2026-11-28).

## Lo que decide el dueño

- Si se guarda una copia fuera de línea de la llave privada además del certificado de revocación. Sin copia, una
  pérdida obliga a generar otra llave.
