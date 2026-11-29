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
- **Tipo:** OpenPGP RSA 4096, con caducidad de 2 años. No Ed25519: el rpm de RHEL 8 (4.14) no verifica firmas EdDSA, y
  RSA lo verifican todos los dnf y apt soportados.
- **Generación:** la hace el dueño, una sola vez, con `tools/packaging/repo-key.sh`, que este plan agrega. El script:
  - crea un `GNUPGHOME` temporal (`mktemp -d`, 0700);
  - genera la llave con `gpg --batch --quick-gen-key "MACUAHUITL repo <190461823+oom-netsec@users.noreply.github.com>" rsa4096 sign 2y`;
  - exporta la pública armada a `deploy/repo/macuahuitl.asc`, que se sube al repo, e imprime la huella;
  - manda la privada armada directo a `gh secret set REPO_SIGNING_KEY --env repo`, por tubería: nunca toca disco fuera
    del temporal ni se imprime;
  - genera el certificado de revocación (`gpg --gen-revoke`, sin pedir nada al dueño). Lo deja en
    `~/macuahuitl-repo-revocacion-<huella>.asc` (0600) y al terminar dice, en una línea que no se puede pasar por alto,
    qué archivo es y que se mueve fuera de la máquina (USB o papel) y se borra de ahí. Sin ese paso el script no da por
    terminada la generación;
  - borra el `GNUPGHOME` temporal.

  Ninguna sesión de Claude corre el script ni ve la llave privada.
- **Dónde vive:** el secreto `REPO_SIGNING_KEY` vive en el entorno de Actions `repo`. Ese entorno exige aprobación
  manual (Release o el dueño) y solo acepta tags `v*`. Así un workflow de PR nunca la ve.
- **Rotación:**
  - Un mes antes de caducar, o ya si hay sospecha de fuga, se genera la nueva con el mismo script y se publica junto a la
    vieja: el `.repo` y el `.sources` listan las dos.
  - Se firma con la nueva desde el siguiente release.
  - La vieja se quita del `.repo` un release después.
  - Si hubo fuga, se publica la revocación y se avisa en el release.

## Qué se firma

- **dnf:**
  - cada `.rpm` (firma de cabecera, `gpgcheck=1`);
  - el `repodata/repomd.xml`, con firma separada `repomd.xml.asc` (`repo_gpgcheck=1`).
- **apt:** el `Release` del repo, como `InRelease` (clearsign) y `Release.gpg`. El `.deb` no se firma: apt confía en los
  hashes del `Release` firmado.
- **Orden dentro de `release.yml`:** el `.rpm` se firma en el job `build`, justo después de nfpm (`rpm --addsign` con
  la llave importada en un `GNUPGHOME` temporal). Así el `.rpm` del release, `SHA256SUMS`, la procedencia firmada y el
  repo son el mismo archivo. Esto exige que `build` corra en el entorno `repo`, como hoy ya recibe `MPACK_SIGNING_KEY`.

## Publicación (job nuevo `repo` en release.yml)

- **Dependencia y permisos:** `needs: build`, `environment: repo`, `permissions: pages: write, id-token: write`.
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
Signed-By: /usr/share/keyrings/macuahuitl.gpg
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
2. El dueño corre el script y crea el entorno `repo`; se sube `macuahuitl.asc`.
3. Firma del `.rpm` en `build` y job `repo` con la verificación. Primera publicación con el siguiente tag.
4. README: sección «Instalar desde el repositorio».

Cada entrega va en su PR, con revisión de Opus, y los cambios de `release.yml` además los revisa Release.

## Lo que decide el dueño

- Si se guarda una copia fuera de línea de la llave privada además del certificado de revocación. Sin copia, una
  pérdida obliga a rotar.
- El aviso de versión nueva: no (recomendado) o sí, con el diseño de arriba y su ADR.
