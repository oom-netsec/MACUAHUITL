# deploy/repo

Repositorio dnf y apt de MACUAHUITL en GitHub Pages, firmado con una llave OpenPGP propia (plan:
`docs/plans/2026-11-28-repo-dnf-apt.md`). Con el repositorio agregado, `dnf upgrade` y `apt upgrade` traen las versiones
nuevas; la app no consulta nada.

- `macuahuitl.repo`: para `/etc/yum.repos.d/` (Fedora, RHEL y derivadas). Verifica la firma de cada `.rpm` y la de los
  metadatos.
- `macuahuitl.sources`: para `/etc/apt/sources.list.d/` (Debian, Ubuntu). Verifica el `Release` firmado.
- `macuahuitl.asc`: la llave pública del repositorio (la deja `tools/packaging/repo-key.sh`).

La llave del repositorio no es la de los paquetes de contenido (`.mpack`): cada una firma solo lo suyo.

## Antes de confiar en la llave

Compara su huella con la publicada aquí y en las notas del release:

```sh
curl -fsSL https://oom-netsec.github.io/MACUAHUITL/macuahuitl.asc | gpg --show-keys
```

Huella: (se publica con la primera llave)

## Agregar el repositorio

dnf:

```sh
sudo curl -fsSLo /etc/yum.repos.d/macuahuitl.repo https://oom-netsec.github.io/MACUAHUITL/macuahuitl.repo
sudo dnf install macuahuitl
```

apt (la llave armada va directo en `Signed-By`; no hace falta gpg):

```sh
sudo apt install -y curl ca-certificates
sudo curl -fsSLo /usr/share/keyrings/macuahuitl.asc https://oom-netsec.github.io/MACUAHUITL/macuahuitl.asc
sudo chmod 644 /usr/share/keyrings/macuahuitl.asc
sudo curl -fsSLo /etc/apt/sources.list.d/macuahuitl.sources https://oom-netsec.github.io/MACUAHUITL/macuahuitl.sources
sudo apt update && sudo apt install macuahuitl
```

Los `.rpm` y `.deb` sueltos siguen en cada release de GitHub para quien no quiera agregar el repositorio.

## La llave (dueño)

Se genera una vez con `tools/packaging/repo-key.sh`, en la máquina del dueño y con el entorno de Actions `repo` ya creado
(aprobación manual, solo tags `v*`; el script lo comprueba). Es RSA 4096, solo firma y sin caducidad: una llave vencida
rompería `apt update` y `dnf` a quien ya instaló. El script sube la privada al secreto `REPO_SIGNING_KEY` de ese entorno
por tubería (nunca toca disco fuera de un temporal que borra), deja la pública en `deploy/repo/macuahuitl.asc` y el
certificado de revocación en el `HOME`, para guardarlo fuera de la máquina (para usarlo: quitar el «:» delante de
`-----BEGIN` y `gpg --import`). Si la llave se filtra, se publica la revocación y se genera otra con el mismo script; la
pública nueva se agrega a `macuahuitl.asc` sin quitar la anterior.
