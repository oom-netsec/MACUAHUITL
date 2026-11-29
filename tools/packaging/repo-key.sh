#!/usr/bin/env bash
# repo-key.sh genera la llave OpenPGP del repositorio dnf/apt de MACUAHUITL (docs/plans/2026-11-28-repo-dnf-apt.md).
#
# Lo corre el dueño, una vez (y otra en cada rotación), en su máquina:
#   tools/packaging/repo-key.sh            genera la llave, sube la privada al secreto REPO_SIGNING_KEY del entorno de
#                                          Actions «repo» y deja la pública en deploy/repo/macuahuitl.asc
#   tools/packaging/repo-key.sh --prueba   lo mismo sin tocar GitHub: la privada se exporta y se descarta (para las pruebas)
#
# La llave privada vive solo en un GNUPGHOME temporal (0700) que se borra al salir, y pasa a gh por tubería: nunca se
# escribe en otro lado ni se imprime. Esta llave no es la de los .mpack: el script se niega a tocar ~/.config/macuahuitl-firma.
set -euo pipefail

prueba=0
case "${1:-}" in
--prueba) prueba=1 ;;
"") ;;
*)
	echo "uso: $0 [--prueba]" >&2
	exit 2
	;;
esac

uid="MACUAHUITL repo <190461823+oom-netsec@users.noreply.github.com>"
repo="oom-netsec/MACUAHUITL"
raiz="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
pub="${REPO_KEY_PUB:-$raiz/deploy/repo/macuahuitl.asc}"

# Nunca la llave de firma de los .mpack: ni su carpeta como GNUPGHOME, ni como destino.
for p in "${GNUPGHOME:-}" "$pub" "$HOME"; do
	case "$p" in
	*macuahuitl-firma*)
		echo "repo-key: me niego a usar $p: macuahuitl-firma es la llave de los .mpack, no la del repo" >&2
		exit 1
		;;
	esac
done

command -v gpg >/dev/null || {
	echo "repo-key: falta gpg" >&2
	exit 1
}
if [[ $prueba == 0 ]]; then
	command -v gh >/dev/null || {
		echo "repo-key: falta gh (con sesión iniciada como el dueño del repo)" >&2
		exit 1
	}
	# El entorno «repo» se crea antes a mano (Settings → Environments): aprobación manual y solo tags v*.
	if ! gh api "repos/$repo/environments/repo" >/dev/null 2>&1; then
		echo "repo-key: no existe el entorno de Actions «repo» en $repo; créalo primero (aprobación manual, solo tags v*)" >&2
		exit 1
	fi
fi

GNUPGHOME="$(mktemp -d)"
export GNUPGHOME
chmod 700 "$GNUPGHOME"
trap 'gpgconf --kill all >/dev/null 2>&1 || true; gpgconf --remove-socketdir >/dev/null 2>&1 || true; rm -rf "$GNUPGHOME"' EXIT

gpg --batch --quiet --pinentry-mode loopback --passphrase '' --quick-gen-key "$uid" rsa4096 sign 2y
fpr="$(gpg --batch --with-colons --list-secret-keys "$uid" | awk -F: '$1 == "fpr" { print $10; exit }')"
[[ $fpr =~ ^[0-9A-F]{40}$ ]] || {
	echo "repo-key: no pude leer la huella" >&2
	exit 1
}

# La revocación: gpg la deja al generar la llave; se copia al HOME del dueño (0600) para guardarla fuera de la máquina.
rev="$HOME/macuahuitl-repo-revocacion-$fpr.asc"
[[ -e $rev ]] && {
	echo "repo-key: ya existe $rev; no lo piso" >&2
	exit 1
}
(
	umask 077
	cp "$GNUPGHOME/openpgp-revocs.d/$fpr.rev" "$rev"
)

mkdir -p "$(dirname "$pub")"
gpg --batch --armor --export "$fpr" >"$pub"

if [[ $prueba == 1 ]]; then
	n="$(gpg --batch --pinentry-mode loopback --passphrase '' --armor --export-secret-keys "$fpr" | wc -c)"
	[[ $n -gt 0 ]] || {
		echo "repo-key: no se pudo exportar la privada" >&2
		exit 1
	}
	echo "repo-key (prueba): la privada se exportó y se descartó; nada se subió a GitHub"
else
	gpg --batch --pinentry-mode loopback --passphrase '' --armor --export-secret-keys "$fpr" |
		gh secret set REPO_SIGNING_KEY --env repo --repo "$repo"
	echo "repo-key: la privada está en el secreto REPO_SIGNING_KEY del entorno «repo»"
fi

cat <<EOF

Huella de la llave del repo: $fpr
Pública: $pub (súbela al repo y pon la huella en deploy/repo/README.md)

################################################################################
#  CERTIFICADO DE REVOCACIÓN: $rev
#  Muévelo YA fuera de esta máquina (USB o papel) y bórralo de aquí.
#  Sin él, una fuga de la llave no se puede anunciar.
################################################################################
EOF
