#!/usr/bin/env bash
set -euo pipefail

mode=${1:---validar}
if [[ $# -gt 1 || ( $mode != --validar && $mode != --aplicar ) ]]; then
    printf 'Uso: %s [--validar | --aplicar]\n' "$0" >&2
    exit 2
fi
if [[ $mode == --aplicar && $EUID != 0 ]]; then
    printf 'Aplicar el cambio al servicio P03 requiere una sesión de administrador.\n' >&2
    exit 1
fi

config=/etc/sdn-p03/suricata.yaml
rules=/etc/sdn-p03/marker.rules
service=sdn-p03-ids.service
work=$(mktemp -d)
staged=
backup=
rollback=0
cleanup() {
    if (( rollback )); then
        local restored
        if restored=$(mktemp -- "$config.r3-restore.XXXXXX") &&
            cp -p -- "$backup" "$restored" && mv -f -- "$restored" "$config" &&
            systemctl restart "$service"; then
            printf 'Se recuperó la configuración anterior de P03.\n' >&2
        else
            printf 'Comprueba el servicio P03 y su respaldo en %s.\n' "$backup" >&2
            if [[ -n $restored ]]; then
                rm -f -- "$restored"
            fi
        fi
    fi
    rm -rf -- "$work"
    if [[ -n $staged ]]; then
        rm -f -- "$staged"
    fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

cp -- "$config" "$work/original.yaml"
state=$(python3 - "$work/original.yaml" "$work/propuesta.yaml" <<'PY'
from pathlib import Path
import re
import sys

source, destination = map(Path, sys.argv[1:])
text = source.read_text(encoding="utf-8")
block = r"(?m)(^    filename: eve\.json\n    types:\n    - alert\n)(    - flow\n)?(?=\S|\Z)"
updated, count = re.subn(block, r"\g<1>    - flow\n", text)
if count != 1:
    raise SystemExit("La salida EVE activa difiere de la configuración revisada.")
destination.write_text(updated, encoding="utf-8")
print("actual" if text == updated else "propuesta")
PY
)

/usr/bin/suricata -T -k none -c "$work/propuesta.yaml" -S "$rules" -l "$work"
if [[ $mode == --validar || $state == actual ]]; then
    printf 'Validación terminada. Estado de flow: %s.\n' "$state"
    exit 0
fi

if ! cmp -s -- "$config" "$work/original.yaml"; then
    printf 'La configuración cambió durante la validación. Revisa la versión activa.\n' >&2
    exit 1
fi
backup=$(mktemp -- "$config.r3-prev.XXXXXX")
staged=$(mktemp -- "$config.r3-new.XXXXXX")
cp -p -- "$config" "$backup"
cp -p -- "$config" "$staged"
cat -- "$work/propuesta.yaml" > "$staged"
rollback=1
mv -f -- "$staged" "$config"
staged=

if systemctl restart "$service" && sleep 2 && systemctl is-active --quiet "$service"; then
    rollback=0
    printf 'Flow habilitado en %s. Respaldo: %s\n' "$service" "$backup"
    exit 0
fi

exit 1
