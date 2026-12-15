#!/usr/bin/env bash
# Called only by root from install/update. Never start or enable boot services.
set -euo pipefail
[[ $EUID -eq 0 ]] || exit 1
src="$(cd "$(dirname "$0")" && pwd)"
apt-get install -y --no-install-recommends --no-remove dnsmasq-base ipxe tftp-hpa iproute2 xorriso
install -d -m 0755 /srv/openit-servicebox/tftp /etc/openit-servicebox
install -d -m 0700 -o openit-servicebox -g openit-servicebox /var/lib/openit-servicebox/boot-library
for pair in undionly.kpxe:undionly.kpxe ipxe-amd64.efi:ipxe.efi ipxe-arm64.efi:ipxe-arm64.efi ipxe.pxe:ipxe.pxe snponly.efi:snponly.efi; do
    source_name="${pair%:*}"
    target="${pair#*:}"
    source_file="/usr/lib/ipxe/$source_name"
    if [[ ! -f "$source_file" ]]; then
        echo "Optionaler Bootloader fehlt: $source_file" >&2
        continue
    fi
    # Preserve existing customized files; do not follow destination symlinks.
    for dest in /srv/openit-servicebox/tftp /var/lib/openit-servicebox/boot-library; do
        if [[ ! -e "$dest/$target" && ! -L "$dest/$target" ]]; then
            if [[ "$dest" == /srv/* ]]; then
                install -m 0644 "$source_file" "$dest/$target"
            else
                runuser -u openit-servicebox -- cp --no-clobber "$source_file" "$dest/$target"
            fi
        fi
    done
done
# Existing manual units/configuration are deliberately preserved.
for unit in openit-boot openit-tftp openit-pxe; do
    dest="/etc/systemd/system/$unit.service"
    if [[ ! -e "$dest" && ! -L "$dest" ]]; then
        install -m 0644 "$src/systemd/$unit.service" "$dest"
    fi
done
systemctl daemon-reload
echo "PXE vorbereitet. Vorhandene Dienste bleiben unverändert; keine Aktivierung."
