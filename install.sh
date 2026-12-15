#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Bitte mit sudo ausführen"; exit 1; }
source /etc/os-release
[[ "$ID" == debian || "$ID" == raspbian ]] && [[ "$VERSION_ID" == 13 ]] || { echo "Debian 13 oder Raspberry Pi OS auf Debian 13 erforderlich"; exit 1; }
case "$(dpkg --print-architecture)" in amd64|arm64) ;; *) echo "Nicht unterstützte Architektur"; exit 1;; esac
base=/opt/openit-servicebox
[[ ! -e "$base/current" && ! -L "$base/current" ]] || { echo "Bereits installiert. update.sh verwenden."; exit 1; }
src="$(cd "$(dirname "$0")" && pwd)"
apt-get update
apt-get install -y python3 git curl
getent passwd openit-servicebox >/dev/null || useradd --system --user-group --home-dir /var/lib/openit-servicebox --shell /usr/sbin/nologin openit-servicebox
install -d -m 0755 "$base/releases" /etc/openit-servicebox
install -d -m 0700 -o openit-servicebox -g openit-servicebox /var/lib/openit-servicebox
rel="$(mktemp -d "$base/releases/initial.XXXXXXXX")"
chmod 0755 "$rel"
install -m 0644 "$src/app.py" "$src/helper.py" "$src/VERSION" "$rel/"
ln -s "$rel" "$base/current"
install -m 0644 "$src/systemd/openit-servicebox.service" /etc/systemd/system/openit-servicebox.service
install -m 0644 "$src/systemd/openit-helper.service" /etc/systemd/system/openit-helper.service
bash "$src/pxe-prepare.sh"
systemctl daemon-reload
systemctl enable --now openit-helper
systemctl enable --now openit-servicebox
for i in {1..15}; do
    if curl --fail --silent --max-time 2 http://127.0.0.1:8080/health; then echo; exit 0; fi
    sleep 1
done
echo "Healthcheck fehlgeschlagen; journalctl -u openit-servicebox prüfen" >&2
exit 1
