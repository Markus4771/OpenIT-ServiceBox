#!/usr/bin/env bash
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Bitte mit sudo ausführen"; exit 1; }
base=/opt/openit-servicebox
[[ -L "$base/current" ]] || { echo "Zuerst install.sh ausführen"; exit 1; }
exec 9>/run/lock/openit-servicebox-update.lock
flock -n 9 || { echo "Update läuft bereits"; exit 1; }
old="$(readlink -f "$base/current")"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
git clone --depth 1 --branch main https://github.com/Markus4771/OpenIT-ServiceBox.git "$tmp/repo"
rel="$(mktemp -d "$base/releases/update.XXXXXXXX")"
chmod 0755 "$rel"
install -m 0644 "$tmp/repo/app.py" "$tmp/repo/VERSION" "$rel/"
python3 -m py_compile "$rel/app.py"
switch_release() {
    ln -s "$1" "$base/.current-next"
    mv -Tf "$base/.current-next" "$base/current"
}
health() {
    for i in {1..15}; do
        curl --fail --silent --max-time 2 http://127.0.0.1:8080/health && return 0
        sleep 1
    done
    return 1
}
# This prototype only updates application code, not service definitions or database schemas.
switch_release "$rel"
if systemctl restart openit-servicebox && health; then
    echo; echo "Update erfolgreich"; exit 0
fi
echo "Update fehlgeschlagen, stelle vorherigen Code wieder her" >&2
switch_release "$old"
systemctl restart openit-servicebox
health || echo "Rollback-Healthcheck fehlgeschlagen" >&2
exit 1
