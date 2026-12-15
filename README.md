# OpenIT-ServiceBox
Mobile und stationäre IT-Service- und Diagnoseplattform für Raspberry Pi 4/5 ARM64 und Debian 13 AMD64 (Proxmox oder Bare Metal).

## Stand
0.1.1-dev: Dashboard, lokaler HTTP-Dienst, Systemübersicht und Installations-/Updateskript als erster ungetesteter Prototyp. Noch keine Benutzerverwaltung, keine produktive Freigabe und kein PXE-Dienst.

## Installation
Nur auf einem dedizierten Testsystem mit Internetzugang:
```bash
sudo apt update && sudo apt install -y git
git clone https://github.com/Markus4771/OpenIT-ServiceBox.git
cd OpenIT-ServiceBox
sudo bash install.sh
```
Der Dienst lauscht ausschließlich auf 127.0.0.1:8080. Auf dem Notebook per SSH-Tunnel zugreifen: `ssh -L 8080:127.0.0.1:8080 BENUTZER@SERVER-IP`. Browser: http://127.0.0.1:8080.
Update aus dem ursprünglichen Checkout: `sudo bash update.sh`. Ein vorhandenes Git-Arbeitsverzeichnis wird nicht automatisch verändert.
Status: `systemctl status openit-servicebox`. Logs: `journalctl -u openit-servicebox`.

## Entwicklung in einem neuen Chat fortsetzen
> Setze die Entwicklung von https://github.com/Markus4771/OpenIT-ServiceBox fort. Lies README.md, PROJECT_CONTEXT.md, BACKLOG.md, ROADMAP.md, CHANGELOG.md, ARCHITECTURE.md, INTEGRATIONS.md, AGENTS.md und VERSION sowie den tatsächlichen Quellcode. Prüfe den aktuellen Commit und die Tests. Bearbeite die nächste offene Aufgabe, erhalte bestehende Funktionen und aktualisiere Dokumentation, Backlog und Version. Behaupte keine erfolgreichen Tests ohne Testergebnis.

## Sicherheit
DHCP bleibt deaktiviert. Keine Kundendaten, Agenten-Tokens oder Zugangsdaten ins Repository. GLPI entfällt. Zabbix und Netlock RMM sind geplant.
