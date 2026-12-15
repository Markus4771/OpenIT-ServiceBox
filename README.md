# OpenIT-ServiceBox
Mobile und stationäre IT-Service- und Diagnoseplattform für Raspberry Pi 4/5 ARM64 und Debian 13 AMD64 (Proxmox oder Bare Metal).

## Stand
0.1.7-dev: Softwarecenter, lokaler privilegierter Helper, eingeschränkte Dienstaktionen und PXE-Vorbereitung. Keine Produktivfreigabe.

## Installation
Nur auf einem dedizierten Testsystem mit Internetzugang:
```bash
sudo apt update && sudo apt install -y git
git clone https://github.com/Markus4771/OpenIT-ServiceBox.git
cd OpenIT-ServiceBox
sudo bash install.sh
```
Nach Erstinstallation oder Update von 0.1.1-dev einmalig Administrator und LAN-Zugriff einrichten (kein Standardpasswort):
```bash
sudo -u openit-servicebox python3 /opt/openit-servicebox/current/app.py create-user admin --role admin
sudo -u openit-servicebox python3 /opt/openit-servicebox/current/app.py set-bind 0.0.0.0
sudo systemctl restart openit-servicebox
```
Port 8080 bleibt fest für den bisherigen Healthcheck. Bind-Adresse bleibt in SQLite bei Code-Updates erhalten. Ohne Admin und explizite Freigabe nur localhost. HTTP nur im isolierten Testnetz; produktiv TLS-Reverse-Proxy mit localhost-Bindung oder SSH-Tunnel verwenden. Weitere Benutzer: create-user NAME --role technician. Administratoren können weitere Benutzer auch im Web anlegen. Bearbeiten, Löschen und Passwortänderung stehen aus. Modulvormerkungen starten oder installieren keine Dienste.
Update aus dem ursprünglichen Checkout: `sudo bash update.sh`. Ein vorhandenes Git-Arbeitsverzeichnis wird nicht automatisch verändert.
Status: `systemctl status openit-servicebox`. Logs: `journalctl -u openit-servicebox`.

## Entwicklung in einem neuen Chat fortsetzen
> Setze die Entwicklung von https://github.com/Markus4771/OpenIT-ServiceBox fort. Lies README.md, PROJECT_CONTEXT.md, BACKLOG.md, ROADMAP.md, CHANGELOG.md, ARCHITECTURE.md, INTEGRATIONS.md, AGENTS.md und VERSION sowie den tatsächlichen Quellcode. Prüfe den aktuellen Commit und die Tests. Bearbeite die nächste offene Aufgabe, erhalte bestehende Funktionen und aktualisiere Dokumentation, Backlog und Version. Behaupte keine erfolgreichen Tests ohne Testergebnis.

## Sicherheit
DHCP bleibt deaktiviert. Keine Kundendaten, Agenten-Tokens oder Zugangsdaten ins Repository. GLPI entfällt. Zabbix und Netlock RMM sind geplant.

## Netzwerkrollen
Unter Netzwerk kann der Administrator Rollen speichern. Keine IP-Änderung, kein DHCP-Start. Nur eine PXE-Rolle; geänderte MAC-Adressen erfordern erneute Zuordnung. DHCP-Erkennung und benannte Netzwerkprofile bleiben offen. Linkgeschwindigkeit ist bei virtuellen Interfaces eventuell unbekannt. Für die IP-/Routenanzeige wird iproute2 benötigt (auf Debian meist vorhanden).

## Systemverwaltung
Unter /system werden feste Dienstnamen lesend abgefragt. Es werden keine Dienste gestartet oder gestoppt, keine Pakete installiert und keine Datenträger verändert. APT-Updates basieren auf dem vorhandenen Paketindex. Das eigene Journal ist nur für Administratoren sichtbar, soweit der Dienstbenutzer Leserechte besitzt. Privilegierte Dienststeuerung bleibt offen (NoNewPrivileges bleibt aktiv).

## Update ab 0.1.5-dev
Zwingend zuerst `git pull --ff-only`, dann `sudo bash update.sh`. Der alte Updater installiert den Helper nicht. Der neue Updater sichert die SQLite-Datenbank (manuelle Wiederherstellung), installiert die Helper-Unit und prüft den Webdienst. Die Paketinstallation ist absichtlich restriktiv: nicht freigegebene Abhängigkeiten werden abgewiesen. Nur FreshClam-Dienstaktionen; keine DHCP-/TFTP-Aktivierung. PXE zeigt zunächst ein Beispielmenü, kein Netzwerkboot. HTTP weiterhin nur isoliertes Testnetz.
