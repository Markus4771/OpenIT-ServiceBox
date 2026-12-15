# OpenIT-ServiceBox

Mobile und stationäre IT-Service- und Diagnoseplattform für Raspberry Pi 4/5 (ARM64) und Debian 13 (AMD64, Proxmox-VM oder Bare Metal).

## Entwicklungsstand
Initialisierung; noch keine produktiv freigegebene Version. Ziel: 0.1.0.

## Installation
Auf einem dedizierten Testsystem:
```bash
git clone https://github.com/Markus4771/OpenIT-ServiceBox.git
cd OpenIT-ServiceBox
sudo bash install.sh
```
Updates: `sudo bash update.sh` (sobald implementiert).

## Entwicklung in einem neuen Chat fortsetzen
Kopiere folgenden Auftrag in ChatGPT:

> Setze die Entwicklung von https://github.com/Markus4771/OpenIT-ServiceBox fort. Lies README.md, PROJECT_CONTEXT.md, BACKLOG.md, ROADMAP.md, CHANGELOG.md, ARCHITECTURE.md, AGENTS.md und VERSION sowie den tatsächlichen Quellcode. Prüfe den aktuellen Commit und die Tests. Bearbeite die nächste offene Aufgabe, erhalte bestehende Funktionen und aktualisiere Dokumentation, Backlog und Version. Behaupte keine erfolgreichen Tests ohne Testergebnis.

## Sicherheit
DHCP bleibt standardmäßig deaktiviert. Kundendaten und Zugangsdaten gehören nicht ins Repository. GLPI wird nicht integriert; Zabbix und Netlock RMM sind geplant.
