# Architektur
Ziel: Python/FastAPI, Bootstrap, SQLite, systemd; dieser erste Prototyp nutzt nur Python-Standardbibliothek, um ohne zusätzliche Python-Pakete startfähig zu sein. FastAPI und SQLite sind noch nicht umgesetzt.
Code: /opt/openit-servicebox/current (root-owned, Releases unter /opt/openit-servicebox/releases).
Konfiguration: /etc/openit-servicebox; Zustand: /var/lib/openit-servicebox; Logs: journald; Archive zukünftig /srv/openit-servicebox/{iso,software,drivers,agents,backups,quarantine,reports}.
Dienst läuft als unprivilegierter Systembenutzer, bindet nur localhost. Keine privilegierten Diagnoseoperationen im Webprozess. Später eng begrenzter privilegierter Helper, Rollenprüfung und Auditlog. Updates laden einen Commit aus dem festen Repository, wechseln einen Symlink und rollen bei fehlgeschlagenem Healthcheck auf alten Code zurück. Noch keine DB-Migration; spätere Datenmigration benötigt eigenes Backup/Rollback-Konzept.

Integrationsmodule kapseln externe Programme hinter festen Argumentlisten, Zeitlimits und eingeschränkten Berechtigungen. Keine frei eingegebenen Shellbefehle. Module melden Verfügbarkeit, Version und Fehler; Aufgaben erhalten Auditprotokolle. Details in INTEGRATIONS.md.
