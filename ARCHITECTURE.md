# Architektur
Ziel: Python/FastAPI, Bootstrap, SQLite, systemd; dieser erste Prototyp nutzt nur Python-Standardbibliothek, um ohne zusätzliche Python-Pakete startfähig zu sein. SQLite wird für Benutzer, Sitzungen und Einstellungen genutzt; FastAPI noch nicht umgesetzt.
Code: /opt/openit-servicebox/current (root-owned, Releases unter /opt/openit-servicebox/releases).
Konfiguration: /etc/openit-servicebox; Zustand: /var/lib/openit-servicebox; Logs: journald; Archive zukünftig /srv/openit-servicebox/{iso,software,drivers,agents,backups,quarantine,reports}.
Dienst läuft als unprivilegierter Systembenutzer, bindet standardmäßig localhost, optional nach Admin-Einrichtung alle IPv4-Interfaces. Keine privilegierten Diagnoseoperationen im Webprozess. Später eng begrenzter privilegierter Helper, Rollenprüfung und Auditlog. Updates laden einen Commit aus dem festen Repository, wechseln einen Symlink und rollen bei fehlgeschlagenem Healthcheck auf alten Code zurück. Noch keine DB-Migration; spätere Datenmigration benötigt eigenes Backup/Rollback-Konzept.

Integrationsmodule kapseln externe Programme hinter festen Argumentlisten, Zeitlimits und eingeschränkten Berechtigungen. Keine frei eingegebenen Shellbefehle. Module melden Verfügbarkeit, Version und Fehler; Aufgaben erhalten Auditprotokolle. Details in INTEGRATIONS.md.

0.1.2-dev: PBKDF2-SHA256-Passwortspeicherung, serverseitige Sitzungen mit gehashten Tokens, CSRF-Token, Anmeldelimit, Rollenprüfung. SQLite bleibt unter /var/lib/openit-servicebox. HTTP ist nur für isolierte Tests vorgesehen; TLS und Secure-Cookie-Konfiguration stehen aus. Keine Schemaänderung am bestehenden Zustand erforderlich, da vorher keine Datenbank existierte. Port 8080 bleibt für alte Updater fest.

0.1.3-dev: additive SQLite-Tabellen module_preferences und audit. Modulvormerkung ist nur eine persistente Auswahl, keine Dienststeuerung. Paketstatus per festem dpkg-query-Aufruf, IP-Adressen per ip -j address show, keine Root-Rechte. Aktivitätsprotokoll enthält bis zu 1000 Einträge zu Modulvormerkung und Benutzeranlage, kein vollständiges Systemjournal. Web-Schreibzugriff nur Admin mit CSRF-Prüfung.

0.1.4-dev: additive Tabelle network_roles; Rollen an Interface-Name und MAC gebunden, eine PXE-Rolle maximal. Schreibzugriff nur Admin/CSRF. IP-Routen via festem ip-Aufruf, DNS aus resolv.conf, Linkgeschwindigkeit aus sysfs. Vorprüfung ist keine DHCP-Freigabe; keine Netzwerkänderungen.

0.1.5-dev: lesende Systemverwaltung über feste systemctl-, lsblk-, apt- und journalctl-Aufrufe mit Zeitlimit; CPU-Kurzzeitmessung über procfs. Keine zusätzlichen Berechtigungen, keine systemd-Änderung, keine Pakete installiert. Privilegierter Helper bleibt separater offener Arbeitsschritt, insbesondere weil NoNewPrivileges aktiv ist. Keine Freigabe beliebiger Shellbefehle oder DHCP-Dienste.

0.1.7-dev: separater Root-Helper über Unix-Socket mit Peer-UID-Prüfung, feste Paket-/Dienst-Allowlist, keine Shell. Webdienst bleibt unprivilegiert. APT-Simulation verweigert nicht freigegebene Abhängigkeiten; keine Netzwerkdienstpakete automatisch. SQLite-Onlinebackup im Root-Verzeichnis vor Codeupdate; keine automatische Datenrücksetzung. PXE nur Beispielmenü. Helper und Paketaktionen benötigen noch Integrations- und Sicherheitsprüfung.

0.2.0-dev: additive Tabelle boot_entries, lokale Bibliothek unter STATE/boot-library, nur flache sichere Dateinamen, keine Symlinks, Kernelparameter mit eingeschränktem Zeichensatz. Admin/CSRF für Profiländerungen; keine automatischen Bootdienste. Menüexport durch Dienstbenutzer; temporärer HTTP-Testserver ausschließlich manuell im isolierten Netz. ISO-Inventar ist kein ISO-Boot.

0.2.1-dev: authentifizierter Admin-Raw-Upload mit CSRF-Header, begrenzter Dateigröße, Speicherreserve, SHA256 beim Streaming und atomarer Veröffentlichung ohne Überschreibung. Keine Ausführung hochgeladener Dateien. Dateilöschung blockiert referenzierte Dateien. DHCP/TFTP bleiben aus.

0.2.2-dev: separater unprivilegierter HTTP-Prozess auf expliziter privater IPv4-Adresse Port 8081, aktive MAC-gebundene PXE-Rolle, keine Standardroute, keine überlappenden IPv4-Netze, Prüfung auch bei Requests. Nur lokale Bootdateien und dynamisches Menü, keine Verzeichnisauflistung. Manuelle Isolationsbestätigung erforderlich, keine Garantie der physischen Isolation. Kein automatischer Dienststart.

0.2.3-dev: Bootloaderinventar für BIOS x86, UEFI x86-64 und ARM64; PE-Header-Vorprüfung bei EFI, BIOS nur Mindestgröße. boot-plan erzeugt nach Netzprüfung eine TFTP-only-Konfigurationsvorschau auf stdout, keine privilegierte Aktion. Keine Bootloader gebündelt, keine Dienste aktiviert.

0.2.4-dev: dhcp-plan generiert ausschließlich Text nach PXE-Netzprüfung; DHCP-Pool innerhalb nutzbarer Adressen, Serveradresse ausgeschlossen, maximal 1024 Adressen. ProxyDHCP ohne Adressvergabe. Architektur-Tags und iPXE-Erkennung; Proxy-Chainloading noch praktisch zu prüfen. Lokale UDP-Listener-Abfrage, keine externe DHCP-Erkennung. Keine Aktivierung.

0.2.5-dev: root-seitige PXE-Vorbereitung, separate root-eigene TFTP-Dateien unter /srv/openit-servicebox/tftp, private HTTP-Bibliothek. Bestehende Dateien und Units bleiben erhalten. Keine automatische Aktivierung; manuelle Freigabe und Netzprüfung erforderlich. APT ist nicht transaktional zum Code-Rollback.

0.2.6-dev: Helper erweitert um feste PXE-Units, begrenzte Journalabfrage und Dienstaktionen. Start/Neustart erfordern root-eigene lokale Freigabe mit Fingerprint von Unit und Konfiguration, erneute Netzprüfung als unprivilegierter Benutzer und Konfliktprüfung. Physische Isolation bleibt Betreiberpflicht. Keine freien Shellbefehle oder frei wählbare Journalziele; keine Aktivierung beim Systemstart.

0.2.7-dev: privilegierter read-only Lease-Zugriff über festen Helper-Endpunkt, lokale Freigabe und Netzprüfung, festes Lease-Dateiziel ohne Symlink, begrenzte Dateigröße und Ergebniszahl. Keine beliebigen Dateipfade aus dem Web.

0.2.8-dev: strukturierte Web-Entwürfe über den Helper, Generierung als unprivilegierter Benutzer, dnsmasq-Syntaxprüfung, root-eigene atomare Entwurfsdatei. Live-Konfigurationsübernahme und Wiederherstellung nur lokal bei gestoppten PXE/TFTP-Diensten, eine Sicherungsgeneration, Freigabe wird widerrufen.

0.2.9-dev: Clonezilla-Import läuft unprivilegiert, prüft erwartete SHA256, extrahiert feste ISO-Pfade mit xorriso, veröffentlicht ohne Überschreibung, legt inaktives Profil an. Keine Root-Mounts oder Download-URLs aus Webeingaben.
