# Changelog
## 0.2.17-dev
- ClamAV-EICAR-Erkennung per Konsole und Webauftrag vom Nutzer bestätigt.
- Authentifizierter Live-Status alle zwei Sekunden, Laufzeit, echte Abschlusszähler, Fundprotokoll, farbliche Statusanzeige und Unterscheidung leerer Scans. Keine erfundenen Fortschrittsprozente.
- Fundanzeige ist noch keine sichere Dateireferenz für Bereinigung. Integrierter Selbsttest, USB-Mount, Quarantäne und Live-PXE weiterhin offen.

## 0.2.16.3-dev
- ClamAV-Prüfbereich mit asynchronen, unprivilegierten Scanaufträgen, Abbruch, Zeit-/Protokolllimit und persistenter Ergebnisanzeige. Kein USB-Mount, keine Löschung, keine Quarantäne; reale Engine-Tests offen.
- Install/Update versucht optionale AMD64-Memtest-Bootdateien aus APT zu extrahieren; keine Paketinstallation/GRUB-Änderung, fehlende Dateien kein Updateblocker. BIOS/UEFI und ARM64 praktisch offen.

## 0.2.16.2-dev
- Hardware-Dashboard mit CPU/RAM/Systemdateisystem-Momentaufnahme und Virtualisierung, technische Details einklappbar.
- Virenscanner-Seite mit ClamAV-Paket-/Versionsstatus, Signaturdateizeitstempeln, bestehender FreshClam-Dienststeuerung und USB-Inventar. Keine USB-Scanfreigabe, keine automatische Paketinstallation, kein Live-Scanner.

## 0.2.16.1-dev
- USB-Datenträgerinventar mit Anschluss, Modell und Seriennummer; SMART-Transporterkennung über scan-open mit enger Typ-Allowlist; strukturierte SMART/NVMe-Werte und Rohdetails. Physische Adaptertests offen. USB-Abfrage kann schlafende Geräte aufwecken.

## 0.2.16-dev
- Hardwarediagnose: CPU, RAM, Sensoren, Datenträger und auf lokale Blockgeräte begrenzte SMART/NVMe-Lesebefehle über Helper. Keine Selbsttests oder Schreibbefehle.
- Memtest86+ Menü für BIOS/UEFI und Aktivierungsschalter; Bootdateien manuell aus Debian-Paket extrahieren, keine GRUB-Änderung. Praxistest offen.

## 0.2.15-dev
- Lesbare Katalogversionsnamen (Zuordnung über Digest), Client-Menüwartezeit 5–120 Sekunden, Speicherübersicht je Profil.
- Explizite Deinstallation inaktiver verwalteter Profile, referenzierte Dateien bleiben geschützt; bekannte ISO optional nach SHA256-Prüfung. Keine globale automatische Löschung. Praxistest und Crash-Recovery offen.
- Gruppiertes iPXE-Menü vom Nutzer bestätigt.

## 0.2.14-dev
- Clonezilla 3.3.5-7 AMD64 als automatischer Download; SHA256 gemäß https://clonezilla.org/downloads/stable/checksums.php.
- Kategorisierte iPXE-Einträge, zusätzliche SystemRescue-Grafikoption mit dostartx, RAM-Empfehlungen.
- SystemRescue-Konsole mit 8 GiB im Praxistest bestätigt; neue Menüfunktion und Clonezilla-Neudownload praktisch offen. Keine vollständige Dateilöschung oder Memtest-Integration in dieser Version.

## 0.2.13-dev
- Rettungssystemverwaltung mit Live-Status (3 Sekunden), Fortschrittsbalken, deutschen Meldungen und Erkennung vorhandener vollständiger Bootprofile.
- Direkte Aktivierung/Deaktivierung, Schutz vor doppelter Kataloginstallation und explizite Entfernung inaktiver Profile ohne Dateilöschung. Expertenimport eingeklappt.
- GParted Installation und PXE-Boot vom Nutzer bestätigt. SystemRescue Praxistest offen. Clonezilla-Download und vollständige Dateibereinigung noch offen.

## 0.2.12-dev
- Automatische Installation von GParted Live 1.8.1-6 und SystemRescue 13.03 (AMD64), HTTPS, fest hinterlegte offizielle SHA256, automatische PXE-IP-Erkennung, serialisierte Hintergrundaufträge und SQLite-Status mit manuellem Reload. Keine automatische Bootprofilaktivierung.
- Fest definierte Versionen statt dynamischem Versionsfinder; keine GPG-Prüfung, Clonezilla weiterhin manuell. Download und Boot praktisch offen.
- Katalogtest aus 0.2.11 korrigiert (CI erfolgreich vor dieser Erweiterung).

## 0.2.11-dev
- SystemRescue ISO-Import mit SHA256 und interner SHA512-Prüfung, festen ArchISO-HTTP-Aliasen, inaktivem Profil, DHCP/BOOTIF und nomdlvm. Separater Microcode nicht geladen; Praxistest offen.
- Schutz referenzierter ArchISO-Dateien, Regressionstest mit simulierter Extraktion. Keine Änderung der DHCP-Konfiguration oder automatische Datenträgeraktion.

## 0.2.10-dev
- Gemeinsamer Debian-Live-Import für Clonezilla und GParted; eigene Kernelparameter und inaktive Profile. GParted-Importtest ergänzt (Extraktion simuliert).
- Clonezilla UEFI-Praxistest vom Nutzer bestätigt; GParted BIOS/UEFI noch offen.
- Katalogstatus und Prüfung der Live-Datei bei Aktivierung verbessert. SystemRescue und automatische Downloads bleiben offen.

## 0.2.9.1-dev
- Clonezilla übernimmt IPv4 und Netzmaske aus iPXE net0; kein zweites DHCP im Initramfs nötig. Bestehende importierte Profile werden beim DB-Init idempotent migriert.
- BIOS-Testsyntax für Kernel/Initrd wiederhergestellt; Regressionstest ergänzt. Manuelle IP-Korrektur im Proxmox-Test erfolgreich; Release und UEFI noch zu prüfen.
- Keine Änderung am DHCP-Server, keine automatische Dienstaktivierung. HTTP-Bootdienst nach Update separat neu starten.

## 0.2.9-dev
- Clonezilla-ISO-Import mit verpflichtender SHA256, xorriso-Extraktion und inaktivem Bootprofil. xorriso wird über Install/Update bereitgestellt.
- Kein automatischer Download, keine automatische Datenträgeraktion. Praxistest offen.

## 0.2.8-dev
- Web-Konfigurationsentwürfe mit dnsmasq-Syntaxprüfung; lokale Übernahme mit Sicherung und erneuter Freigabe; keine automatische Dienstaktivierung.
- Rettungskatalog mit Herstellerlinks (keine Downloadautomatisierung).
- 0.2.7-dev Oberfläche und DHCP-Lease-Abfrage praktisch bestätigt.

## 0.2.7-dev
- Kompakte PXE-Dienstkarten mit deutschen Bezeichnungen, Status und gemeinsamer Sicherheitsbestätigung je Dienst.
- Lesende DHCP-Leases, gefiltert auf das lokal freigegebene PXE-Netz, keine Live-Erreichbarkeitsprüfung.
- Web-Start in 0.2.6.x nach Setzen des Kontrollkästchens vom Nutzer bestätigt.

## 0.2.6.1-dev
- Leere Ergebnisanzeige korrigiert, tatsächlichen Dienstzustand geprüft, Freigabefehler im Web und Journal sichtbar; lokale check-pxe-Diagnose ohne Start.
- Web-Startursache noch nicht bestätigt; Freigabeprüfung unverändert.

## 0.2.6-dev
- PXE-Webstatus, begrenzte Journalabfrage, Stoppen, lokal freigegebener Start/Neustart und Konfigurationsvorschau.
- Root-Freigabe bindet Dienstkonfiguration und Adresse; Netzprüfung vor Start. Keine Autostartsteuerung. Update 0.2.5-dev praktisch bestätigt.

## 0.2.5-dev
- Install/Update bereiten PXE-Pakete, Bootloader und drei systemd-Units vor, ohne bestehende manuelle Konfigurationen zu überschreiben oder PXE-Dienste zu aktivieren.
- TFTP-Vorschau verwendet separates /srv-Verzeichnis. BIOS-PXE-Menü in manueller Proxmox-Testinstallation bestätigt; neue Automatisierung, UEFI und ARM64 noch offen.

## 0.2.4-dev
- DHCP-/ProxyDHCP-Konfigurationsvorschau, Poolvalidierung, Architekturzuordnung, iPXE-Erkennung und lokale UDP-Portprüfung.
- Keine Dienstaktivierung, keine externe DHCP-Erkennung, dnsmasq-Syntax und Boot-Praxistest offen. CI 0.2.3-dev erfolgreich.

## 0.2.3-dev
- BIOS/UEFI-Bootloaderinventar, einfache Formatprüfung, TFTP-only-Konfigurationsvorschau.
- Keine TFTP/DHCP-Aktivierung oder bestätigte Bootfähigkeit. CI 0.2.2-dev erfolgreich.

## 0.2.2-dev
- Eigenständiger manueller HTTP-Bootdienst, dynamisches iPXE-Menü und Netzprüfung.
- 0.2.1-dev Update/Healthcheck durch Anwender bestätigt, CI erfolgreich. Boot- und Upload-Praxistests offen. Kein DHCP/TFTP.

## 0.2.1-dev
- Browserupload mit Fortschrittsanzeige, SHA256, Speicherreserve, Dateiverwaltung und Löschen inaktiver Bootprofile.
- Keine automatische ISO-Aufbereitung oder DHCP/TFTP. Praxisprüfung offen.

## 0.2.0-dev
- Lokale Bootbibliothek und ISO-Inventar, persistente Kernel/Initrd-Profile, Aktivierung, iPXE-Menüvorschau und Konsolenexport.
- Manueller HTTP-Test dokumentiert. Keine DHCP/TFTP-Aktivierung, kein Browserupload und keine fertig getesteten Rettungssysteme.
- Dashboard 0.1.7-dev vom Anwender bestätigt; Helper-Test offen.

## 0.1.7-dev
- Softwarecenter, restriktiver Unix-Socket-Helper, FreshClam-Dienstaktionen, SQLite-Backup vor Update, PXE-Vorbereitungsseite.
- Keine automatische DHCP/TFTP-Installation oder Aktivierung; keine funktionale ISO-Bootkette. Praxis- und Sicherheitstests offen.

## 0.1.5-dev
- Systemmenü mit CPU-Kurzzeitmessung, OS/Kernel, Hardware/Virtualisierung, Dienststatus, Datenträgern, lokalem APT-Updateindex, Selbsttest und begrenztem Journal.
- Netzwerkübersicht der Vorversion vom Anwender bestätigt. Dienststeuerung und Paketinstallation weiterhin offen. Neue Version noch nicht praktisch getestet.

## 0.1.4-dev
- Netzwerkrollen, Standardrouten, DNS-Resolver, Linkgeschwindigkeit und unverbindliche PXE-Vorprüfung.
- Dashboard und Update der Vorversion vom Anwender bestätigt. DHCP-Erkennung, benannte Profile und neue Praxistests offen.

## 0.1.3-dev
- Seitenmenü, RAM-/Speicheranzeige, Laufzeit, IP-Adressen.
- Persistente Modulvormerkung, lesende Paketprüfung, Admin-Web-Benutzeranlage, Aktivitätsprotokoll.
- Update und Admin-Anmeldung der Vorversion durch Anwender bestätigt. Neue Version noch nicht praktisch getestet.

## 0.1.2-dev
- Deutsche Navigation, Login/Logout, SQLite, Administrator-/Technikerrolle, Benutzerübersicht, lesende Netzwerk- und Modulübersicht.
- Persistente LAN-Freigabe nach einmaliger lokaler Admin-Einrichtung; kein Standardpasswort.
- Debian-13-AMD64-Erstinstallation der Vorversion durch Anwender bestätigt. Neue Version und Update/Rollback nicht praktisch getestet.

## 0.1.1-dev
- Integrationsstrategie und sieben zusätzliche Evaluierungsaufgaben dokumentiert.
- Keine neuen ausführbaren Diagnosemodule; keine externen Pakete installiert.

## 0.1.0-dev
- Projektdokumentation, Backlog und Roadmap.
- Lokaler Dashboard-Prototyp und Health-Endpunkt.
- Installations- und Updateskript mit Code-Rollback und systemd-Dienst.
- Tests vorbereitet; reale Installation und Update noch nicht bestätigt.
