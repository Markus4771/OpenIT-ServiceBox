# OpenIT-ServiceBox
Mobile und stationäre IT-Service- und Diagnoseplattform für Raspberry Pi 4/5 ARM64 und Debian 13 AMD64 (Proxmox oder Bare Metal).

## Stand
0.2.16-dev: Hardwarediagnose mit CPU/RAM/Sensoren, begrenzten SMART/NVMe-Lesebefehlen und Memtest86+ PXE-Profil. Praxistest offen.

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

## Lokale Bootbibliothek und erster manueller iPXE-Test

Dateien aus vertrauenswürdigen Quellen herunterladen und Prüfsummen selbst gegen Herstellerangaben prüfen. Keine Kundendaten in der Bootbibliothek ablegen. ISO-Dateien werden nur erfasst. Für Linux-Bootprofile sind extrahierter Kernel, Initrd und distributionsspezifische Parameter erforderlich.

```bash
sudo install -d -m 0700 -o openit-servicebox -g openit-servicebox /var/lib/openit-servicebox/boot-library
sudo install -m 0600 -o openit-servicebox -g openit-servicebox /PFAD/ZUM/KERNEL /var/lib/openit-servicebox/boot-library/vmlinuz
sudo install -m 0600 -o openit-servicebox -g openit-servicebox /PFAD/ZUR/INITRD /var/lib/openit-servicebox/boot-library/initrd.img
```

Unter PXE-Boot ein Profil anlegen und aktivieren. Das Menü exportieren:

```bash
sudo -u openit-servicebox sh -c 'python3 /opt/openit-servicebox/current/app.py export-boot-menu > /var/lib/openit-servicebox/boot-library/menu.ipxe'
```

Nur in einem tatsächlich isolierten Testnetz mit eigener statischer IPv4-Adresse (Beispiel 192.168.77.1, nicht die Managementadresse) temporär:

```bash
sudo -u openit-servicebox python3 -m http.server 8081 --bind 192.168.77.1 --directory /var/lib/openit-servicebox/boot-library
```

Der temporäre HTTP-Server bietet die gesamte Bibliothek ohne Anmeldung an. Keine vertraulichen Dateien ablegen; nach dem Test Strg+C. In einem bereits gestarteten iPXE-Client mit passender IP-Konfiguration `chain http://192.168.77.1:8081/menu.ipxe`. Bootparameter müssen zur Distribution passen. Kein DHCP, TFTP, Secure Boot oder ISO-Chainloading eingerichtet. BIOS/UEFI-iPXE-Binaries und vollständige Rettungssystemprofile sind noch offen.

## Browserupload
Unter PXE-Boot als Administrator eine Datei wählen. Maximal 16 GiB pro Datei, 2 GiB Speicherreserve, keine Überschreibung; optional Hersteller-SHA256 eingeben. Upload wird gestreamt, nicht im RAM gesammelt. Prüfsumme kann nachträglich berechnet werden. Löschen erfordert Bestätigung; referenzierte Dateien bleiben geschützt. Inaktive Bootprofile können gelöscht werden. Nur vertrauenswürdige Bootdateien importieren. HTTP weiterhin isoliertes Testnetz. Kein automatischer ISO-Boot.

## HTTP-Bootdienst ab 0.2.2-dev
Die vorherige Anleitung mit python3 -m http.server ist überholt. Eine zweite NIC in einer isolierten Proxmox-Bridge ohne physische Ports einrichten, statische IP 192.168.77.1/24 ohne Gateway vergeben und im Netzwerkmenü Rolle PXE zuweisen. Erst nach manueller Prüfung der Isolation:
```bash
sudo -u openit-servicebox python3 /opt/openit-servicebox/current/app.py serve-boot 192.168.77.1 --isolated-test-network
```
Client mit statischer IP aus demselben Netz und bereits gestarteter iPXE-Shell: `chain http://192.168.77.1:8081/menu.ipxe`. Keine Verzeichnisauflistung, keine Verwaltungsdaten, dynamisches Menü, Zugriff auf Bootbibliothek ohne Login. Netzprüfung bei jedem Abruf; keine Garantie für physische Isolation oder Schutz gegen alle Routingkonfigurationen. Strg+C beendet den Dienst. Kein DHCP, TFTP, automatischer Start, HTTP-Range oder fertige distributionsspezifische Bootprofile.

## BIOS/UEFI-Vorbereitung
Importiere geprüfte iPXE-Binaries unter den Namen undionly.kpxe (BIOS x86), ipxe.efi (UEFI x86-64), optional ipxe-arm64.efi (UEFI ARM64). Die PXE-Seite zeigt Verfügbarkeit und eine rudimentäre Formatprüfung; BIOS-Dateien werden nur auf Mindestgröße geprüft. Keine Secure-Boot-Garantie. Der Server selbst kann ARM64 oder AMD64 sein, die Bootdatei muss zur Client-Firmware passen.

`sudo -u openit-servicebox python3 /opt/openit-servicebox/current/app.py boot-plan 192.168.77.1` erzeugt nach der Netzwerkprüfung eine reine TFTP-dnsmasq-Konfigurationsvorschau ohne DHCP/DNS. Nicht ungeprüft übernehmen: Dateirechte, Dienstbenutzer, Firewall, vorhandene Dienste und Isolation müssen separat geklärt werden. Es wird kein TFTP-Dienst installiert oder gestartet. Für einen ersten Test weiterhin manuell gestartetes iPXE mit HTTP verwenden.

## DHCP-/ProxyDHCP-Vorschau
Nur auf dem isolierten Testnetz mit zugewiesener PXE-Rolle:
```bash
sudo -u openit-servicebox python3 /opt/openit-servicebox/current/app.py dhcp-plan 192.168.77.1 dhcp --start 192.168.77.100 --end 192.168.77.150
sudo -u openit-servicebox python3 /opt/openit-servicebox/current/app.py dhcp-plan 192.168.77.1 proxy
```
Die Ausgabe ist eine nicht validierte dnsmasq-Konfigurationsvorlage; vor Verwendung dnsmasq-Syntax, TFTP-Dateirechte und tatsächliche Netzisolation prüfen. DHCP-Modus vergibt IPs ohne Router/DNS-Optionen. ProxyDHCP setzt vorhandenen DHCP voraus, iPXE benötigt dort ein eingebettetes Skript oder manuellen chain-Befehl. Lokale Portprüfung erkennt keine entfernten DHCP-Server. Keine Dienste werden installiert oder gestartet.

## PXE-Vorbereitung ab 0.2.5-dev
Install und Update installieren dnsmasq-base (nicht dnsmasq), ipxe, tftp-hpa und iproute2. Verfügbare Paket-Bootloader werden in /srv/openit-servicebox/tftp und die private Bootbibliothek kopiert, fehlende Dateien gemeldet. Vorhandene Dateien, manuelle Units und Konfigurationen bleiben unverändert. Kein automatischer Bootloader-Ersatz, keine Aktivierung oder Neustarts der PXE-Dienste durch das Update. APT-Änderungen werden nicht durch Code-Rollback zurückgenommen. Internet für Paketinstallation erforderlich.
Neue Units: openit-boot, openit-tftp, openit-pxe. Für die neue HTTP-Unit muss root /etc/openit-servicebox/boot.env mit BOOT_ADDRESS=<statische PXE-IP> anlegen. TFTP- und PXE-Unit benötigen die jeweils manuell geprüfte tftp.conf bzw. pxe.conf unter /etc/openit-servicebox. Erzeuge Vorschauen per boot-plan/dhcp-plan wie oben, prüfe Isolation, Rechte, Ports und dnsmasq --test --conf-file=... vor Start. Nur im dedizierten isolierten Netz manuell starten, nicht aktivieren. Vorhandene manuelle Units werden bewusst nicht überschrieben; ihre Konfiguration ist lokal zu prüfen. PXE und TFTP sind gegenseitig exklusiv.
Der Nutzer bestätigte am 15.12.2026 den BIOS-PXE-Boot bis zum eigenen iPXE-Menü in Proxmox mit manuell eingerichteten Diensten. UEFI, ARM64, ProxyDHCP, Rettungssysteme, Web-Steuerung und Installation/Update dieser Version sind noch nicht praktisch bestätigt.

## PXE-Webverwaltung ab 0.2.6-dev
Unter PXE-Boot: Status, Administrator-Protokollabfrage (letzte 50 Zeilen, begrenzte Ausgabe), Stoppen sowie Start/Neustart mit lokaler Freigabe und expliziter Netzbestätigung. Keine Autostartänderung. Nach manueller Kontrolle der tatsächlichen Isolation, Units, root-geschützten Konfigurationen, Ports und DHCP-Umgebung beispielsweise:
```bash
sudo python3 /opt/openit-servicebox/current/helper.py approve-pxe openit-boot.service 192.168.77.1
sudo python3 /opt/openit-servicebox/current/helper.py approve-pxe openit-pxe.service 192.168.77.1
```
Für TFTP-only stattdessen openit-tftp.service freigeben. Freigabe startet nichts; sie bindet Adresse, Unit und Konfigurationsinhalt. Geänderte Konfiguration erneut lokal prüfen und freigeben. Die Freigabe kann root durch Entfernen der passenden /etc/openit-servicebox/openit-pxe.service.approved-Datei bzw. der entsprechenden Datei für den anderen Dienst entziehen; dies stoppt laufende Dienste nicht. Vor Start/Neustart wird die Netzrolle erneut geprüft. Lokale Prüfung erkennt keine externe DHCP-Infrastruktur, keine nachträgliche Änderung physischer Verkabelung. Gegenseitig exklusive Dienste zuerst explizit stoppen. Webvorschau schreibt keine Dateien. Keine Web-Konfigurationsübernahme, DHCP-Lease-Ansicht, Autostartsteuerung oder Bootloader-Updates in dieser Version.
Update 0.2.5-dev auf bestehender AMD64-Testinstallation vom Nutzer bestätigt, BIOS-Bootmenü blieb erreichbar. Neue Version noch nicht praktisch getestet.

## 0.2.6.1-dev: PXE-Diagnose
Nach Dienstaktionen werden Ergebnis und tatsächlicher Status angezeigt; Sicherheitsprüfungsfehler erscheinen im Web und Helper-Journal. Die lokale Prüfung ohne Start ist `sudo python3 /opt/openit-servicebox/current/helper.py check-pxe openit-pxe.service`. Freigabeverfahren unverändert. Manueller Dienststart und DHCPACK auf AMD64 bestätigt, Web-Startfehler noch nicht eindeutig diagnostiziert.

## 0.2.7-dev
Kompakte PXE-Dienstkarten mit deutschen Bezeichnungen und einer gemeinsamen Sicherheitsbestätigung je Dienst für Start/Neustart. DHCP-Leases über den Helper lesend aus der dnsmasq-Standarddatei /var/lib/misc/dnsmasq.leases, nur nach gültiger lokaler PXE-Freigabe und Netzprüfung, gefiltert auf das PXE-Subnetz. Maximal 64 Einträge angezeigt; Leases sind keine Live-Erreichbarkeitsprüfung. Abweichende Lease-Dateien und ProxyDHCP ohne eigene Leases werden nicht unterstützt. Kein automatischer Dienststart, keine Web-Konfigurationsübernahme. Nutzer bestätigt Web-Start nach Setzen des Kontrollkästchens in 0.2.6.x.

## 0.2.8-dev: Konfigurationsentwürfe und Rettungskatalog
Im PXE-Webinterface kann ein strukturierter Entwurf gespeichert und per dnsmasq --test geprüft werden. Der Helper schreibt nur /etc/openit-servicebox/pxe-draft.json, nicht die laufende Konfiguration. Nach Prüfung des Entwurfs und tatsächlicher Netzisolation beide PXE/TFTP-Dienste stoppen, lokal `sudo python3 /opt/openit-servicebox/current/helper.py apply-draft` ausführen. Die bisherige Datei wird als .previous gesichert (eine Generation), Freigabe gelöscht; danach erneut lokal approve-pxe durchführen und bewusst starten. Wiederherstellung: `sudo python3 /opt/openit-servicebox/current/helper.py restore-config pxe.conf` (oder tftp.conf), nur bei gestoppten Diensten, danach neue Freigabe. Kein Autostart. HTTP-IP separat konfigurieren; keine automatische Änderung der Netzwerkschnittstellen. Rettungskatalog enthält Herstellerlinks und Hinweise, keine Downloads oder fertigen Bootprofile. 0.2.7-dev UI und DHCP-Leases vom Nutzer bestätigt.

## 0.2.9-dev: Clonezilla-ISO-Import
Original-AMD64-ISO von https://clonezilla.org/downloads.php herunterladen und SHA256 anhand der Herstellerangaben prüfen. ISO in der Dateiverwaltung hochladen. Im Rettungskatalog ISO, SHA256 und statische PXE-IP eingeben. xorriso extrahiert drei feste Dateien ohne Root-Mount; Profil wird inaktiv angelegt. Nach Prüfung aktivieren. Der Client braucht ausreichend RAM (4 GiB empfohlen) und DHCP-Zugang zum HTTP-Bootserver. Keine unbeaufsichtigte Sicherung oder Wiederherstellung. Bestehenden HTTP-Bootserver nach Update bei gestoppten Testclients neu starten und danach PXE-Status prüfen. Offline-Boot nach Import vorgesehen, realer Test offen. Automatischer Download, Fortschrittsanzeige, SystemRescue und GParted noch offen. Quelle Bootparameter: https://clonezilla.org/livepxe.php und https://clonezilla.org/clonezilla-live/boot-parameters/live-boot-contents.php.

## Memtest86+ und Hardwarediagnose
Auf Debian 13 die x86-Bootdateien aus dem vertrauenswürdigen APT-Paket extrahieren, ohne das Paket zu installieren oder GRUB zu ändern:
```bash
work=$(mktemp -d)
(cd "$work" && apt download memtest86+:amd64 && dpkg-deb -x ./memtest86+_*.deb extracted)
for pair in 'memtest86+x64.bin:memtest86plus-x64.bin' 'memtest86+x64.efi:memtest86plus-x64.efi'; do
    src="$work/extracted/boot/${pair%:*}"
    if [ -f "$src" ]; then
        sudo -u openit-servicebox cp --no-clobber "$src" "/var/lib/openit-servicebox/boot-library/${pair#*:}"
    fi
done
rm -rf "$work"
```
Auf ARM64 muss gegebenenfalls das AMD64-Paket separat aus den offiziellen Debian-Quellen bezogen werden. Die Bootdateien sind für x86-64-Clients. Im PXE-Menü der Weboberfläche Memtest aktivieren. Kein automatischer lokaler GRUB-Eingriff. SMART/NVMe und Sensoren benötigen ggf. lokal installierte Pakete smartmontools, nvme-cli und lm-sensors; echte Hardware- und PXE-Tests offen.

USB-Datenträgerdiagnose: Hardwareseite neu laden, als Admin SMART lesen. smartmontools muss lokal installiert sein; USB-Bridge muss Diagnosebefehle unterstützen. USB-Abfragen können Geräte aufwecken. Keine Selbsttests oder Schreibbefehle.
