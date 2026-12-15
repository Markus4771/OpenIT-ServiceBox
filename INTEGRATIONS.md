# Integration vorhandener Werkzeuge

Status: Planung, keine der folgenden Komponenten ist bereits integriert. Upstream-Versionen, Lizenz, kommerzielle Nutzung, ARM64/AMD64 und Offlinefähigkeit vor Aufnahme prüfen.

| Bereich | Kandidaten | Vorgehen |
|---|---|---|
| PXE | iPXE, netboot.xyz | bevorzugte Basis; lokale Bootdateien und eigene Menüs |
| Deployment | FOG, KwickBoot, BootForge | Evaluierung statt paralleler Installation konkurrierender DHCP-Dienste |
| ISO | iVentoy | optionale externe Lösung; kommerzielle Lizenz und Plattform prüfen |
| USB-Sicherheit | ClamAV, FreshClam, YARA, PandoraBox | lokale Signaturen, isolierter Scan, read-only Mounts |
| Netzwerk | Nmap, iperf3, tcpdump, LLDP, PiRogue | autorisierte Diagnose mit begrenzten Berechtigungen |
| Datenträger | smartmontools, nvme-cli, TestDisk, ddrescue | lesende Prüfung zuerst |
| Backup | Clonezilla, rsync, Borg | getestete Wiederherstellung und Verschlüsselung |
| Agenten | Zabbix Agent 2, Netlock RMM | offizielle Pakete, kundenspezifische Geheimnisse getrennt |
| Infrastruktur | Samba, WireGuard | optionale Dienste mit expliziter Freigabe |

## Abnahmekriterien
- Herkunft, Lizenz, Version und Prüfsumme dokumentiert.
- Funktionsprüfung auf Debian 13 AMD64 und Raspberry Pi ARM64.
- Kein Internetbedarf für bereits lokal bereitgestellte Bootdateien und Scan-Signaturen.
- DHCP standardmäßig aus; isoliertes Testnetz für BIOS/UEFI-Tests.
- Keine automatische Löschung, keine Root-Webanwendung.
- Keine Kunden-Tokens in öffentlich erreichbaren Verzeichnissen.
- Installations-/Update- und Rückfalltest.

## Quellen zur Evaluierung
- https://ipxe.org/
- https://netboot.xyz/
- https://fogproject.org/
- https://www.iventoy.com/
- https://www.clamav.net/
- https://github.com/VirusTotal/yara
- https://pts-project.org/

GLPI bleibt ausgeschlossen.
