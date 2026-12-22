# Projektkontext
Ziel: Open-Source-ServiceBox für IT-Dienstleister, offlinefähig nach Einrichtung. Eine gemeinsame Codebasis für ARM64 Raspberry Pi 4 (4 GB empfohlen)/5 und AMD64 Debian 13, zunächst Proxmox-Test-VM mit 2 vCPU, 4 GB RAM, 32 GB Systemdisk, 200 GB Datendisk, zwei NICs (Management und isoliertes Testnetz).
Module: PXE/iPXE BIOS/UEFI, lokale ISO-Bibliothek (Bootkompatibilität und Lizenzen prüfen), DHCP/ProxyDHCP, Netzwerkdiagnose (DNS, VLAN, LLDP, DHCP, iPerf, WLAN, SNMP), USB-Virenscan ClamAV/YARA, schreibgeschützte Datenträgerprüfung, SMART, Clonezilla, Datenrettung, sichere Löschung, Backup, Windows-Service, Server/Samba AD, Proxmox/PBS, Langzeitmonitoring, SIP/3CX, Software/Treiber, Zabbix Agent 2 und Netlock RMM, Kundenprofile, Berichte, Zammad/Odoo, zentrale Synchronisierung/WireGuard, optional KI. GLPI ausdrücklich ausgeschlossen.
Sicherheit: DHCP nur auf explizit freigegebenem isoliertem Interface; keine Bridge standardmäßig; keine automatischen destruktiven Aktionen; Kundendaten verschlüsseln, keine Geheimnisse in Git; Authentifizierung vor Netzwerkfreigabe. USB-Scans sind keine Garantie gegen Schadsoftware/BadUSB.
Stand: 0.2.16-dev. Clonezilla BIOS/UEFI, GParted Installation/PXE, SystemRescue-Konsole und gruppiertes Menü bestätigt. Rettungssystemverwaltung bis 0.2.15 mit automatischen Downloads, Versionsnamen, Deinstallation und Wartezeit. Hardwarediagnose für lokale ServiceBox (CPU/RAM/Sensoren, SMART/NVMe-Lesehelper), Memtest86+ PXE BIOS/UEFI mit lokal vorbereiteten Debian-Bootdateien; Praxistests offen. LINBO OSB-083 bis OSB-091.

Integrationsstrategie: bestehende Werkzeuge bevorzugen, eigene Software auf Orchestrierung, Weboberfläche, sichere Ausführung, Berichte und Kundenprofile konzentrieren. Siehe INTEGRATIONS.md. Keine Fremdkomponente gilt ohne Test und Lizenzprüfung als integriert.

0.2.16.1-dev: USB-SMART mit scan-open und fester Typ-Allowlist, strukturierte Auswertung, USB-Inventar. Physische Tests offen; Hardware-Dashboard und Memtest-Automatisierung noch offen.

0.2.16.2-dev: Hardware-Dashboard und Virenscanner-Grundseite mit ClamAV/FreshClam-Status und USB-Inventar; echte USB-Scans und PXE-Live-Scanner weiterhin offen.

0.2.16.3-dev: ClamAV-Scanaufträge für festen lokalen scan-inbox-Prüfbereich, Abbruch und Ergebnisprotokoll; direkte USB-Mounts/PXE-Live offen. Optionale Memtest-APT-Extraktion bei Install/Update, keine GRUB-Änderung. Praxistests offen.

0.2.17-dev: EICAR-Konsolen- und Webtest vom Nutzer bestätigt; Scanstatus automatisch, Abschlusszähler, Fundanzeige, leere Scans erkannt. Bereinigung, integrierter Selbsttest und USB-/PXE-Scanner offen.
