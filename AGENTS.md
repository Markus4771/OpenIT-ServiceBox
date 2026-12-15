# Entwicklungsregeln
- README, PROJECT_CONTEXT, BACKLOG, ROADMAP, CHANGELOG, ARCHITECTURE, VERSION und Code vor Änderungen lesen.
- Tests ausführen, Ergebnisse belegen; offene Punkte offen lassen.
- ARM64 und AMD64 unterstützen; keine Secrets oder Kundendaten committen.
- Keine destruktiven Datenträgerbefehle ohne explizite Bestätigung; DHCP nie automatisch aktivieren.
- Keine Netzwerkfreigabe ohne Authentifizierung; keine Root-Webanwendung.
- Version und Dokumentation bei Änderungen aktualisieren; keine bestehenden Funktionen entfernen.
- GLPI ausgeschlossen; Zabbix und Netlock RMM einplanen.
