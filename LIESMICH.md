# JH BT H2 in VS Code

1. VS Code öffnen → Erweiterung **PlatformIO IDE** installieren (VS Code schlägt sie beim Öffnen des Ordners vor).
2. **Datei → Ordner öffnen…** → `C:\Claude\JH_BT_H2`.
3. Beim ersten Öffnen lädt PlatformIO die ESP32-Plattform (pioarduino 55.03.37, Arduino-Core 3.3.7) und NimBLE.
   Das dauert einige Minuten – unten rechts läuft der Fortschritt.
4. Statusleiste unten: ✓ = Bauen, → = Hochladen (Flashen), Stecker-Symbol = Serieller Monitor (115200).
5. Nach dem Flashen im Monitor auf das Boot-Banner mit `V1.58-TEST9-…-PIO` achten.

Hinweise
- Den Monitor schließen, bevor HA oder der Explorer den Port nutzt (Port ist exklusiv).
- Klappt der Upload nicht: BOOT-Taste gedrückt halten, kurz RESET drücken, BOOT loslassen, erneut hochladen.
- Kontext für Claude Code steht in `CLAUDE.md`, Projektnotizen in `docs/`.
