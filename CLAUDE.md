# JH BT H2 – ESP32-H2 JUNG Mesh Analyzer

Eigenes Bastelprojekt: Ein ESP32-H2 hört im JUNG-HOME-Bluetooth-Mesh mit und kann gezielt senden
(Raumthermostat RTR, Pucks, Binäreingänge). Gegenstück ist die Home-Assistant-Integration `jung_mesh`
(spricht per USB-Seriell `@JH:{…}`-JSON mit der Firmware). Hintergrund und Messbefunde: `docs/`.

## Aufbau
- `src/main.cpp` – Firmware (vormals `BT_H2_Mesh_Analyzer_*.ino`), Arduino-ESP32 3.3.7 + NimBLE-Arduino 2.x.
- `platformio.ini` – pioarduino-Plattform 55.03.37 (= Arduino-Core 3.3.7), Board `esp32-h2-devkitm-1`.
- `docs/` – Projektnotizen (Messungen, RTR-Spezifikationsabgleich, HA-Integration).

## Bauen, Flashen, Monitor
- `pio run` · `pio run -t upload` · `pio device monitor` (115200 Baud, mit Zeitstempel)
- Port automatisch; sonst `upload_port`/`monitor_port = COMx` in `platformio.ini`.
- Board und HA-Integration nie gleichzeitig am Port (exklusiv).

## Regeln (nicht verhandelbar)
- **Schlüssel nie ausgeben oder ablegen**: NetKey/AppKey (`KEY`), Device Keys (`DEVKEY`) nur im RAM, nie in Serial-Ausgaben,
  Logs, Notizen, Commits. Der Export `JungHome.json` enthält Schlüssel → nie ins Repo.
- **`FW_BUILD_ID` bei jeder inhaltlichen Änderung anpassen** (GR-06); sie erscheint im Boot-Banner und in `CAPS`.
- Eigene Absenderadresse `0x00FF` (`JH_EXPERIMENTAL_CLIENT_UNICAST`) – keine bestehende Knotenadresse verwenden.
  Sequenznummern werden in NVS blockweise reserviert und nie wiederverwendet (`SEQFLOOR` nur mit geprüftem Wert).
- TX bleibt gesperrt bei Adresskollision; eigene Relay-Echos (Ringpuffer `ownTx`) sind keine Kollision.
- Time Status (0x5D auf FEFF) nur mithören, nie senden. Schreibende Konfiguration (CFG) erst nach Lesetests.
- Alles aus Rovo/JUNG-Auskünften ist Hypothese, bis Log/Export es bestätigt (`docs/RTR-Spezifikation-Abgleich.md`).

## Serielle Befehle (Zeile mit `\n`)
`CAPS`, `IDENTITY`, `KEY <netkey> <appkey> <iv>`, `GET [dst] <prop>`, `SET <dst> <prop> <hex>`,
`SDESC <dst> [prop]`, `SGET <dst> [prop]`, `SEND <dst> <hex>`, `DEVKEY <addr> <key>`, `DEVKEYCLEAR`,
`CFG <dst> <hex>`, `CFGGET <dst> 8008|800C`, `SEQFLOOR <hex>`.
Einzelzeichen: `d` BLE-Diagnose (ohne Mesh), `v` Verify, `?` Zähler, `1`/`2` GET 120B/1246 an 0x0017.

## Mesh-Eckdaten (aus Export)
RTR „Raumthermostat-Display“ 001A–001C (ACT 001A, 001B OnOff, SEN 001C mit Sensor 004F), Puck Schaltaktor 000C–000F,
Binäreingänge 0012–0013, Gateway/iPhone 0001. Elementgruppe RTR = C005. NID 0x69.

## Stand
TEST9 (Config/Send, SAR-TX, Segment-Acks) – auf Hardware noch nicht bestätigt; zuletzt lief beim Nutzer TEST8.
Umstieg Arduino IDE → VS Code/PlatformIO am 13.12.2026 (Build-ID-Suffix `-PIO`, nur Prototyp für `advertiseMeshPdu` ergänzt).
