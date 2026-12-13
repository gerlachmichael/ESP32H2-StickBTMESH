# HA-Integration `jung_mesh` v0.5.0 (Stand 26.11.2026) – Bezug zur Firmware

Direkte Home-Assistant-Anbindung von JUNG-HOME-Mesh-Geräten über EIN ESP32-H2-Board (ohne MQTT/PC).
Eigenes Panel, Lesen und Schreiben, HA OS in Proxmox-VM. Quellcode der Integration liegt separat (`C:\Claude\jung_mesh`).

## Ablage & Deployment
- Ablageordner je Rechner: „michaelarbeit“ → `D:\_Claude`, sonst `C:\Claude`.
- Integration als `jung_mesh.zip`; `auf_HA_kopieren_jung_mesh.bat` ersetzt
  `\\homeassistant\config\custom_components\jung_mesh` (robocopy /MIR). Danach HA neu starten, Strg+F5.

## Firmware ↔ Integration (seriell, `@JH:{…}`)
- `CAPS` → `KEY <NetKey> <AppKey> <IV>`; GET/SET nach `command_result KEY ok`; danach `DEVKEY` je Knoten.
- Events: `property`, `status`, `get_complete`, `write_result`, `sensor_descriptor`, `sensor_result`, `access`,
  `send_result`, `cfg_result`/`config_status`, `config_key_ready`, `identity`, `sequence_migration`.
- Firmware: SRC 00FF, SEQ-Blöcke à 256 in NVS, SEND_TTL 5. Board exklusiv (HA oder Explorer/Monitor).

## Firmware TEST9 (`V1.58-TEST9-…-Config-Send`)
- `SEND <dst> <hex>` (AppKey, Unicast oder Gruppe, ≤ 64 Byte, > 11 Byte segmentiert) → `send_result`.
- `DEVKEY <addr> <key>` (24 Slots, RAM, nie ausgegeben), `DEVKEYCLEAR`. Großes `D` startet Befehle,
  BLE-Diagnose nur mit kleinem `d`.
- `CFG <dst> <hex>` (Device Key von dst, wartet 8 s) → `cfg_result` mit opcode_hex/params_hex. `CFGGET` als Altbefehl.
- SAR-TX (TransMIC 4, SZMIC 0, bis 4 Runden, 700 ms Ack-Wartezeit; Gruppen 2 Runden ohne Ack),
  SAR-RX auch DeviceKey, Segment-Acks für an 00FF gerichtete lange Nachrichten (aus `loop()`).
- Host-Test mit echter Krypto gegen Python-Referenz: TX-PDUs korrekt, Segmentzusammenbau korrekt.
  **Auf Hardware noch nicht bestätigt** (beim Nutzer lief zuletzt TEST8).

## Als Nächstes testen (TEST9)
1. TEST9 flashen, Export in HA neu importieren. 2. Chip „Device Keys 4/4“, RTR → Modelle → „Composition Data lesen“.
3. „Abos/Publikationen aller Modelle lesen“. 4. Mitschnitt Binäreingang 0013 → C005.
5. Sender „Sensorwert → RTR“ an 001A (004F), 1221/1222/1223 + Display. 6. Erst danach schreibend: Abo D000 am Sensor Client 001A.

## Stand beim Nutzer (23.11.)
- TEST8, RTR „Raumthermostat-Display“ Basis 0x001A (ACT 001A, SEN 001C), GETs ~135 ms.
- Werte 001A: 1203=03 3408 (21,00 °C), 120B=03 01 3408, 1242=03F401, 1243=03AC0D; SEN 001C: 1220=0101,
  1221=0101, 1222=0100, 1223/1225 leer, 1224=010000. Sensorliste 001C nur 004F.

## Modelle laut Export (JungHome.json vom 23.11.)
Knoten: iPhone 0001 · Puck Schaltaktor 2fach 000C–000F (Produkt 17) · Puck Binäreingänge 0012–0013 (Produkt 21) ·
RTR 001A–001C (Produkt 10). Kein Sensorbaukasten im Export.
- RTR 001A: Time Server pub FEFF (0x5D), Level Server pub/sub C005 (+FEF9), Scene Server, Vendor 05271013 pub/sub C005,
  Sensor Client 1102 (AppKey 0, kein Abo, keine Publikation).
- RTR 001B: OnOff Server pub/sub C006 (+FEF9). RTR 001C: Sensor Server + Setup (keine Publikation), Vendor pub C007.
- C005 = Elementgruppe 001A: Schaltaktor-El 000E (Level Client, Delta +/−) und Binäreingang-El 0013 (Vendor 05271015).
- Räume C000–C004. Device Keys stehen im Export – **nie in Notizen ablegen**.

## Firmware-Stände
TEST4 SetMatchFix · TEST5 SensorStatus · TEST6 RelayEcho · TEST7 SAR-RX · TEST8 SensorClient · TEST9 Config/Send ·
TEST9-PIO (13.12.: Umzug nach VS Code/PlatformIO, inhaltlich unverändert).

## Offen
- 120B-Enum (Rovo vs. KNX DPT 20.102). AppKey-Bindung (Model App Bind) nicht eingebaut.
- Verknüpfungen „Quelle → Ziel“ auf HA-Ebene; Gerät bei Adresswechsel per UUID umziehen.
