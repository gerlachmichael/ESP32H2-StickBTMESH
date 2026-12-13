# Projektnotizen 22.11.2026 (Messbefunde Firmware TEST4/TEST5)

## 1. Drei behobene Software-Bugs (Python-GUI + Firmware)

1. **GUI-Eingabedialog (Python):** Der SET-Eingabedialog markierte den vorausgefüllten Altwert nicht automatisch
   (z. B. `00` + getippt `1` → `100` statt `01`). Behoben durch eigenen Dialog (`ask_value()`).
2. **Katalog-Flag `swap16` (Python):** 1246 stand fälschlich auf `swap16=True`. Behoben durch Laufzeit-Check:
   Flag gilt nur, wenn die zuletzt beobachtete Byte-Länge passt.
3. **Firmware SET-Bestätigung (Off-by-one):** `valueLen==setExpectedLen+1 && memcmp(value+1,…)` war falsch, jeder SET
   galt als „unconfirmed“. Korrigiert zu `valueLen==setExpectedLen && memcmp(value,setExpected,setExpectedLen)==0`.
   Build-ID damals: `V1.58-TEST4-BURST-PreArm-Skip2-SetMatchFix`.

## 2. SET-Mechanismus ist bestätigt funktionsfähig

SETs auf 1246, 120F und 120B liefern `VALUE_MATCH`, von nachfolgendem GET bestätigt. Format: Opcode `0xC3`
(Admin Property Set), Payload = Access-Byte + Nutzdaten, exakt wie die GET-Antwort (Opcode `0xC5`).

## 3. Property 120B – variable Länge: 1 Byte Modus, bei Modus 01 zusätzlich 2 Byte Sollwert (= 1203)

```
120B: value_hex=03013408   access_candidate=03   → Access=03, Nutzdaten=01 34 08 (3 Byte)
1203: value_hex=033408     access_candidate=03   → Access=03, Nutzdaten=34 08    (2 Byte)
```
Die letzten 2 Byte von 120B sind bit-identisch mit 1203 (Komfort) und folgen live mit.
Log 22.11. 13:52–14:07: 120B durchgehend `0300` (Modus 00, ohne Sollwert, 168×); bei Modus 01 mit Sollwert
(`0301A406`, `03019E07`, `0301D007`). Die D1-Vendor-Publikation (DST=C005) trägt nur `0301`/`0300`.
→ Parser: 1 Byte Modus + optional 2 Byte Sollwert (LE, 0,01 °C). Länge kommt vom RTR selbst (pro Paket berechnet).
Offen: Bedeutung Modus 00/01 (siehe RTR-Spezifikation-Abgleich.md, 120B-Enum).

## 4. BESTÄTIGT: Ursache des 0 °C/0K-Anzeigefehlers

Die Ist-Temperatur kommt nicht über Admin-Property 1223, sondern über das Sensor-Server-Modell, Opcode `0x52`
(Sensor Status), von 0x0019 an 0x0001. Marshalled Sensor Data Format A, Property `0x004F` (int8, 0,5 °C).
```
13:52:35  52 E009 2D  → 22,5 °C   (TEST4, roh als [ACCESS])
14:00:38  52 E009 2C  → 22,0 °C   (TEST4, roh als [ACCESS])
14:41:47  52 E009 00  →  0,0 °C   (TEST5, [SENSOR]-Decoder)  ← Display „Istwert=0K“
```
Echter Sprung auf exakt 0 im gesendeten Rohwert, kein Dekodierfehler. Nur 1 erfasster Vorfall.

## 5. Property 1223 liefert durchgängig leere Antwort

GET 1223 (und 1225) liefert immer AdminStatus mit 0 Datenbytes, trotz MATCH. Hypothese „1222 deaktiviert“ widerlegt.
Nebenbefund: ein SET als `timeout` gemeldet, Antwort kam 284 ms nach Ablauf des 3500-ms-Fensters.

## 6. Sonstige offene Punkte
- 1246-Ausgangszustand wechselte zwischen Sessions unerklärt `0300` → `0100` (vor weiteren Schreibtests klären).
- H2-Mini-Board (zweites Testboard) wurde nicht erkannt/geflasht – Bring-up offen.
- D1-Vendor-Opcode-Semantik unbestätigt.
- 16 °C im Display nach dem Glitch kamen nicht per Sensor Status von 0019; Herkunft offen.
- Sendeintervall des Sensors unregelmäßig (13:52 → 14:00, dann 41 min nichts).
- 0019 schickte nach dem Glitch ungefragt 6× AdminStatus 1224 (`010000`) und 1× 1221 an 0x0001.

## 7. POC: RTR in Home Assistant (direkte Integration statt MQTT) → umgesetzt als `jung_mesh`
- DTR/RTS-Reset beim Öffnen des Ports beachten; in Proxmox `/dev/serial/by-id/...` durchreichen.
- Istwert-Entity auf Sensor-Status-Decoder stützen, Plausibilitätsfilter (RAW 0 / Sprung > 5 K).

## 9. Log-Auswertung 22.11. 13:48–14:45
- 0019 mit lückenloser SEQ `080000`–`080025`. GET-Statistik: 1203 98,2 %, 120B 97,7 %, 120F 81,8 %.
- 1203 = Sollwert in 0,01 °C (LE), z. B. `A406` = 17,00 °C, `9E07` = 19,50 °C, `D007` = 20,00 °C, `B80B` = 30,00 °C.
