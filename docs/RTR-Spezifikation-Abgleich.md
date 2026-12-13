# RTR Mesh-Spezifikation – Abgleich Rovo-Auskunft vs. eigene Messungen (Stand 24.11.2026 15:30)

Quelle: zwei Rovo-Antworten (Confluence BTMES/Jira, KI-Zusammenfassung). Verbindlich laut Rovo: GitLab
`lb-connect-embedded/documentation/mesh-representation`. **Alles hier ist Hypothese, bis Log/Export/GitLab es bestätigt.**
Achtung: Rovo widerspricht sich zwischen beiden Antworten (Element-Aufteilung, 15 min vs. 1800 s) und übernimmt
Formulierungen aus unseren Fragen → Strukturangaben von Rovo gering gewichten.

## Bestätigt / gut gestützt
- Product-ID 0x000A = Produkt 10 im Export. FEF9 = RTR-Device-Type-Group, FEFF = Time-Keeper (0x5D = Time Status).
- Vendor-Modelle 0527: 1011 Admin Prop. Server, 1012 Manufacturer Prop. Server, 1013 User Prop. Server,
  **1015 Generic Property Client** (Tasten/Binäreingänge), 1016 JH Scheduler Server, 1017 Scene Action Setup Server.
- Sensor 004F = Present Ambient Temperature (int8, 0,5 °C).
- Property-Namen (Rovo, „PoC: Properties (BT-Mesh)“): 1203 Komfort, **1204 Eco/Standby, 1205 Frostschutz,
  1206 Kühlen, 120C aktiver Sollwert (int16 LE, 0,01 °C)**, 1220 Temperatursturz an, 1221 Sensorauswahl
  (0 intern / 1 extern / 2 Mittelwert), 1222 BT-Sensor freigegeben, 1223 Sensor-Istwert, 1224 Offset,
  1225 Temperatursturz-Status, 1246 Automatik(1)/Manuell(0), 1249/124A Tastensperre.
- **0-°C-Glitch:** Rovo: bekannt (JHO-5712) – nach Neustart/Update liefert der STM32 kurz keinen Messwert, der Gecko
  sendet einmal 0. Passt zu unserem Log 22.11.: direkt nach dem 0-Wert (14:41:47) schickte 0019 ungefragt 6× 1224 und
  1× 1221 – sieht nach Bootverhalten aus. Die 16 °C danach könnten ebenfalls Anlaufwert sein.
  → Plausibilitätsfilter (RAW 0 verwerfen) bleibt richtig.

## Widersprüche zu unseren Messungen
1. **120B-Enum.** Rovo: 00 = Komfort, 01 = Eco, 02 = Frost; bei 01 werde der Eco-Sollwert angehängt.
   Gemessen: bei 01 ist der Anhang **bit-identisch mit 1203 (Komfort)** und folgt ihm live (A406/9E07/D007/3408).
   Rovos Erklärung ist ohne Quellenangabe und passt nicht. **Gegenhypothese KNX DPT 20.102 (HVAC-Mode):**
   0 = Auto, 1 = Komfort, 2 = Standby, 3 = Eco, 4 = Frost → 01 + Komfortsollwert passt exakt.
   Test: 1204 lesen; Modus über App auf Eco/Frost stellen und 120B mitschneiden.
2. **Element-Aufteilung.** Rovo (2. Antwort) legt Sensor Server 1100/1101 auf Element 0; in der 1. Antwort auf El 2.
   Export + Messung: Sensor Server auf **001C (El 2)**, Sensorliste 004F kommt von dort. → Export gilt.
3. **Sensor-Kadenz.** Rovo: zyklisch 180 s, Delta 0,5 °C, Mindestabstand ~32,8 s. Gemessen 22.11.: 13:52, 14:00, dann
   41 min nichts (SEQ lückenlos). Export: Sensor Server **ohne Publikation**. Kadenz gilt also wohl nur bei gesetzter
   Publikation; die beobachteten Meldungen an 0x0001 kommen anders zustande (offen).
4. **1223 „Sensor-Istwert“** liefert bei uns immer leer – auch nach 1222=01. Evtl. nur gefüllt, wenn ein externer
   Wert eingeht → nach erstem Einspeisen aus HA erneut lesen.
5. **Zugriffsbyte.** Rovo: 01 = nur lesen, 02 = nur schreiben, 03 = lesen/schreiben, dynamisch (Tastensperre,
   **ungültige Netzzeit > 10 min ohne Time-Update auf FEFF**, RTR-Aktor-Modus). Erklärt 1246 03→01 plausibel.
   Aber: 1221=**01**01 wäre dann „nur lesen, nur externer Fühler“ – passt nicht zum aktiven internen Fühler.
   Deutung des ersten Bytes für 1221/1222 offen.

## Für Integration 0.4.0 / Firmware TEST9
- **Externe Temperatur:** HA sendet Sensor Status 0x52 mit 004F an Unicast/ECG des RTR; nötig 1222=01 und 1221=1/2.
  Danach 1223 lesen und Display prüfen. (Unser Ziel 001A/Sensor Client 1102 bestätigt Rovo.)
- **Fensterkontakt-Weg:** Binäreingang (KeyMode 03) sendet LBC User Property Set Unack (3-Byte-Vendor-Opcode, 0527)
  mit Property 120B an die RTR-ECG (C005). → Mitschnitt 0013→C005 nachbilden = HA kann Modus wie ein Taster setzen.
- **Schaltaktor im RTR-Modus (1014=1):** Fremd-OnOff schaltet das Relais, setzt aber den Ausfall-Timer nicht zurück;
  der RTR übersteuert beim nächsten Zyklus. Notbetrieb 3 min EIN / 12 min AUS (Rovo nennt 15 min und 1800 s – unklar).
  → HA-OnOff-Entities für solche Aktoren nur mit Warnhinweis.
- **Zeitbasis:** Ohne Time-Update auf FEFF > 10 min kein Automatikbetrieb. Board darf Time Status nur mithören, nie stören.

## Testliste (Reihenfolge)
1. GET 120C, 1204, 1205, 1206, 1249, 124A an 001A.
2. Modus in der App auf Eco bzw. Frost → 120B-Werte + Anhang protokollieren (klärt Enum).
3. Fenster/Binäreingang 0013 betätigen → Vendor-Telegramm an C005 im Rohformat mitschneiden.
4. GET 1014 an Schaltaktor 000C/000D.
5. Nach TEST9: Sensor Status 004F aus HA einspeisen, 1221/1222/1223 + Display beobachten.
