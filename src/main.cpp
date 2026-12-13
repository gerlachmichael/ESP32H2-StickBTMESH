#include <Arduino.h>
// Mesh-Schlüssel werden zur Laufzeit per USB-Serial übergeben. Keine keys.h nötig.
#include <NimBLEDevice.h>
#include <NimBLEScan.h>
#include <NimBLEAdvertisedDevice.h>
#include <vector>
#include <Preferences.h>
#include <NimBLEAdvertising.h>
#include "host/ble_gap.h"
#include "host/ble_hs.h"
#include "host/ble_hs_id.h"
#include <string.h>
#include "mbedtls/cmac.h"
#include "mbedtls/cipher.h"
#include "mbedtls/ccm.h"
#include "mbedtls/aes.h"

// Forward declaration for Arduino IDE automatic function prototypes.
struct TrackedValue;
// PlatformIO/VS Code: keine automatischen Prototypen wie in der Arduino IDE -> hier vorab deklarieren.
bool advertiseMeshPdu(const uint8_t* pdu,size_t len);

// BT-H2 Mesh Analyzer V1.40 - Arduino ESP32 3.3.7 / NimBLE 2.x
// Receive and authenticate real network and application PDUs.
// V1.40: explicit client identity, persistent sequence reservation, fail-closed TX. Keys never printed.
//
// GR-06/GUI-07 Fix: eigene, im Code gepflegte Build-Kennung, die sowohl im Boot-Banner
// als auch in der @JH:capabilities-Zeile ausgegeben wird. Python soll diese Kennung
// uebernehmen statt eine Firmware-Version im Exportkopf hart zu behaupten. Bei jeder
// inhaltlichen Aenderung an dieser Datei MUSS dieser String mitgefuehrt werden (GR-06).
static constexpr const char* FW_BUILD_ID = "V1.58-TEST9-BURST-PreArm-Skip2-SetMatchFix-SensorStatus-RelayEcho-SAR-SensorClient-Config-Send-PIO";
static uint32_t IV_INDEX = 0;
static uint8_t NET_KEY[16] = {0};
static uint8_t APP_KEY[16] = {0};
// V1.58-TEST9 (Config): Device Keys je Knoten (Primaeradresse). Werden per "DEVKEY <addr> <key>" geladen,
// nie ausgegeben und nur im RAM gehalten (nach Reset sendet die Integration sie erneut).
struct DevKeyEntry { bool used; uint16_t addr; uint8_t key[16]; };
static constexpr uint8_t DEVKEY_SLOTS = 24;
static DevKeyEntry devKeys[DEVKEY_SLOTS] = {};
const uint8_t* devKeyFor(uint16_t addr) {
  for (auto& d : devKeys) if (d.used && d.addr == addr) return d.key;
  return nullptr;
}
static bool keysParsed = false;
static constexpr bool PRINT_RAW_PDU = false; // enable only for debugging
static constexpr uint16_t RTR_ADDR = 0x0017; // default from current export
static uint16_t activeGetDst = RTR_ADDR; // target for pending GET, not SET
// Must be an explicitly reserved, unique unicast address in the actual Mesh CDB.
// 0 disables transmission. Do NOT reuse 0x0001 or any existing device element.
// Set ONLY after verifying the address is unused AND explicitly reserved in the CDB.
// Zero keeps Mesh TX locked. BLE diagnostic 'd' and passive analysis still work.
// Experimental non-provisioned TX: use ONLY a uniquely allocated address, never an existing node.
// 0x0000 disables TX. Export alone cannot allocate a new source identity.
#ifndef JH_EXPERIMENTAL_CLIENT_UNICAST
#define JH_EXPERIMENTAL_CLIENT_UNICAST 0x00FF
#endif
static constexpr uint16_t MY_RESERVED_UNICAST = JH_EXPERIMENTAL_CLIENT_UNICAST;
static constexpr uint32_t SEQ_RESERVATION_BLOCK = 256;
// Configure a source address ONLY after checking CDB ranges and other clients.
// Manual address use is experimental and not equivalent to formal provisioning.
static constexpr bool CLIENT_ADDRESS_CONFIGURED = (MY_RESERVED_UNICAST != 0);
static constexpr uint8_t SEND_TTL = 5;
static Preferences seqStore;
static uint32_t nextSeq=0, seqBlockEnd=0;
static bool seqReady=false;
static bool identityReady=false;
static bool addressCollision=false;
static uint32_t observedOwnSrc=0;
// V1.58-TEST6 (RelayEcho): Ringpuffer der zuletzt SELBST gesendeten Sequenznummern.
// Befund 22.11.2026 19:04: GET an 000C (SEQ 007F01, TTL 5) kam als SRC=00FF SEQ=007F01 TTL=4 zurueck –
// ein Relay-Knoten hat unser eigenes Paket weitergeleitet. Das ist normales Mesh-Verhalten, wurde aber als
// Adresskollision gewertet und hat TX bis zum Reset gesperrt. Ein ECHTER fremder Sender mit 00FF benutzt
// Sequenznummern, die wir nie gesendet haben -> nur diese loesen weiterhin den Kollisionsalarm aus.
struct OwnTx { uint32_t iv; uint32_t seq; };
static OwnTx ownTx[64] = {};
static uint8_t ownTxPos=0, ownTxUsed=0;
static uint32_t ownRelayEcho=0;
void rememberOwnTx(uint32_t seq) {
  ownTx[ownTxPos]={IV_INDEX,seq};
  ownTxPos=(ownTxPos+1)%64;
  if(ownTxUsed<64) ownTxUsed++;
}
bool isOwnTx(uint32_t iv,uint32_t seq) {
  for(uint8_t i=0;i<ownTxUsed;i++) if(ownTx[i].seq==seq && ownTx[i].iv==iv) return true;
  return false;
}
static uint32_t txCount=0, txFail=0;
static bool txBusy=false;
static bool txArmed=false;
static uint32_t legacyStartOK=0,legacyStartFail=0;
static uint32_t diagOK=0,diagFail=0;
static int diagDataRC=0,diagAddrRC=0,diagStartRC=0,diagStopRC=0;
static int lastAdvErr=0;
static uint32_t txSelfTestOK=0,txSelfTestFail=0,rxToUs=0;
static uint32_t lastGetTime=0;
static uint16_t lastGetProp=0;
static bool pendingSet=false;
static uint8_t setExpected[8]={0};
static uint8_t setExpectedLen=0;
static bool pendingGet=false;
// V1.58-TEST8 (SensorClient): Sensor Descriptor Get (0x8230) / Sensor Get (0x8231) an einen Sensor Server.
// Nur lesend. Antworten: Sensor Descriptor Status (0x51) bzw. Sensor Status (0x52), ggf. segmentiert (TEST7-SAR).
static bool pendingSensor=false;
static bool sensorCmdDesc=false;
static constexpr uint32_t SENSOR_TIMEOUT_MS=6000;
// V1.58-TEST9: Konfigurationsauftrag (DeviceKey) – Antwort = beliebige DeviceKey-Nachricht des Zielknotens an uns.
static volatile bool pendingCfg=false;
static uint16_t cfgDst=0;
static uint8_t cfgOpcode[3]={0};static uint8_t cfgOpcodeLen=0;
static constexpr uint32_t CFG_TIMEOUT_MS=8000;
// V1.58-TEST9: Segmentiertes Senden. Der Empfangs-Task traegt eingehende Segment-Acks hier ein.
static volatile bool sarTxActive=false;
static volatile uint16_t sarTxDst=0, sarTxSeqZero=0;
static volatile uint32_t sarTxAcked=0;
static volatile bool sarTxAckSeen=false;
static uint32_t sarTxOK=0, sarTxFail=0, segAckTx=0;
// Ausstehende Segment-Acks fuer an UNS gerichtete segmentierte Nachrichten (gesendet aus loop()).
struct AckJob { volatile bool used; uint16_t dst; uint16_t seqZero; uint32_t mask; uint32_t due; };
static AckJob ackJobs[4] = {};
static uint32_t lastAckQueued=0;
void queueSegAck(uint16_t dst,uint16_t seqZero,uint32_t mask) {
  for (auto& a : ackJobs) if (a.used && a.dst==dst && a.seqZero==seqZero) { a.mask|=mask; return; }
  for (auto& a : ackJobs) if (!a.used) { a.dst=dst; a.seqZero=seqZero; a.mask=mask; a.due=millis()+20; a.used=true; return; }
}
static constexpr uint32_t GET_TIMEOUT_MS=3500;
static constexpr uint32_t BASELINE_MS=0;
static uint32_t bootTime=0;
static uint32_t txWindowStart=0;
static uint32_t scanBlindMs=0;
static uint32_t txScanResumeMs=0;
static uint32_t rxWindowMesh=0,rxWindowRTR=0,rxWindowToUs=0;
static bool rxWindow=false;
static bool rxMatched=false;
static uint32_t rxWindowEnd=0;


static constexpr uint32_t STATUS_MS = 3000;
static const uint8_t ZERO_KEY[16] = {0};

static uint8_t nid=0, aid=0, encKey[16], privKey[16];
static bool cryptoReady=false;
static uint32_t advCount=0, meshCount=0, beaconCount=0, netOK=0, appOK=0, failCount=0;
static uint32_t jungNidCount=0, otherNidCount=0;
static uint32_t meshDumpCount=0;
static uint32_t duplicateCount=0;
static uint32_t nidMismatchCount=0;
struct SeenPacket { uint32_t iv; uint32_t seq; uint16_t src; };
static SeenPacket recent[96] = {};
static uint8_t recentPos=0;
static uint8_t recentUsed=0;
bool isDuplicate(uint32_t iv, uint32_t seq, uint16_t src) {
  for(uint8_t i=0;i<recentUsed;i++)
    if(recent[i].iv==iv && recent[i].seq==seq && recent[i].src==src) return true;
  recent[recentPos]={iv,seq,src};
  recentPos=(recentPos+1)%96;
  if(recentUsed<96) recentUsed++;
  return false;
}
int hexDigit(char c) {
  if(c>='0' && c<='9') return c-'0';
  if(c>='a' && c<='f') return c-'a'+10;
  if(c>='A' && c<='F') return c-'A'+10;
  return -1;
}
bool parseHexKey(const char* src, uint8_t out[16]) {
  if(!src || strlen(src)!=32) return false;
  for(size_t i=0;i<16;i++) {
    int h=hexDigit(src[2*i]), l=hexDigit(src[2*i+1]);
    if(h<0 || l<0) return false;
    out[i]=(uint8_t)((h<<4)|l);
  }
  return true;
}

static constexpr uint8_t EXPECTED_JUNG_NID = 0x69;
static constexpr uint8_t MAX_MESH_DUMPS_PER_WINDOW = 8;
static uint32_t lastStatus=0;
static uint32_t lastScanCheck=0;
static uint32_t scanRestarts=0;
static int32_t rssiSum=0, rssiSamples=0;
static int8_t rssiMin=127, rssiMax=-127;
static uint32_t seenSources=0;
static uint16_t sourceList[64] = {0};
static uint8_t sourceCount=0;

void hexPrint(const char* name, const uint8_t* p, size_t len) {
  Serial.print(name);
  for (size_t i=0; i<len; i++) Serial.printf("%02X",p[i]);
  Serial.println();
}

bool cmac(const uint8_t key[16], const uint8_t* data, size_t len, uint8_t out[16]) {
  auto info=mbedtls_cipher_info_from_type(MBEDTLS_CIPHER_AES_128_ECB);
  return info && mbedtls_cipher_cmac(info,key,128,data,len,out)==0;
}
bool s1(const uint8_t* data,size_t len,uint8_t out[16]) {
  return cmac(ZERO_KEY,data,len,out);
}
bool k4(const uint8_t key[16],uint8_t& outAid) {
  const uint8_t smk[]={'s','m','k','4'};
  const uint8_t id6[]={'i','d','6',1};
  uint8_t salt[16],t[16],r[16];
  if(!s1(smk,sizeof(smk),salt) || !cmac(salt,key,16,t) || !cmac(t,id6,sizeof(id6),r)) return false;
  outAid=r[15]&0x3F; return true;
}
bool k2(const uint8_t key[16],uint8_t& outNid,uint8_t e[16],uint8_t p[16]) {
  const uint8_t smk[]={'s','m','k','2'};
  const uint8_t first[]={0,1};
  uint8_t salt[16],t[16],t1[16],t2[16],t3[16],m[18];
  if(!s1(smk,sizeof(smk),salt) || !cmac(salt,key,16,t) || !cmac(t,first,2,t1)) return false;
  memcpy(m,t1,16);m[16]=0;m[17]=2;
  if(!cmac(t,m,18,t2)) return false;
  memcpy(m,t2,16);m[16]=0;m[17]=3;
  if(!cmac(t,m,18,t3)) return false;
  outNid=t1[15]&0x7F;memcpy(e,t2,16);memcpy(p,t3,16);return true;
}
bool aesEcb(const uint8_t key[16],const uint8_t in[16],uint8_t out[16]) {
  mbedtls_aes_context ctx;mbedtls_aes_init(&ctx);
  int rc=mbedtls_aes_setkey_enc(&ctx,key,128);
  if(rc==0) rc=mbedtls_aes_crypt_ecb(&ctx,MBEDTLS_AES_ENCRYPT,in,out);
  mbedtls_aes_free(&ctx);return rc==0;
}
bool ccmEncrypt(const uint8_t key[16],const uint8_t nonce[13],
                const uint8_t* plain,size_t len,uint8_t* cipher,uint8_t mic[4]) {
  mbedtls_ccm_context ctx;mbedtls_ccm_init(&ctx);
  int rc=mbedtls_ccm_setkey(&ctx,MBEDTLS_CIPHER_ID_AES,key,128);
  if(rc==0) rc=mbedtls_ccm_encrypt_and_tag(&ctx,len,nonce,13,nullptr,0,plain,cipher,mic,4);
  mbedtls_ccm_free(&ctx);return rc==0;
}
bool ccmDecrypt(const uint8_t key[16],const uint8_t nonce[13],
                const uint8_t* cipher,size_t len,const uint8_t* mic,
                size_t micLen,uint8_t* plain) {
  mbedtls_ccm_context ctx;mbedtls_ccm_init(&ctx);
  int rc=mbedtls_ccm_setkey(&ctx,MBEDTLS_CIPHER_ID_AES,key,128);
  if(rc==0) rc=mbedtls_ccm_auth_decrypt(&ctx,len,nonce,13,nullptr,0,cipher,plain,mic,micLen);
  mbedtls_ccm_free(&ctx);return rc==0;
}
void networkNonce(uint8_t n[13],uint8_t ctlTtl,uint32_t seq,uint16_t src,uint32_t iv) {
  n[0]=0;n[1]=ctlTtl;n[2]=seq>>16;n[3]=seq>>8;n[4]=seq;
  n[5]=src>>8;n[6]=src;n[7]=0;n[8]=0;
  n[9]=iv>>24;n[10]=iv>>16;n[11]=iv>>8;n[12]=iv;
}
void appNonce(uint8_t n[13],uint32_t seq,uint16_t src,uint16_t dst,uint32_t iv) {
  n[0]=1;n[1]=0;n[2]=seq>>16;n[3]=seq>>8;n[4]=seq;
  n[5]=src>>8;n[6]=src;n[7]=dst>>8;n[8]=dst;
  n[9]=iv>>24;n[10]=iv>>16;n[11]=iv>>8;n[12]=iv;
}
void deviceNonce(uint8_t n[13],uint32_t seq,uint16_t src,uint16_t dst,uint32_t iv) {
  appNonce(n,seq,src,dst,iv);n[0]=0x02;
}
bool privacyMask(const uint8_t key[16],uint32_t iv,const uint8_t* encrypted,uint8_t mask[6]) {
  uint8_t in[16]={0},out[16];
  in[5]=iv>>24;in[6]=iv>>16;in[7]=iv>>8;in[8]=iv;
  memcpy(in+9,encrypted,7);
  if(!aesEcb(key,in,out))return false;
  memcpy(mask,out,6);return true;
}
void rememberSource(uint16_t src) {
  for(uint8_t i=0;i<sourceCount;i++)if(sourceList[i]==src)return;
  if(sourceCount<64)sourceList[sourceCount++]=src;
  seenSources++;
}
// Property decoder: preserve unknown vendor value layouts instead of guessing semantics.
struct TrackedValue {
  bool valid=false;
  uint8_t len=0;
  uint8_t bytes[24]={0};
};
static TrackedValue tracked120B, tracked1246, trackedLevel;
static uint32_t trackedChanges=0;
static uint32_t trackedVendor=0;
static uint32_t trackedLevels=0;

void printBytes(const uint8_t* p,size_t len) {
  for(size_t i=0;i<len;i++) Serial.printf("%02X",p[i]);
}
bool trackChanged(TrackedValue& state,const uint8_t* p,size_t len) {
  // If too large, don't truncate and accidentally conflate distinct values.
  if(len>sizeof(state.bytes)) return true;
  bool changed=!state.valid || state.len!=len || memcmp(state.bytes,p,len)!=0;
  if(changed) {
    state.valid=true;
    state.len=(uint8_t)len;
    memcpy(state.bytes,p,len);
    trackedChanges++;
  }
  return changed;
}
static uint32_t refNetOK=0, refNetFail=0, refAppOK=0, refAppFail=0;
// PC bridge: only non-secret decoded values are exported.
void emitPcProperty(uint16_t src,uint16_t dst,uint16_t prop,uint8_t opcode,const uint8_t* value,size_t valueLen) {
  Serial.printf("@JH:{\"type\":\"property\",\"src\":\"%04X\",\"dst\":\"%04X\",\"property_id\":\"%04X\",\"opcode\":\"%02X\",\"value_hex\":\"",src,dst,prop,opcode);
  for(size_t i=0;i<valueLen;i++) Serial.printf("%02X",value[i]);
  Serial.print("\",\"access_candidate\":\"");
  if(valueLen)Serial.printf("%02X",value[0]);
  Serial.println("\",\"write_ready\":true}");
}
void emitPcStatus(float advRate,float meshRate,uint8_t load,long avgRssi,uint32_t elapsedMs) {
  Serial.printf("@JH:{\"type\":\"status\",\"ble_pps\":%.2f,\"mesh_ad_pps\":%.2f,\"net_ok_pps\":%.2f,\"app_ok_pps\":%.2f,\"traffic_level\":%u,\"active_ble\":%lu,\"mesh_sources\":%lu,\"rssi_avg\":%ld,\"net_fail\":%lu,\"app_fail\":%lu,\"duplicates\":%lu,\"properties\":%lu,\"write_ready\":true,\"tx_armed\":%s,\"address_collision\":%s}\n",
    advRate,meshRate,netOK*1000.0f/elapsedMs,appOK*1000.0f/elapsedMs,(unsigned)load,(unsigned long)seenSources,(unsigned long)seenSources,avgRssi,(unsigned long)refNetFail,(unsigned long)refAppFail,(unsigned long)duplicateCount,(unsigned long)trackedVendor,txArmed?"true":"false",addressCollision?"true":"false");
}
void decodeAccess(uint16_t src,uint16_t dst,const uint8_t* access,size_t len) {
  if(len==0)return;
  // V1.58-TEST9: jede entschluesselte Access-Nachricht (AppKey) als Rohdaten an die Integration –
  // Grundlage fuer Mitschnitt, Gruppenverkehr, OnOff/Level-Status und Time Status (0x5D).
  Serial.printf("@JH:{\"type\":\"access\",\"src\":\"%04X\",\"dst\":\"%04X\",\"hex\":\"",src,dst);
  printBytes(access,len);Serial.println("\"}");
  // Generic Level Status opcode 0x8208; level is a SIGNED 16-bit value.
  if(len>=2 && access[0]==0x82 && access[1]==0x08) {
    if(len!=4 && len!=7) {
      Serial.printf("[LEVEL] SRC=%04X DST=%04X ungueltige Laenge=%u RAW=",src,dst,(unsigned)len);
      printBytes(access,len);Serial.println();return;
    }
    int16_t level=(int16_t)(uint16_t(access[2]) | (uint16_t(access[3])<<8));
    bool changed=trackChanged(trackedLevel,access+2,len-2);
    trackedLevels++;
    Serial.printf("[LEVEL] SRC=%04X DST=%04X PresentLevel=%d (0x%04X) %s",
      src,dst,(int)level,(unsigned)(uint16_t)level,changed?"NEU/GEAENDERT":"UNVERAENDERT");
    if(len==7) {
      int16_t target=(int16_t)(uint16_t(access[4]) | (uint16_t(access[5])<<8));
      Serial.printf(" TargetLevel=%d RemainingTimeRaw=%02X",(int)target,access[6]);
    }
    Serial.println();
    return;
  }
  // Bluetooth Mesh Sensor Server: Sensor Status, 1-octet opcode 0x52.
  // Payload is one or more "Marshalled Sensor Data" entries (Mesh Device Properties /
  // Sensor model spec): Format A = 2-byte header (Format=1 bit, Length=4 bit, PropID=11 bit),
  // Format B = 1-byte header (Format=1 bit, Length=7 bit) + 2-byte PropID. Best-effort decoder:
  // unknown Property IDs are still printed as raw hex, only 0x004F is interpreted numerically.
  // V1.58-TEST8: Sensor Descriptor Status (0x51) – Liste der vom Server unterstuetzten Sensor-Properties.
  if(len>=1 && access[0]==0x51) {
    const bool mine=pendingSensor && sensorCmdDesc && src==activeGetDst && dst==MY_RESERVED_UNICAST;
    size_t pos=1;
    if(len==3) {
      uint16_t pid=uint16_t(access[1])|(uint16_t(access[2])<<8);
      Serial.printf("[SENSOR-DESC] SRC=%04X DST=%04X PropID=%04X nicht vorhanden\n",src,dst,pid);
    }
    for(;len!=3 && pos+8<=len;pos+=8) {
      uint16_t pid=uint16_t(access[pos])|(uint16_t(access[pos+1])<<8);
      uint32_t tol=uint32_t(access[pos+2])|(uint32_t(access[pos+3])<<8)|(uint32_t(access[pos+4])<<16);
      Serial.printf("[SENSOR-DESC] SRC=%04X DST=%04X PropID=%04X PosTol=%u NegTol=%u Sampling=%u Period=%u Update=%u\n",
        src,dst,pid,(unsigned)(tol&0xFFF),(unsigned)(tol>>12),access[pos+5],access[pos+6],access[pos+7]);
    }
    Serial.printf("@JH:{\"type\":\"sensor_descriptor\",\"src\":\"%04X\",\"dst\":\"%04X\",\"raw_hex\":\"",src,dst);
    printBytes(access+1,len-1);Serial.println("\"}");
    if(mine){
      pendingSensor=false;rxMatched=true;rxWindow=false;
      Serial.printf("@JH:{\"type\":\"sensor_result\",\"command\":\"SDESC\",\"dst\":\"%04X\",\"result\":\"ok\",\"len\":%u}\n",src,(unsigned)len);
    }
    return;
  }
  if(len>=1 && access[0]==0x52 && pendingSensor && !sensorCmdDesc && src==activeGetDst && dst==MY_RESERVED_UNICAST) {
    pendingSensor=false;rxMatched=true;rxWindow=false;  // Antwort auf unser SGET; Werte folgen als [SENSOR]-Zeilen
    Serial.printf("@JH:{\"type\":\"sensor_result\",\"command\":\"SGET\",\"dst\":\"%04X\",\"result\":\"ok\",\"len\":%u}\n",src,(unsigned)len);
  }
  if(len>=1 && access[0]==0x52) {
    if(len<3) {
      Serial.printf("[SENSOR] SRC=%04X DST=%04X leeres/zu kurzes Sensor-Status RAW=",src,dst);
      printBytes(access,len);Serial.println();return;
    }
    size_t pos=1;
    while(pos+2<=len) {
      uint16_t hdr=uint16_t(access[pos]) | (uint16_t(access[pos+1])<<8);
      bool formatB=(hdr & 0x0001)!=0;
      uint16_t propId;size_t dataLen,headerLen;
      if(!formatB) {
        dataLen=((hdr>>1)&0x0F)+1;
        propId=(hdr>>5)&0x07FF;
        headerLen=2;
      } else {
        if(pos+3>len)break;
        dataLen=((access[pos]>>1)&0x7F)+1;
        propId=uint16_t(access[pos+1]) | (uint16_t(access[pos+2])<<8);
        headerLen=3;
      }
      if(pos+headerLen+dataLen>len) {
        Serial.printf("[SENSOR] SRC=%04X DST=%04X unvollstaendiger Eintrag PropID=%04X erwartet=%u restRAW=",
          src,dst,propId,(unsigned)dataLen);
        printBytes(access+pos,len-pos);Serial.println();break;
      }
      const uint8_t* data=access+pos+headerLen;
      Serial.printf("[SENSOR] SRC=%04X DST=%04X PropID=%04X Len=%u RAW=",src,dst,propId,(unsigned)dataLen);
      printBytes(data,dataLen);
      if(propId==0x004F && dataLen==1) {
        // Present Ambient Temperature, SIG Device Property: signed int8, 0.5 C Aufloesung.
        int8_t raw=(int8_t)data[0];
        Serial.printf(" => Present Ambient Temperature = %.1f C",raw*0.5f);
      }
      Serial.println();
      pos+=headerLen+dataLen;
    }
    return;
  }
  // Vendor opcodes are 3 octets: 0xC0..0xFF + Company ID (little endian).
  if(len>=3 && (access[0]&0xC0)==0xC0 && access[1]==0x27 && access[2]==0x05) {
    uint8_t opcode=access[0];
    if(len<5) {
      Serial.printf("[JUNG] SRC=%04X DST=%04X OPC=%02X ohne Property-ID RAW=",src,dst,opcode);
      printBytes(access,len);Serial.println();return;
    }
    uint16_t prop=uint16_t(access[3]) | (uint16_t(access[4])<<8);
    const uint8_t* value=access+5;
    size_t valueLen=len-5;
    bool interesting=(prop==0x120B || prop==0x1246);
    // Status 0xC5 is documented; 0xD1 is observed but its meaning is not yet confirmed.
    const char* kind=(opcode==0xC5)?"AdminStatus":(opcode==0xC2)?"AdminGet":(opcode==0xD1)?"VendorD1":"Vendor";
    bool changed=false;
    if(interesting && opcode!=0xC2) {
      TrackedValue& t=(prop==0x120B)?tracked120B:tracked1246;
      changed=trackChanged(t,value,valueLen);
    }
    if(src==activeGetDst && dst==MY_RESERVED_UNICAST && opcode==0xC5) {
      Serial.printf("[RX-REPLY] RTR-ANTWORT ID=%04X %s\n",prop,
        (pendingGet && prop==lastGetProp)?"MATCH":"UNERWARTET");
      if(pendingGet && prop==lastGetProp){
        pendingGet=false;rxMatched=true;
        rxWindow=false; // V1.19: passende GET-Antwort beendet das Empfangsfenster
        Serial.printf("@JH:{\"type\":\"get_complete\",\"property_id\":\"%04X\",\"src\":\"%04X\",\"result\":\"matched\"}\n",prop,src);
      }
    }
    trackedVendor++;
    Serial.printf("[JUNG] SRC=%04X DST=%04X OPC=%02X %s ID=%04X",src,dst,opcode,kind,prop);
    if(interesting)Serial.print(prop==0x120B?" (RTR-Betriebsart)":" (RTR-Scheduler)");
    Serial.print(" VALUE=");
    if(valueLen)printBytes(value,valueLen);else Serial.print("<leer>");
    if(interesting && opcode!=0xC2)Serial.print(changed?" NEU/GEAENDERT":" UNVERAENDERT");
    if(opcode==0xC5 && valueLen)Serial.printf(" ACCESS_CANDIDATE=%02X",value[0]);
    if(opcode==0xD1)Serial.print(" [D1-Semantik noch unbestaetigt]");
    Serial.println();
    if(opcode==0xC5) emitPcProperty(src,dst,prop,opcode,value,valueLen);
    if(opcode==0xC5 && src==activeGetDst && dst==MY_RESERVED_UNICAST && pendingSet && prop==lastGetProp) {
      bool matched=(valueLen==size_t(setExpectedLen) && memcmp(value,setExpected,setExpectedLen)==0);
      Serial.printf("[SET-STATUS] ID=%04X %s RAW=",prop,matched?"VALUE_MATCH":"VALUE_UNCONFIRMED");
      printBytes(value,valueLen);Serial.println();
      Serial.printf("@JH:{\"type\":\"write_result\",\"property_id\":\"%04X\",\"result\":\"%s\"}\n",prop,matched?"value_match":"unconfirmed");
      pendingSet=false;rxMatched=matched;
      rxWindow=false; // matching Property-ID reply received; do not block further writes for 10 seconds
    }
    return;
  }
  Serial.printf("[ACCESS] SRC=%04X DST=%04X ",src,dst);
  printBytes(access,len);Serial.println();
}
// V1.58-TEST9: entschluesselte DeviceKey-Nachricht (Configuration Server -> uns).
void handleDevKeyAccess(uint16_t src,uint16_t dst,const uint8_t* access,size_t len) {
  if(len==0)return;
  size_t opLen=(access[0]&0x80)==0?1:((access[0]&0xC0)==0x80?2:3);
  if(opLen>len)opLen=len;
  Serial.printf("[CONFIG] SRC=%04X DST=%04X OPC=",src,dst);printBytes(access,opLen);
  Serial.print(" PARAM=");printBytes(access+opLen,len-opLen);Serial.printf(" LEN=%u\n",(unsigned)len);
  const bool mine=pendingCfg && src==cfgDst && dst==MY_RESERVED_UNICAST;
  Serial.printf("@JH:{\"type\":\"%s\",\"src\":\"%04X\",\"dst\":\"%04X\",%s\"opcode_hex\":\"",
    mine?"cfg_result":"config_status",src,dst,mine?"\"result\":\"ok\",":"");
  printBytes(access,opLen);Serial.print("\",\"params_hex\":\"");
  printBytes(access+opLen,len-opLen);Serial.println("\"}");
  if(mine){pendingCfg=false;rxMatched=true;rxWindow=false;}
}
// Independent *reference data* check: reconstruct a REAL received encrypted
// Network PDU from its authenticated plaintext and compare every byte.
// Uses the existing CCM primitive, so this is not an independent AES test vector.
// It DOES catch wrong TX nonce layout, obfuscation order and framing when
// compared against traffic made by the actual JUNG node.

static uint32_t refPrinted=0;
void checkRealNetworkReference(const uint8_t* received,size_t len,
                               uint32_t iv,uint8_t ctlTtl,uint32_t seq,uint16_t src,
                               const uint8_t* plain,size_t plainLen,size_t micLen) {
  if(micLen!=4 || len!=7+plainLen+micLen || plainLen<7 || plainLen>32)return;
  uint8_t nonce[13], cipher[32]={0}, mic[4]={0}, mask[6]={0}, reconstructed[48]={0};
  networkNonce(nonce,ctlTtl,seq,src,iv);
  bool ok=ccmEncrypt(encKey,nonce,plain,plainLen,cipher,mic);
  if(ok)ok=privacyMask(privKey,iv,cipher,mask);
  if(ok) {
    reconstructed[0]=((iv&1)<<7)|nid;
    uint8_t hdr[6]={ctlTtl,(uint8_t)(seq>>16),(uint8_t)(seq>>8),(uint8_t)seq,
                    (uint8_t)(src>>8),(uint8_t)src};
    for(int i=0;i<6;i++)reconstructed[i+1]=hdr[i]^mask[i];
    memcpy(reconstructed+7,cipher,plainLen);
    memcpy(reconstructed+7+plainLen,mic,4);
    ok=memcmp(reconstructed,received,len)==0;
  }
  if(ok)refNetOK++;else refNetFail++;
  if(refPrinted<12) {
    Serial.printf("[REF-NET] SRC=%04X SEQ=%06lX LEN=%u REENC=%s\n",
      src,(unsigned long)seq,(unsigned)len,ok?"BYTE_IDENTISCH":"ABWEICHUNG");
    if(!ok) {
      hexPrint("[REF-NET] ORIGINAL=",received,len);
      if(plainLen<=32)hexPrint("[REF-NET] REBUILD=",reconstructed,len);
    }
    refPrinted++;
  }
}
void checkRealAppReference(const uint8_t* lower,size_t lowerLen,
                           const uint8_t* access,size_t accessLen,
                           uint32_t iv,uint32_t seq,uint16_t src,uint16_t dst) {
  if(lowerLen!=1+accessLen+4 || accessLen>16)return;
  uint8_t nonce[13], cipher[16],mic[4];
  appNonce(nonce,seq,src,dst,iv);
  bool ok=ccmEncrypt(APP_KEY,nonce,access,accessLen,cipher,mic);
  if(ok)ok=memcmp(cipher,lower+1,accessLen)==0 &&
           memcmp(mic,lower+1+accessLen,4)==0;
  if(ok)refAppOK++;else refAppFail++;
  if(refPrinted<12) {
    Serial.printf("[REF-APP] SRC=%04X DST=%04X SEQ=%06lX REENC=%s\n",
      src,dst,(unsigned long)seq,ok?"BYTE_IDENTISCH":"ABWEICHUNG");
  }
}

// ---------------------------------------------------------------------------------------------
// V1.58-TEST7 (SAR-RX): passives Zusammensetzen segmentierter Access-Nachrichten (Lower Transport).
// Lange Nachrichten (z. B. Sensor Status mit mehreren Werten, > 11 Byte) werden vom Sender in bis zu
// 32 Segmente à max. 12 Byte zerlegt. Wir lesen nur mit: KEINE Segment-Acks, KEIN Senden – Acks
// schickt im Mesh ausschliesslich der adressierte Empfaenger (an Gruppen gar keine).
// Upper Transport PDU = Access-Payload (AppKey-verschluesselt) + TransMIC (4 Byte, bei SZMIC=1 8 Byte).
// Nonce: Application Nonce mit ASZMIC=SZMIC und SEQ = SeqAuth (Sequenznummer des ersten Segments).
// Nicht unterstuetzt: DeviceKey-Nachrichten (AKF=0), virtuelle Zieladressen (Label UUID fehlt).
static constexpr uint8_t  SAR_CTX = 4;            // gleichzeitig offene Nachrichten
static constexpr uint8_t  SAR_MAX_SEG = 32;       // SegN 0..31 laut Spezifikation
static constexpr uint32_t SAR_TIMEOUT_MS = 10000; // unvollstaendige Nachricht danach verwerfen
struct SarCtx {
  bool used; uint16_t src, dst; uint32_t iv, seqAuth; bool szmic, akf; uint16_t seqZero; uint8_t segN, lastLen; uint32_t mask, t0;
  uint8_t buf[SAR_MAX_SEG * 12];
};
static SarCtx sar[SAR_CTX] = {};
struct SarDone { bool used; uint16_t src; uint32_t iv, seqAuth; };
void handleDevKeyAccess(uint16_t src,uint16_t dst,const uint8_t* access,size_t len);
static SarDone sarDone[16] = {};
static uint8_t sarDonePos = 0;
static uint32_t sarOK = 0, sarLost = 0, sarMicFail = 0, sarSkipped = 0;
static uint8_t sarAccess[SAR_MAX_SEG * 12];

static bool sarIsDone(uint16_t src, uint32_t iv, uint32_t seqAuth) {
  for (auto& d : sarDone) if (d.used && d.src == src && d.iv == iv && d.seqAuth == seqAuth) return true;
  return false;
}
static void sarMarkDone(uint16_t src, uint32_t iv, uint32_t seqAuth) {
  sarDone[sarDonePos] = {true, src, iv, seqAuth};
  sarDonePos = (sarDonePos + 1) % 16;
}
static uint8_t sarCount(uint32_t mask) { uint8_t n = 0; while (mask) { n += mask & 1; mask >>= 1; } return n; }
// Laeuft im selben Task wie der Empfang (Scan-Callback) -> kein Wettlauf mit handleSegmentedAccess.
void sarExpire(uint32_t now) {
  for (auto& c : sar) {
    if (c.used && now - c.t0 > SAR_TIMEOUT_MS) {
      sarLost++;
      Serial.printf("[SAR-LOST] SRC=%04X DST=%04X SeqAuth=%06lX Segmente=%u/%u – unvollstaendig verworfen\n",
                    c.src, c.dst, (unsigned long)c.seqAuth, (unsigned)sarCount(c.mask), (unsigned)(c.segN + 1));
      sarMarkDone(c.src, c.iv, c.seqAuth);  // spaete Wiederholungen nicht als neue Nachricht beginnen
      c.used = false;
    }
  }
}
void handleSegmentedAccess(uint16_t src, uint16_t dst, uint32_t iv, uint32_t seq, const uint8_t* lower, size_t lowerLen) {
  if (lowerLen < 5) { sarSkipped++; return; }
  const bool akf = (lower[0] & 0x40) != 0;
  const uint8_t pAid = lower[0] & 0x3F;
  const bool szmic = (lower[1] & 0x80) != 0;
  const uint16_t seqZero = (uint16_t(lower[1] & 0x7F) << 6) | (lower[2] >> 2);
  const uint8_t segO = uint8_t(((lower[2] & 0x03) << 3) | (lower[3] >> 5));
  const uint8_t segN = lower[3] & 0x1F;
  const uint8_t* seg = lower + 4;
  const size_t segLen = lowerLen - 4;
  if (segO > segN || segLen == 0 || segLen > 12 || (segO < segN && segLen != 12)) { sarSkipped++; return; }
  // SeqAuth: die 13 niederwertigen Bits stehen als SeqZero im Segment, der Rest kommt aus der aktuellen SEQ.
  uint32_t seqAuth = (seq & ~0x1FFFUL) | seqZero;
  if (seqAuth > seq) { if (seqAuth < 0x2000) { sarSkipped++; return; } seqAuth -= 0x2000; }
  seqAuth &= 0xFFFFFF;
  const uint32_t fullMask = (segN == 31) ? 0xFFFFFFFFUL : ((1UL << (segN + 1)) - 1);
  if (sarIsDone(src, iv, seqAuth)) {                  // Wiederholung einer bereits fertigen Nachricht
    // V1.58-TEST9: Sender hat unser Ack verpasst und wiederholt -> erneut bestaetigen (max. alle 300 ms)
    if (dst == MY_RESERVED_UNICAST && millis() - lastAckQueued > 300) { lastAckQueued = millis(); queueSegAck(src, seqZero, fullMask); }
    return;
  }
  // V1.58-TEST9: DeviceKey-Nachrichten (AKF=0) an uns werden mit dem Device Key des Absenders gelesen.
  const uint8_t* rxKey = akf ? APP_KEY : ((dst == MY_RESERVED_UNICAST) ? devKeyFor(src) : nullptr);
  if (!rxKey || (akf && pAid != aid) || (dst >= 0x8000 && dst < 0xC000)) {
    sarSkipped++; sarMarkDone(src, iv, seqAuth);      // fremder DeviceKey / anderer AppKey / virtuelle Adresse
    return;
  }
  SarCtx* c = nullptr;
  for (auto& x : sar) if (x.used && x.src == src && x.iv == iv && x.seqAuth == seqAuth) { c = &x; break; }
  if (!c) {
    for (auto& x : sar) if (!x.used) { c = &x; break; }
    if (!c) {  // alle belegt: aelteste verdraengen
      c = &sar[0];
      for (auto& x : sar) if (x.t0 < c->t0) c = &x;
      sarLost++;
      Serial.printf("[SAR-LOST] SRC=%04X DST=%04X SeqAuth=%06lX Segmente=%u/%u – verdraengt\n",
                    c->src, c->dst, (unsigned long)c->seqAuth, (unsigned)sarCount(c->mask), (unsigned)(c->segN + 1));
    }
    c->used = true; c->src = src; c->dst = dst; c->iv = iv; c->seqAuth = seqAuth; c->szmic = szmic;
    c->akf = akf; c->seqZero = seqZero; c->segN = segN; c->lastLen = 0; c->mask = 0; c->t0 = millis();
  }
  if (c->segN != segN || c->szmic != szmic || c->akf != akf) { sarSkipped++; return; }  // inkonsistentes Segment ignorieren
  memcpy(c->buf + size_t(segO) * 12, seg, segLen);
  if (segO == segN) c->lastLen = (uint8_t)segLen;
  c->mask |= (1UL << segO);
  if (c->mask != fullMask) return;
  // komplett -> entschluesseln
  const SarCtx m = *c;  // Kopie, Slot sofort freigeben
  c->used = false;
  sarMarkDone(m.src, m.iv, m.seqAuth);
  const size_t total = size_t(m.segN) * 12 + m.lastLen;
  const size_t micLen = m.szmic ? 8 : 4;
  if (total <= micLen) { sarMicFail++; return; }
  const size_t accLen = total - micLen;
  uint8_t n[13];
  if (m.akf) appNonce(n, m.seqAuth, m.src, m.dst, m.iv);
  else deviceNonce(n, m.seqAuth, m.src, m.dst, m.iv);
  n[1] = m.szmic ? 0x80 : 0x00;  // ASZMIC
  if (m.dst == MY_RESERVED_UNICAST) { lastAckQueued = millis(); queueSegAck(m.src, m.seqZero, fullMask); }  // TEST9: Ack an den Sender
  if (!ccmDecrypt(rxKey, n, m.buf, accLen, m.buf + accLen, micLen, sarAccess)) {
    sarMicFail++;
    Serial.printf("[SAR] TransMIC-Fehler SRC=%04X DST=%04X SeqAuth=%06lX Len=%u\n",
                  m.src, m.dst, (unsigned long)m.seqAuth, (unsigned)accLen);
    return;
  }
  sarOK++; appOK++;
  Serial.printf("[SAR] komplett SRC=%04X DST=%04X SeqAuth=%06lX Segmente=%u Len=%u%s\n",
                m.src, m.dst, (unsigned long)m.seqAuth, (unsigned)(m.segN + 1), (unsigned)accLen, m.akf ? "" : " (DeviceKey)");
  if (m.akf) decodeAccess(m.src, m.dst, sarAccess, accLen);
  else handleDevKeyAccess(m.src, m.dst, sarAccess, accLen);
}

void decodeMeshPdu(const uint8_t* p,size_t len,int rssi) {
  meshCount++;
  if(rxWindow && (int32_t)(millis()-rxWindowEnd)<0)rxWindowMesh++;
  if(len==0)return;
  uint8_t packetNid=p[0]&0x7F;
  uint8_t packetIvi=(p[0]>>7)&1;
  if(packetNid==EXPECTED_JUNG_NID)jungNidCount++;
  else otherNidCount++;
  if(PRINT_RAW_PDU && meshDumpCount<MAX_MESH_DUMPS_PER_WINDOW) {
    Serial.printf("[MESH] NID=%02X IVI=%u LEN=%u RSSI=%d %s\n",
      packetNid,packetIvi,(unsigned)len,rssi,
      packetNid==EXPECTED_JUNG_NID?"JUNG-KANDIDAT":"ANDERES-NID");
    hexPrint("[MESH] PDU=",p,len);
    meshDumpCount++;
  }
  if(!cryptoReady || len<14)return;
  if(packetNid!=nid) { nidMismatchCount++; return; }
  // Network PDU: IVI|NID(1), obfuscated(6), encrypted DST+transport, NetMIC.
  // At least 7 encrypted bytes needed for privacy random.
  if(len<14)return;
  uint32_t candidateIv[2]={IV_INDEX,IV_INDEX>0?IV_INDEX-1:IV_INDEX};
  for(uint8_t c=0;c<2;c++) {
    uint32_t iv=candidateIv[c];
    if((iv&1)!=((p[0]>>7)&1))continue;
    uint8_t mask[6],hdr[6];
    if(!privacyMask(privKey,iv,p+7,mask))continue;
    for(int i=0;i<6;i++)hdr[i]=p[1+i]^mask[i];
    uint8_t ctlTtl=hdr[0];bool ctl=(ctlTtl&0x80)!=0;
    uint32_t seq=(uint32_t(hdr[1])<<16)|(uint32_t(hdr[2])<<8)|hdr[3];
    uint16_t src=(uint16_t(hdr[4])<<8)|hdr[5];
    size_t micLen=ctl?8:4;
    if(len<7+2+1+micLen)continue;
    size_t encLen=len-7-micLen;
    if(encLen>32)continue;
    uint8_t nonce[13],plain[32];
    networkNonce(nonce,ctlTtl,seq,src,iv);
    if(!ccmDecrypt(encKey,nonce,p+7,encLen,p+7+encLen,micLen,plain))continue;
    netOK++;rememberSource(src);
    if(MY_RESERVED_UNICAST!=0 && src==MY_RESERVED_UNICAST && isOwnTx(iv,seq)) {
      // Eigenes, von einem Relay weitergeleitetes Paket: kein Alarm, nicht weiter auswerten.
      ownRelayEcho++;
      if(ownRelayEcho<=20 || ownRelayEcho%50==0)
        Serial.printf("[RELAY-ECHO] eigenes Paket SEQ=%06lX weitergeleitet, TTL=%u RSSI=%d (kein Kollisionsalarm, gesamt %lu)\n",
          (unsigned long)seq,(unsigned)(ctlTtl&0x7F),rssi,(unsigned long)ownRelayEcho);
      return;
    }
    if(MY_RESERVED_UNICAST!=0 && src==MY_RESERVED_UNICAST) {
      observedOwnSrc++;
      if(observedOwnSrc<=5)
        Serial.printf("[ADDR-ALARM] Fremdes Paket SRC=%04X SEQ=%06lX TTL=%u – diese SEQ wurde von uns nicht gesendet.\n",
          src,(unsigned long)seq,(unsigned)(ctlTtl&0x7F));
      if(!addressCollision) Serial.printf("[ADDR-ALARM] SRC=%04X bereits im empfangenen Mesh! TX gesperrt.\n",src);
      addressCollision=true;txArmed=false;
    }
    checkRealNetworkReference(p,len,iv,ctlTtl,seq,src,plain,encLen,micLen);
    if(rxWindow && (int32_t)(millis()-rxWindowEnd)<0 && src==activeGetDst) {
      rxWindowRTR++;
      Serial.printf("[RX-WINDOW] t=%lu ms seit TX SRC=%04X SEQ=%06lX RSSI=%d\n",
        (unsigned long)(millis()-txWindowStart),src,(unsigned long)seq,rssi);
    }
    if(isDuplicate(iv,seq,src)) { duplicateCount++; return; }
    uint16_t dst=(uint16_t(plain[0])<<8)|plain[1];
    if(dst==MY_RESERVED_UNICAST) {
      rxToUs++;
      if(rxWindow)rxWindowToUs++;
      Serial.printf("[RX-TARGET] AN UNS SRC=%04X DST=%04X SEQ=%06lX RSSI=%d\n",src,dst,(unsigned long)seq,rssi);
    }

    Serial.printf("[NET] SRC=%04X DST=%04X SEQ=%06lX TTL=%u CTL=%u IV=%lu RSSI=%d\n",
      src,dst,(unsigned long)seq,ctlTtl&0x7F,ctl?1:0,(unsigned long)iv,rssi);
    if(ctl){
      // V1.58-TEST9: Segment Acknowledgment (Control-Opcode 0x00) fuer unsere segmentierten Sendungen
      if(encLen>=2+7 && (plain[2]&0x80)==0 && (plain[2]&0x7F)==0x00){
        const uint8_t* l=plain+2;
        uint16_t sz=(uint16_t(l[1]&0x7F)<<6)|(l[2]>>2);
        uint32_t ba=(uint32_t(l[3])<<24)|(uint32_t(l[4])<<16)|(uint32_t(l[5])<<8)|l[6];
        Serial.printf("[SAR-ACK] SRC=%04X DST=%04X SeqZero=%04X BlockAck=%08lX\n",src,dst,sz,(unsigned long)ba);
        if(sarTxActive && dst==MY_RESERVED_UNICAST && src==sarTxDst && sz==sarTxSeqZero){
          sarTxAcked|=ba; sarTxAckSeen=true;
        }
        return;
      }
      Serial.println("[NET] Control PDU (nicht als Access dekodiert)");return;
    }
    if(encLen<3)return;
    const uint8_t* lower=plain+2;
    size_t lowerLen=encLen-2;
    if(lower[0]&0x80){handleSegmentedAccess(src,dst,iv,seq,lower,lowerLen);return;}  // V1.58-TEST7
    bool akf=(lower[0]&0x40)!=0;
    uint8_t packetAid=lower[0]&0x3F;
    if(!akf){
      const uint8_t* dk=(dst==MY_RESERVED_UNICAST)?devKeyFor(src):nullptr;
      if(!dk || lowerLen<5){
        Serial.println("[NET] DeviceKey-Nachricht (kein Device Key fuer diesen Absender / nicht an uns)");return;
      }
      size_t dataLen=lowerLen-5;
      if(dataLen>16)return;
      uint8_t dn[13],decoded[16];deviceNonce(dn,seq,src,dst,iv);
      if(!ccmDecrypt(dk,dn,lower+1,dataLen,lower+1+dataLen,4,decoded)){
        Serial.println("[CONFIG] DeviceKey Auth fehlgeschlagen");return;
      }
      appOK++;
      handleDevKeyAccess(src,dst,decoded,dataLen);
      return;
    }
    if(packetAid!=aid)return;
    if(lowerLen<1+4)return;
    size_t cipherLen=lowerLen-1-4;
    if(cipherLen>16)return;
    uint8_t appN[13],access[16];
    appNonce(appN,seq,src,dst,iv);
    if(ccmDecrypt(APP_KEY,appN,lower+1,cipherLen,lower+1+cipherLen,4,access)) {
      appOK++;
      checkRealAppReference(lower,lowerLen,access,cipherLen,iv,seq,src,dst);
      decodeAccess(src,dst,access,cipherLen);
    } else failCount++;
    return;
  }
  failCount++;
}

// Parse BLE Advertising AD structures; Mesh Message AD type = 0x2A.
void parseAdvertising(const uint8_t* p,size_t len,int rssi) {
  advCount++;
  sarExpire(millis());  // V1.58-TEST7: unvollstaendige segmentierte Nachrichten im Empfangs-Task verwerfen
  rssiSum+=rssi;rssiSamples++;
  if(rssi<rssiMin)rssiMin=rssi;
  if(rssi>rssiMax)rssiMax=rssi;
  size_t pos=0;
  while(pos<len) {
    uint8_t fieldLen=p[pos];
    if(fieldLen==0)break;
    if(pos+1+fieldLen>len)break;
    uint8_t type=p[pos+1];
    if(type==0x2A && fieldLen>=2) {
      decodeMeshPdu(p+pos+2,fieldLen-1,rssi);
    } else if(type==0x2B && fieldLen>=2) {
      beaconCount++;
      // Beacon AD payload begins with Beacon Type (0x01 = Secure Network Beacon).
      if(beaconCount<=3) {
        Serial.printf("[BEACON] TYPE=%02X LEN=%u RSSI=%d\n",
          p[pos+2],(unsigned)(fieldLen-1),rssi);
      }
    }
    pos+=1+fieldLen;
  }
}

class ScanCallbacks : public NimBLEScanCallbacks {
  void onResult(const NimBLEAdvertisedDevice* device) override {
    // NimBLE-Arduino 2.x returns a std::vector<uint8_t>.
    auto payload=device->getPayload();
    if(!payload.empty())parseAdvertising(payload.data(),payload.size(),device->getRSSI());
  }
};
static ScanCallbacks scanCallbacks;


// Allocate a new NVS sequence block before using any number from it.
// On restart unused numbers are deliberately skipped, never reused.
bool reserveSeqBlock() {
  uint32_t start=seqStore.getUInt("seq_next",1);
  if(start==0 || start>0xFFFFFFUL-SEQ_RESERVATION_BLOCK)return false;
  uint32_t end=start+SEQ_RESERVATION_BLOCK;
  if(seqStore.putUInt("seq_next",end)!=sizeof(uint32_t))return false;
  nextSeq=start;seqBlockEnd=end;return true;
}
bool allocateSeq(uint32_t& out) {
  if(!seqReady || !identityReady || addressCollision)return false;
  if(nextSeq>=seqBlockEnd && !reserveSeqBlock())return false;
  out=nextSeq++;return true;
}
// One unsegmented Mesh Access PDU. 5-byte Get payload + 4-byte TransMIC.
// Network PDU = IVI/NID | 6-byte obfuscated header | encrypted DST+LowerTransport | NetMIC.
bool buildMeshAccess(const uint8_t* access,size_t accessLen,uint32_t seq,uint16_t targetDst,uint8_t out[29],size_t& outLen) {
  if(accessLen<1 || accessLen>11)return false;  // V1.58-TEST8: auch kurze SIG-Nachrichten (Sensor Get = 2 Byte)
  uint8_t appN[13],appCipher[11],appMic[4];
  appNonce(appN,seq,MY_RESERVED_UNICAST,targetDst,IV_INDEX);
  if(!ccmEncrypt(APP_KEY,appN,access,accessLen,appCipher,appMic))return false;
  uint8_t networkPlain[2+1+11+4];
  size_t networkLen=3+accessLen+4;
  networkPlain[0]=targetDst>>8;networkPlain[1]=targetDst;
  networkPlain[2]=0x40 | (aid&0x3F); // AKF=1, AID; SEG=0
  memcpy(networkPlain+3,appCipher,accessLen);memcpy(networkPlain+3+accessLen,appMic,4);
  uint8_t ctlTtl=SEND_TTL&0x7F;
  uint8_t netN[13],netCipher[sizeof(networkPlain)],netMic[4];
  networkNonce(netN,ctlTtl,seq,MY_RESERVED_UNICAST,IV_INDEX);
  if(!ccmEncrypt(encKey,netN,networkPlain,networkLen,netCipher,netMic))return false;
  out[0]=((IV_INDEX&1)<<7)|nid;
  uint8_t header[6]={ctlTtl,(uint8_t)(seq>>16),(uint8_t)(seq>>8),(uint8_t)seq,
                     (uint8_t)(MY_RESERVED_UNICAST>>8),(uint8_t)MY_RESERVED_UNICAST};
  uint8_t mask[6];if(!privacyMask(privKey,IV_INDEX,netCipher,mask))return false;
  for(int i=0;i<6;i++)out[1+i]=header[i]^mask[i];
  memcpy(out+7,netCipher,networkLen);
  memcpy(out+7+networkLen,netMic,4);
  outLen=7+networkLen+4;
  return true;
}
bool buildMeshGet(uint16_t prop,uint32_t seq,uint16_t targetDst,uint8_t out[29],size_t& outLen) {
  uint8_t access[5]={0xC2,0x27,0x05,(uint8_t)prop,(uint8_t)(prop>>8)};
  return buildMeshAccess(access,5,seq,targetDst,out,outLen);
}
// ---------------------------------------------------------------------------------------------
// V1.58-TEST9: allgemeiner Sendeweg fuer beliebige Access-Nachrichten (AppKey oder DeviceKey),
// unsegmentiert (<= 11 Byte) oder segmentiert (Lower Transport SAR, 12 Byte je Segment, TransMIC 4 Byte).
// Network PDU: IVI|NID, 6 Byte verschleierter Header, verschluesselt DST + Lower PDU, NetMIC (4, CTL: 8).
bool buildNetPdu(uint16_t dst,bool ctl,uint32_t seq,const uint8_t* lower,size_t lowerLen,uint8_t out[29],size_t& outLen) {
  const size_t micLen=ctl?8:4;
  if(lowerLen<1 || 7+2+lowerLen+micLen>29)return false;
  uint8_t plain[20];
  plain[0]=dst>>8;plain[1]=dst;memcpy(plain+2,lower,lowerLen);
  const size_t plen=2+lowerLen;
  const uint8_t ctlTtl=(ctl?0x80:0x00)|(SEND_TTL&0x7F);
  uint8_t nn[13],cipher[20],mic[8];
  networkNonce(nn,ctlTtl,seq,MY_RESERVED_UNICAST,IV_INDEX);
  mbedtls_ccm_context ctx;mbedtls_ccm_init(&ctx);
  int rc=mbedtls_ccm_setkey(&ctx,MBEDTLS_CIPHER_ID_AES,encKey,128);
  if(rc==0)rc=mbedtls_ccm_encrypt_and_tag(&ctx,plen,nn,13,nullptr,0,plain,cipher,mic,micLen);
  mbedtls_ccm_free(&ctx);
  if(rc!=0)return false;
  out[0]=((IV_INDEX&1)<<7)|nid;
  uint8_t hdr[6]={ctlTtl,(uint8_t)(seq>>16),(uint8_t)(seq>>8),(uint8_t)seq,
                  (uint8_t)(MY_RESERVED_UNICAST>>8),(uint8_t)MY_RESERVED_UNICAST};
  uint8_t mask[6];if(!privacyMask(privKey,IV_INDEX,cipher,mask))return false;
  for(int i=0;i<6;i++)out[1+i]=hdr[i]^mask[i];
  memcpy(out+7,cipher,plen);memcpy(out+7+plen,mic,micLen);
  outLen=7+plen+micLen;return true;
}
bool sendOnePdu(uint16_t dst,bool ctl,uint32_t seq,const uint8_t* lower,size_t lowerLen) {
  uint8_t pdu[29];size_t len=0;
  if(!buildNetPdu(dst,ctl,seq,lower,lowerLen,pdu,len))return false;
  rememberOwnTx(seq);
  return advertiseMeshPdu(pdu,len);
}
static constexpr size_t MAX_TX_ACCESS=64;
// Rueckgabe: Anzahl Segmente (1 = unsegmentiert), 0 = Fehler. reason wird bei Fehler gesetzt.
uint8_t txAccess(uint16_t dst,const uint8_t* access,size_t len,bool devKey,const char*& reason) {
  reason="ok";
  const uint8_t* key=devKey?devKeyFor(dst):APP_KEY;
  if(!key){reason="no_device_key";return 0;}
  if(len<1 || len>MAX_TX_ACCESS){reason="length";return 0;}
  uint32_t seqAuth=0;
  if(!allocateSeq(seqAuth)){reason="sequence";return 0;}
  uint8_t nonce[13];
  if(devKey)deviceNonce(nonce,seqAuth,MY_RESERVED_UNICAST,dst,IV_INDEX);
  else appNonce(nonce,seqAuth,MY_RESERVED_UNICAST,dst,IV_INDEX);   // ASZMIC=0 (TransMIC 4 Byte)
  uint8_t upper[MAX_TX_ACCESS+4];
  if(!ccmEncrypt(key,nonce,access,len,upper,upper+len)){reason="crypto";return 0;}
  const size_t upLen=len+4;
  const uint8_t hdr0=devKey?0x00:(0x40|(aid&0x3F));
  if(len<=11) {
    uint8_t lower[16];lower[0]=hdr0;memcpy(lower+1,upper,upLen);
    if(!sendOnePdu(dst,false,seqAuth,lower,1+upLen)){reason="advertising";return 0;}
    return 1;
  }
  // Segmentiert
  const uint8_t segCount=(uint8_t)((upLen+11)/12);
  const uint8_t segN=segCount-1;
  const uint16_t seqZero=seqAuth&0x1FFF;
  const bool unicast=dst<0x8000;
  const uint32_t full=(segN==31)?0xFFFFFFFFUL:((1UL<<(segN+1))-1);
  sarTxDst=dst;sarTxSeqZero=seqZero;sarTxAcked=0;sarTxAckSeen=false;sarTxActive=unicast;
  Serial.printf("[SAR-TX] DST=%04X SeqAuth=%06lX Segmente=%u Len=%u %s\n",dst,(unsigned long)seqAuth,
    (unsigned)segCount,(unsigned)len,devKey?"DeviceKey":"AppKey");
  bool first=true;bool ok=false;
  const uint8_t rounds=unicast?4:2;
  for(uint8_t r=0;r<rounds && !ok;r++) {
    for(uint8_t o=0;o<segCount;o++) {
      if(unicast && (sarTxAcked&(1UL<<o)))continue;
      uint8_t lower[16];
      lower[0]=0x80|hdr0;
      lower[1]=(uint8_t)((seqZero>>6)&0x7F);                  // SZMIC=0
      lower[2]=(uint8_t)(((seqZero&0x3F)<<2)|(o>>3));
      lower[3]=(uint8_t)(((o&0x07)<<5)|segN);
      const size_t off=size_t(o)*12;
      const size_t sl=(o==segN)?(upLen-off):12;
      memcpy(lower+4,upper+off,sl);
      uint32_t seq=seqAuth;
      if(!first && !allocateSeq(seq)){reason="sequence";sarTxActive=false;sarTxFail++;return 0;}
      first=false;
      if(!sendOnePdu(dst,false,seq,lower,4+sl)){reason="advertising";sarTxActive=false;sarTxFail++;return 0;}
    }
    if(!unicast){ if(r+1<rounds)delay(120); continue; }
    // auf Segment-Ack warten (Empfangs-Task setzt sarTxAcked)
    uint32_t t0=millis();
    while(millis()-t0<700 && (sarTxAcked&full)!=full && !(devKey && !pendingCfg)){ delay(10); }
    if((sarTxAcked&full)==full)ok=true;
    else if(devKey && !pendingCfg){ok=true;Serial.println("[SAR-TX] Antwort bereits erhalten – Nachricht ist angekommen");}
    else if(sarTxAckSeen && sarTxAcked==0){reason="receiver_busy";break;}   // BlockAck 0 = Empfaenger lehnt ab
    else Serial.printf("[SAR-TX] Runde %u: Ack %08lX von %08lX – wiederhole fehlende Segmente\n",
      (unsigned)(r+1),(unsigned long)sarTxAcked,(unsigned long)full);
  }
  sarTxActive=false;
  if(!unicast){sarTxOK++;return segCount;}   // Gruppen bestaetigen nicht
  if(ok){sarTxOK++;Serial.printf("[SAR-TX] vollstaendig bestaetigt DST=%04X\n",dst);return segCount;}
  sarTxFail++;if(strcmp(reason,"ok")==0)reason="no_segment_ack";
  return 0;
}
// Segment Acknowledgment senden (Control-PDU, Opcode 0x00), wenn eine segmentierte Nachricht an uns komplett ist.
bool sendSegAck(uint16_t dst,uint16_t seqZero,uint32_t mask) {
  uint32_t seq=0;
  if(!allocateSeq(seq))return false;
  uint8_t lower[7]={0x00,(uint8_t)((seqZero>>6)&0x7F),(uint8_t)((seqZero&0x3F)<<2),
                    (uint8_t)(mask>>24),(uint8_t)(mask>>16),(uint8_t)(mask>>8),(uint8_t)mask};
  bool ok=sendOnePdu(dst,true,seq,lower,7);
  if(ok)segAckTx++;
  Serial.printf("[SAR-ACK-TX] DST=%04X SeqZero=%04X BlockAck=%08lX %s\n",dst,seqZero,(unsigned long)mask,ok?"gesendet":"FEHLER");
  return ok;
}
const char* txBlockReason() {
  if(txBusy) return "tx_busy";
  if(rxWindow) return "rx_window_active";
  if(!cryptoReady) return "crypto_not_ready";
  if(!seqReady) return "sequence_not_ready";
  if(!identityReady || MY_RESERVED_UNICAST==0) return "identity_not_ready";
  if(addressCollision) return "address_collision";
  if(!ble_hs_synced()) return "ble_host_not_synced";
  return nullptr;
}
bool parseHexBytes(const char* p,uint8_t* out,size_t maxLen,size_t& n) {
  n=0;int high=-1;
  for(;*p;p++){
    if(*p==' ')continue;
    int d=hexDigit(*p);if(d<0)return false;
    if(high<0)high=d;else{if(n>=maxLen)return false;out[n++]=(uint8_t)((high<<4)|d);high=-1;}
  }
  return high<0 && n>0;
}
// SEND <dst> <hex>: Access-Nachricht mit AppKey an Unicast- oder Gruppenadresse (ohne Antwort-Erwartung).
void emitSendResult(uint16_t dst,const char* result,const char* reason,uint8_t segs) {
  Serial.printf("@JH:{\"type\":\"send_result\",\"dst\":\"%04X\",\"result\":\"%s\",\"reason\":\"%s\",\"segments\":%u}\n",dst,result,reason,(unsigned)segs);
}
void cmdSend(uint16_t dst,const uint8_t* access,size_t len) {
  const char* why=txBlockReason();
  if(why){emitSendResult(dst,"blocked",why,0);return;}
  if(dst==0 || (dst>=0x8000 && dst<0xC000)){emitSendResult(dst,"rejected","invalid_target",0);return;}
  txBusy=true;
  Serial.printf("[SEND-TX] SRC=%04X DST=%04X LEN=%u ACCESS=",MY_RESERVED_UNICAST,dst,(unsigned)len);printBytes(access,len);Serial.println();
  const char* reason="ok";
  uint8_t segs=txAccess(dst,access,len,false,reason);
  if(segs){txCount++;emitSendResult(dst,"sent",reason,segs);}
  else{txFail++;emitSendResult(dst,"failed",reason,0);}
  txBusy=false;
}
// CFG <dst> <hex>: Configuration-Nachricht mit dem Device Key von <dst>; wartet auf die Status-Antwort.
void emitCfgResult(uint16_t dst,const char* result,const char* reason) {
  Serial.printf("@JH:{\"type\":\"cfg_result\",\"src\":\"%04X\",\"result\":\"%s\",\"reason\":\"%s\"}\n",dst,result,reason);
}
void cmdCfg(uint16_t dst,const uint8_t* access,size_t len) {
  const char* why=txBlockReason();
  if(why){emitCfgResult(dst,"blocked",why);return;}
  if(dst<1 || dst>0x7FFF){emitCfgResult(dst,"rejected","invalid_target");return;}
  if(!devKeyFor(dst)){emitCfgResult(dst,"rejected","no_device_key");return;}
  txBusy=true;
  cfgDst=dst;cfgOpcodeLen=(access[0]&0x80)==0?1:((access[0]&0xC0)==0x80?2:3);
  memcpy(cfgOpcode,access,cfgOpcodeLen);
  activeGetDst=dst;pendingGet=false;pendingSet=false;pendingSensor=false;
  lastGetTime=millis();rxMatched=false;rxWindow=true;pendingCfg=true;
  txWindowStart=lastGetTime;rxWindowEnd=lastGetTime+CFG_TIMEOUT_MS;
  rxWindowMesh=rxWindowRTR=rxWindowToUs=0;
  Serial.printf("[CFG-TX] SRC=%04X DST=%04X LEN=%u OPC=",MY_RESERVED_UNICAST,dst,(unsigned)len);printBytes(access,cfgOpcodeLen);Serial.println();
  const char* reason="ok";
  uint8_t segs=txAccess(dst,access,len,true,reason);
  if(segs){
    txCount++;
    if(pendingCfg)emitCfgResult(dst,"sent",segs>1?"segmented":"tx_done");   // Antwort kann schon da sein
    lastGetTime=millis();rxWindowEnd=lastGetTime+CFG_TIMEOUT_MS;         // Wartezeit ab Sendeende
  } else {
    txFail++;pendingCfg=false;rxWindow=false;emitCfgResult(dst,"failed",reason);
  }
  txBusy=false;
}
// Validate exactly the encrypted TX packet before passing it to the BLE controller.
// Roundtrip tests BOTH Network MIC and Application TransMIC. No secret keys are logged.
bool validateBuiltMeshGet(const uint8_t* p,size_t len,uint16_t prop,uint32_t seq,uint16_t targetDst) {
  if(len!=23 || (p[0]&0x7F)!=nid || (p[0]>>7)!=(IV_INDEX&1))return false;
  uint8_t mask[6],hdr[6];
  if(!privacyMask(privKey,IV_INDEX,p+7,mask))return false;
  for(int i=0;i<6;i++)hdr[i]=p[i+1]^mask[i];
  uint32_t gotSeq=(uint32_t(hdr[1])<<16)|(uint32_t(hdr[2])<<8)|hdr[3];
  uint16_t src=(uint16_t(hdr[4])<<8)|hdr[5];
  if(hdr[0]!=(SEND_TTL&0x7F) || gotSeq!=seq || src!=MY_RESERVED_UNICAST)return false;
  uint8_t netNonce[13],netPlain[12];
  networkNonce(netNonce,hdr[0],gotSeq,src,IV_INDEX);
  if(!ccmDecrypt(encKey,netNonce,p+7,12,p+19,4,netPlain))return false;
  uint16_t dst=(uint16_t(netPlain[0])<<8)|netPlain[1];
  if(dst!=targetDst || netPlain[2]!=(0x40|(aid&0x3F)))return false;
  uint8_t appN[13],access[5];
  appNonce(appN,gotSeq,src,dst,IV_INDEX);
  if(!ccmDecrypt(APP_KEY,appN,netPlain+3,5,netPlain+8,4,access))return false;
  uint8_t expected[5]={0xC2,0x27,0x05,(uint8_t)prop,(uint8_t)(prop>>8)};
  return memcmp(access,expected,sizeof(expected))==0;
}
bool validateBuiltMeshAccess(const uint8_t* p,size_t len,const uint8_t* expected,size_t expectedLen,uint32_t seq) {
  if(expectedLen<1 || expectedLen>11 || len!=18+expectedLen || (p[0]&0x7F)!=nid)return false;
  uint8_t mask[6],hdr[6];
  if(!privacyMask(privKey,IV_INDEX,p+7,mask))return false;
  for(int i=0;i<6;i++)hdr[i]=p[i+1]^mask[i];
  uint32_t gotSeq=(uint32_t(hdr[1])<<16)|(uint32_t(hdr[2])<<8)|hdr[3];
  uint16_t src=(uint16_t(hdr[4])<<8)|hdr[5];
  if(gotSeq!=seq || src!=MY_RESERVED_UNICAST)return false;
  uint8_t n[13],plain[18];
  networkNonce(n,hdr[0],gotSeq,src,IV_INDEX);
  size_t nlen=expectedLen+7;
  if(!ccmDecrypt(encKey,n,p+7,nlen,p+7+nlen,4,plain))return false;
  uint16_t dst=(uint16_t(plain[0])<<8)|plain[1];
  if(dst!=activeGetDst || plain[2]!=(0x40|(aid&0x3F)))return false;
  uint8_t an[13],decoded[11];
  appNonce(an,gotSeq,src,dst,IV_INDEX);
  if(!ccmDecrypt(APP_KEY,an,plain+3,expectedLen,plain+3+expectedLen,4,decoded))return false;
  return memcmp(decoded,expected,expectedLen)==0;
}

// Explicit legacy, non-connectable, non-scannable advertising via NimBLE host.
// BLE_GAP_CONN_MODE_NON yields ADV_NONCONN_IND on primary channels.
// The host reports controller acceptance, NOT an independent RF capture.
//
// V1.58-TEST (BURST2x45): Begruendung aus dem ADV90-Test-Log (2026-11-21):
// - TTL=5 bei RTR-Antworten unveraendert -> 0-Hop-Direktverbindung (kein Relais-Jitter).
// - RSSI der RTR-Antworten durchgehend -56..-65 dBm -> keine marginale HF-Anbindung.
// - Erfolgreiche Antworten trafen fast immer binnen ~10-50 ms nach Scan-Wiederaufnahme ein
//   ([RX-WINDOW] t=7..116 ms), d.h. die RTR antwortet sehr schnell; ein grosser Teil dieser
//   schnellen Antworten faellt weiterhin in die Blindphase (90ms -> BLIND~124ms, 14,3% Treffer;
//   zuvor 180ms -> BLIND~214ms, 9,1% Treffer).
// Da die Strecke nachweislich direkt und stark ist, genuegt fuer die Zustellung AN den RTR ein
// kurzes Sendefenster; mehrere kurze, getrennte Fenster mit dazwischenliegender aktiver
// Scan-Phase erhoehen die Chance, eine schnelle RTR-Antwort noch im aktiven Scan zu fangen,
// ohne eine einzelne Blindphase zu verlaengern. Alle anderen Teile der Firmware (0x00FF,
// passiver 3s-Monitor, GET/SET-Parser, Replay-Schutz) bleiben unveraendert.
static constexpr uint8_t  TX_BURST_COUNT = 2;   // Anzahl kurzer Sendefenster je GET/SET
static constexpr uint32_t TX_BURST_MS    = 45;  // Dauer je Sendefenster (zuvor einmalig 90/180 ms)
static constexpr uint32_t TX_GAP_MS      = 70;  // Scan-aktive Pause zwischen den Fenstern

bool advertiseMeshPdu(const uint8_t* pdu,size_t len) {
  if(len>29)return false;
  NimBLEScan* scan=NimBLEDevice::getScan();
  uint32_t t0=millis();
  uint8_t ad[31];ad[0]=(uint8_t)(len+1);ad[1]=0x2A;
  memcpy(ad+2,pdu,len);
  hexPrint("[TX-AD] ",ad,len+2);
  int rcData=ble_gap_adv_set_data(ad,(int)(len+2));
  uint8_t ownAddr=0;
  int rcAddr=ble_hs_id_infer_auto(0,&ownAddr);
  struct ble_gap_adv_params params={};
  params.conn_mode=BLE_GAP_CONN_MODE_NON;
  params.disc_mode=BLE_GAP_DISC_MODE_NON;
  params.itvl_min=0x0020; // 20 ms, 0.625 ms units
  params.itvl_max=0x0030; // 30 ms
  params.channel_map=0x07; // primary channels 37,38,39
  params.filter_policy=0;
  uint32_t blindTotal=0;
  bool allStarted=true, scanOK=true;
  uint8_t burstsExecuted=0;
  for(uint8_t burst=0; burst<TX_BURST_COUNT; burst++) {
    // GET/SET-Antwort kann waehrend der aktiven Scan-Luecke eintreffen.
    // Bei bereits bestaetigter Antwort keine erneute Scan-Unterbrechung.
    if(burst>0 && rxMatched) {
      Serial.printf("[TX-BURST] Zweiter Burst entfaellt: Antwort bereits bestaetigt (%u/%u)\n",
        (unsigned)burstsExecuted,(unsigned)TX_BURST_COUNT);
      break;
    }
    burstsExecuted++;
    uint32_t b0=millis();
    scan->stop();
    uint32_t tScanStopped=millis();
    delay(20);
    // Stop any earlier GAP advertising instance, ignore 'not active'.
    ble_gap_adv_stop();
    uint32_t tBeforeStart=millis();
    int rcStart=(rcData==0 && rcAddr==0)?ble_gap_adv_start(ownAddr,nullptr,BLE_HS_FOREVER,&params,nullptr,nullptr):-1;
    uint32_t tStarted=millis();
    bool started=(rcData==0 && rcAddr==0 && rcStart==0);
    if(started){legacyStartOK++;delay(TX_BURST_MS);ble_gap_adv_stop();}
    else {legacyStartFail++;lastAdvErr=rcStart?rcStart:(rcData?rcData:rcAddr);allStarted=false;}
    uint32_t tStopped=millis();
    delay(10);
    bool thisScanOK=scan->start(0,false,true);
    scanOK = scanOK && thisScanOK;
    uint32_t tResumed=millis();
    uint32_t burstBlind=tResumed-b0;
    blindTotal+=burstBlind;
    Serial.printf("[TX-LEGACY] burst=%u/%u type=ADV_NONCONN_IND channels=37,38,39 interval=20..30ms adLen=%u dataRC=%d addrRC=%d startRC=%d ownAddrType=%u\n",
      (unsigned)(burst+1),(unsigned)TX_BURST_COUNT,(unsigned)(len+2),rcData,rcAddr,rcStart,(unsigned)ownAddr);
    Serial.printf("[TX-TIMING] burst=%u/%u scanStop=%lu ms prep=%lu ms advStartAPI=%lu ms advWindow=%lu ms scanRestart=%lu ms BLIND=%lu ms scanOK=%u\n",
      (unsigned)(burst+1),(unsigned)TX_BURST_COUNT,
      (unsigned long)(tScanStopped-b0),(unsigned long)(tBeforeStart-tScanStopped),
      (unsigned long)(tStarted-tBeforeStart),(unsigned long)(tStopped-tStarted),
      (unsigned long)(tResumed-tStopped),(unsigned long)burstBlind,thisScanOK?1:0);
    if(!thisScanOK)Serial.println("[TX] WARN: Scan konnte nicht neu gestartet werden");
    if(burst+1<TX_BURST_COUNT) delay(TX_GAP_MS); // Scan laeuft hier aktiv: Chance fuer fruehe RTR-Antwort
  }
  uint32_t tAllDone=millis();
  scanBlindMs=blindTotal; // Summe der tatsaechlich tauben Phasen; Hoerpausen zaehlen NICHT als blind
  txScanResumeMs=tAllDone;
  Serial.printf("[TX-SUMMARY] bursts=%u/%u blindTotal=%lu ms totalElapsed=%lu ms\n",
    (unsigned)burstsExecuted,(unsigned)TX_BURST_COUNT,
    (unsigned long)blindTotal,(unsigned long)(tAllDone-t0));
  return allStarted && scanOK;
}
// Completely separate from Mesh: no network keys, no Mesh AD type, no Mesh SRC/SEQ.
// AD type 0x16 = Service Data (16-bit UUID), UUID 0xFFF0 (experimental).
// A nearby BLE scanner should display service data with ASCII marker H2TEST10.
void sendSafeBleDiagnostic() {
  if(txBusy || rxWindow) {Serial.println("[DIAG] BUSY: anderes Testfenster aktiv");return;}
  txBusy=true;
  NimBLEScan* scan=NimBLEDevice::getScan();
  Serial.printf("[DIAG] BEGIN hostSynced=%u scanBefore=%u (KEIN Mesh-Telegramm)\n",
    ble_hs_synced()?1:0,scan->isScanning()?1:0);
  uint32_t t0=millis();
  scan->stop();
  uint32_t t1=millis();
  delay(40); // Diagnostic only; not a guarantee that GAP scan cancellation completed.
  int priorStopRC=ble_gap_adv_stop();
  const uint8_t marker[]={'H','2','T','E','S','T','1','0'};
  uint8_t ad[31]={};
  ad[0]=(uint8_t)(1+2+sizeof(marker)); // length: type + 16-bit UUID + marker
  ad[1]=0x16; // 16-bit service data; intentionally NOT 0x2A (Mesh Message)
  ad[2]=0xF0;ad[3]=0xFF;
  memcpy(ad+4,marker,sizeof(marker));
  const size_t adLen=4+sizeof(marker);
  hexPrint("[DIAG-AD] ",ad,adLen);
  diagDataRC=ble_gap_adv_set_data(ad,(int)adLen);
  uint8_t ownAddr=0;
  diagAddrRC=ble_hs_id_infer_auto(0,&ownAddr);
  struct ble_gap_adv_params params={};
  params.conn_mode=BLE_GAP_CONN_MODE_NON;
  params.disc_mode=BLE_GAP_DISC_MODE_NON;
  params.itvl_min=0x00A0; // 100ms
  params.itvl_max=0x00A0;
  params.channel_map=0x07;
  params.filter_policy=0;
  uint32_t t2=millis();
  diagStartRC=(diagDataRC==0 && diagAddrRC==0 && ble_hs_synced())?
    ble_gap_adv_start(ownAddr,nullptr,BLE_HS_FOREVER,&params,nullptr,nullptr):-1;
  uint32_t t3=millis();
  if(diagStartRC==0){
    Serial.println("[DIAG] Advertising aktiv fuer 3000 ms; mit ZWEITEM BLE-Scanner pruefen");
    delay(3000);
    diagStopRC=ble_gap_adv_stop();
  }else diagStopRC=-1;
  uint32_t t4=millis();
  delay(30);
  bool scanOK=scan->start(0,false,true);
  uint32_t t5=millis();
  bool ok=diagDataRC==0 && diagAddrRC==0 && diagStartRC==0 && diagStopRC==0;
  if(ok)diagOK++;else diagFail++;
  Serial.printf("[DIAG-RC] priorStop=%d data=%d addr=%d start=%d stop=%d ownAddrType=%u scanRestart=%u\n",
    priorStopRC,diagDataRC,diagAddrRC,diagStartRC,diagStopRC,(unsigned)ownAddr,scanOK?1:0);
  Serial.printf("[DIAG-TIMING] scanStop=%lu prep=%lu advStartAPI=%lu advWindow=%lu scanRestart=%lu total=%lu ms\n",
    (unsigned long)(t1-t0),(unsigned long)(t2-t1),(unsigned long)(t3-t2),
    (unsigned long)(t4-t3),(unsigned long)(t5-t4),(unsigned long)(t5-t0));
  Serial.printf("[DIAG-RESULT] hostAdvertising=%s DIAG_OK=%lu DIAG_FAIL=%lu (kein RF-Nachweis)\n",
    ok?"OK":"FEHLER",(unsigned long)diagOK,(unsigned long)diagFail);
  txBusy=false;
}

void sendPropertyGet(uint16_t prop,uint16_t targetDst) {
  if(txBusy || rxWindow){Serial.println("[TEST] Ein TX/Antwortfenster laeuft bereits");return;}
  if(millis()-bootTime<BASELINE_MS){
    Serial.printf("[TEST] Erst 30 s passiv messen: noch %lu ms\n",(unsigned long)(BASELINE_MS-(millis()-bootTime)));
    return;
  }
  if(!cryptoReady || !seqReady || !identityReady || addressCollision || !CLIENT_ADDRESS_CONFIGURED || MY_RESERVED_UNICAST>=0x8000 ) {
    Serial.println("[TX] GESPERRT: Crypto, NVS oder reservierte eigene Unicast-Adresse fehlt");return;
  }
  txBusy=true;
  uint32_t seq;
  uint8_t pdu[29];size_t len=0;
  bool ok=allocateSeq(seq) && buildMeshGet(prop,seq,targetDst,pdu,len);
  if(ok) {
    Serial.printf("[TX] SRC=%04X DST=%04X SEQ=%06lX GET=%04X NID=%02X IV=%lu LEN=%u\n",
      MY_RESERVED_UNICAST,targetDst,(unsigned long)seq,prop,nid,(unsigned long)IV_INDEX,(unsigned)len);
    hexPrint("[TX-PDU] ",pdu,len);
    bool valid=validateBuiltMeshGet(pdu,len,prop,seq,targetDst);
    Serial.printf("[TX-CHECK] Network-CCM + App-CCM + Opcode: %s\n",valid?"OK":"FEHLER");
    if(valid){
      txSelfTestOK++;
      rememberOwnTx(seq);
      // V1.58-TEST: Zustand VOR dem Senden setzen (wie sendPropertySet es bereits tut).
      // Grund: advertiseMeshPdu() enthaelt jetzt mehrere Sende-Bursts mit einer aktiven
      // Scan-Luecke dazwischen; eine dort eintreffende, eigentlich passende Antwort wurde
      // bisher als "UNERWARTET" protokolliert (lastGetProp/activeGetDst standen noch auf
      // der vorherigen Abfrage) und hat das RX-Fenster unnoetig 3500 ms offen gehalten -
      // sichtbar im Log als haeufige "blocked: rx_window_active" Antworten der Firmware.
      activeGetDst=targetDst;lastGetProp=prop;lastGetTime=millis();pendingGet=true;
      txWindowStart=lastGetTime;rxWindowEnd=lastGetTime+GET_TIMEOUT_MS;
      rxWindowMesh=rxWindowRTR=rxWindowToUs=0;rxMatched=false;rxWindow=true;
      ok=advertiseMeshPdu(pdu,len);
    }
    else {txSelfTestFail++;ok=false;}
  }
  if(ok){
    txCount++;
    Serial.printf("[TEST] RX-Fenster 3500 ms ab Scan-Wiederaufnahme; BLIND=%lu ms\n",(unsigned long)scanBlindMs);
  }
  else{
    // TX fehlgeschlagen: vorab gesetzten Zustand zuruecknehmen, kein offenes Fenster hinterlassen.
    pendingGet=false;rxWindow=false;
    txFail++;Serial.println("[TX] FEHLER: PDU oder Advertising");
  }
  txBusy=false;
}

// Write command: SET 1246 00 (or 01). Only 1246 is enabled until value layouts are verified.
// V1.58-TEST8: Sensor-Abfrage senden (nur lesend). desc=true -> Sensor Descriptor Get, sonst Sensor Get.
void emitSensorResult(const char* cmd,uint16_t dst,const char* result,const char* reason) {
  Serial.printf("@JH:{\"type\":\"sensor_result\",\"command\":\"%s\",\"dst\":\"%04X\",\"result\":\"%s\",\"reason\":\"%s\"}\n",cmd,dst,result,reason);
}
void sendSensorRequest(uint16_t dst,bool desc,bool hasProp,uint16_t prop) {
  const char* cmd=desc?"SDESC":"SGET";
  const char* reason=nullptr;
  if(txBusy) reason="tx_busy";
  else if(rxWindow) reason="rx_window_active";
  else if(!cryptoReady) reason="crypto_not_ready";
  else if(!seqReady) reason="sequence_not_ready";
  else if(!identityReady || MY_RESERVED_UNICAST==0) reason="identity_not_ready";
  else if(addressCollision) reason="address_collision";
  else if(!ble_hs_synced()) reason="ble_host_not_synced";
  if(reason){emitSensorResult(cmd,dst,"blocked",reason);return;}
  if(dst<1 || dst>0x7FFF){emitSensorResult(cmd,dst,"rejected","invalid_target");return;}
  uint8_t access[4]={0x82,(uint8_t)(desc?0x30:0x31),(uint8_t)prop,(uint8_t)(prop>>8)};
  const size_t alen=hasProp?4:2;
  uint32_t seq=0;uint8_t pdu[29];size_t len=0;
  txBusy=true;
  activeGetDst=dst;
  bool ok=allocateSeq(seq) && buildMeshAccess(access,alen,seq,dst,pdu,len);
  if(ok)ok=validateBuiltMeshAccess(pdu,len,access,alen,seq);
  if(ok){
    txSelfTestOK++;
    rememberOwnTx(seq);
    sensorCmdDesc=desc;pendingSensor=true;pendingGet=false;pendingSet=false;
    lastGetTime=millis();rxMatched=false;rxWindow=true;
    txWindowStart=lastGetTime;rxWindowEnd=lastGetTime+SENSOR_TIMEOUT_MS;
    rxWindowMesh=rxWindowRTR=rxWindowToUs=0;
    Serial.printf("[SENSOR-TX] SRC=%04X DST=%04X %s%s SEQ=%06lX\n",MY_RESERVED_UNICAST,dst,
      desc?"Sensor Descriptor Get":"Sensor Get",hasProp?" (eine Property)":"",(unsigned long)seq);
    ok=advertiseMeshPdu(pdu,len);
  } else txSelfTestFail++;
  if(ok){txCount++;emitSensorResult(cmd,dst,"sent","tx_done");}
  else{pendingSensor=false;rxWindow=false;txFail++;emitSensorResult(cmd,dst,"failed","mesh_tx_failed");}
  txBusy=false;
}
void emitWriteResult(uint16_t prop,const char* result,const char* reason) {
  Serial.printf("@JH:{\"type\":\"write_result\",\"property_id\":\"%04X\",\"result\":\"%s\",\"reason\":\"%s\"}\n",prop,result,reason);
}
void sendPropertySet(uint16_t targetDst,uint16_t prop,const uint8_t* value,size_t valueLen) {
  const char* reason=nullptr;
  if(txBusy) reason="tx_busy";
  else if(rxWindow) reason="rx_window_active";
  else if(millis()-bootTime<BASELINE_MS) reason="startup_baseline_30s";
  else if(!cryptoReady) reason="crypto_not_ready";
  else if(!seqReady) reason="sequence_not_ready";
  else if(!identityReady || MY_RESERVED_UNICAST==0) reason="identity_not_ready";
  else if(addressCollision) reason="address_collision";
  else if(!ble_hs_synced()) reason="ble_host_not_synced";
  if(reason){Serial.printf("[SET] BLOCKED: %s\n",reason);emitWriteResult(prop,"blocked",reason);return;}
  if(targetDst<1 || targetDst>0x7FFF){emitWriteResult(prop,"rejected","invalid_target");return;}
  if(valueLen<1 || valueLen>6){emitWriteResult(prop,"rejected","value_length_1_to_6");return;}
  uint8_t access[11]={0xC3,0x27,0x05,(uint8_t)prop,(uint8_t)(prop>>8)};
  memcpy(access+5,value,valueLen);
  const size_t accessLen=5+valueLen;
  uint32_t seq=0;uint8_t pdu[29];size_t len=0;
  txBusy=true;
  activeGetDst=targetDst;
  bool ok=allocateSeq(seq) && buildMeshAccess(access,accessLen,seq,targetDst,pdu,len);
  if(ok)ok=validateBuiltMeshAccess(pdu,len,access,accessLen,seq);
  if(ok){
    txSelfTestOK++;
    rememberOwnTx(seq);
    memcpy(setExpected,value,valueLen);setExpectedLen=valueLen;
    lastGetProp=prop;lastGetTime=millis();pendingGet=false;
    rxMatched=false;pendingSet=true;rxWindow=true;
    txWindowStart=lastGetTime;rxWindowEnd=lastGetTime+GET_TIMEOUT_MS;
    rxWindowMesh=rxWindowRTR=rxWindowToUs=0;
    Serial.printf("[SET-TX] SRC=%04X DST=%04X ID=%04X VALUE=",MY_RESERVED_UNICAST,targetDst,prop);
    printBytes(value,valueLen);Serial.printf(" SEQ=%06lX\n",(unsigned long)seq);
    emitWriteResult(prop,"pending","tx_starting");
    ok=advertiseMeshPdu(pdu,len);
  }
  else txSelfTestFail++;
  if(ok){
    txCount++;
    Serial.println("[SET] Advertising completed; response may already have arrived.");
  }else{
    pendingSet=false;rxWindow=false;
    txFail++;Serial.println("[SET] ERROR: TX failed");emitWriteResult(prop,"failed","mesh_tx_failed");
  }
  txBusy=false;
}
static char pcCommand[200];static uint8_t pcCommandLen=0;
void handlePcCommand(const char* cmd){
  if(strcmp(cmd,"CAPS")==0){
    Serial.printf("@JH:{\"type\":\"capabilities\",\"version\":\"1.21\",\"fw_build\":\"%s\",\"source\":\"00FF\",\"generic_write\":true,\"sensor_client\":true,\"sar_rx\":true,\"sar_tx\":true,\"send\":true,\"devkey_cfg\":true,\"access_events\":true,\"max_access\":64,\"runtime_keys\":false,\"max_value_bytes\":6}\n",FW_BUILD_ID);return;
  }
  // Compatibility responses for older Python clients; no manual TX interlock.
  if(strcmp(cmd,"ARM")==0){
    Serial.println("@JH:{\"type\":\"command_result\",\"command\":\"ARM\",\"result\":\"armed\"}");return;
  }
  if(strcmp(cmd,"DISARM")==0){
    Serial.println("@JH:{\"type\":\"command_result\",\"command\":\"DISARM\",\"result\":\"ok\"}");return;
  }
  if(strcmp(cmd,"IDENTITY")==0){
    Serial.printf("@JH:{\"type\":\"identity\",\"src\":\"%04X\",\"identity_ready\":%s,\"sequence_ready\":%s,\"address_collision\":%s,\"tx_armed\":%s,\"next_seq\":%lu}\n",
      MY_RESERVED_UNICAST,identityReady?"true":"false",seqReady?"true":"false",addressCollision?"true":"false",txArmed?"true":"false",(unsigned long)nextSeq);
    return;
  }
  if(strncmp(cmd,"KEY ",4)==0){
    char nk[33]={0}, ak[33]={0}, ivs[11]={0}, extra=0;
    if(sscanf(cmd+4,"%32s %32s %10s %c",nk,ak,ivs,&extra)!=3 || strlen(nk)!=32 || strlen(ak)!=32){
      Serial.println("@JH:{\"type\":\"command_result\",\"command\":\"KEY\",\"result\":\"rejected\",\"reason\":\"format\"}");return;
    }
    for(size_t i=0;i<32;i++)if(!isxdigit((unsigned char)nk[i]) || !isxdigit((unsigned char)ak[i])){
      Serial.println("@JH:{\"type\":\"command_result\",\"command\":\"KEY\",\"result\":\"rejected\",\"reason\":\"invalid_hex\"}");return;
    }
    for(size_t i=0;i<strlen(ivs);i++)if(!isdigit((unsigned char)ivs[i])){
      Serial.println("@JH:{\"type\":\"command_result\",\"command\":\"KEY\",\"result\":\"rejected\",\"reason\":\"invalid_iv\"}");return;
    }
    unsigned long long parsedIv=strtoull(ivs,nullptr,10);
    if(parsedIv>0xFFFFFFFFULL){Serial.println("@JH:{\"type\":\"command_result\",\"command\":\"KEY\",\"result\":\"rejected\",\"reason\":\"iv_range\"}");return;}
    uint8_t n[16],a[16],en[16],pr[16],nn=0,aa=0;
    if(!parseHexKey(nk,n) || !parseHexKey(ak,a) || !k2(n,nn,en,pr) || !k4(a,aa)){
      Serial.println("@JH:{\"type\":\"command_result\",\"command\":\"KEY\",\"result\":\"rejected\",\"reason\":\"crypto\"}");return;
    }
    // Keine Schlüssel oder Schlüsselbytes in Serial-Ausgaben.
    memcpy(NET_KEY,n,16);memcpy(APP_KEY,a,16);memcpy(encKey,en,16);memcpy(privKey,pr,16);
    nid=nn;aid=aa;IV_INDEX=(uint32_t)parsedIv;keysParsed=true;cryptoReady=true;
    recentUsed=0;recentPos=0;memset(recent,0,sizeof(recent));
    ownTxUsed=0;ownTxPos=0;
    Serial.println("@JH:{\"type\":\"command_result\",\"command\":\"KEY\",\"result\":\"ok\"}");return;
  }
  // V1.57: Explicit, persistent sequence migration for the SAME reserved SRC.
  // Never guess a sequence floor. The operator must supply a verified value
  // strictly above every sequence previously transmitted with this SRC/IV.
  if(strncmp(cmd,"SEQFLOOR ",9)==0){
    const char* p=cmd+9;
    const size_t n=strlen(p);
    bool syntax=(n>=1 && n<=6);
    for(size_t i=0;i<n && syntax;i++)if(!isxdigit((unsigned char)p[i]))syntax=false;
    if(!syntax){
      Serial.println("@JH:{\"type\":\"sequence_migration\",\"result\":\"rejected\",\"reason\":\"expected_1_to_6_hex_digits\"}");return;
    }
    uint32_t floor=(uint32_t)strtoul(p,nullptr,16);
    if(!identityReady || !seqReady || addressCollision || txBusy || rxWindow || pendingGet || pendingSet){
      Serial.println("@JH:{\"type\":\"sequence_migration\",\"result\":\"blocked\",\"reason\":\"identity_or_transaction_not_ready\"}");return;
    }
    if(floor<nextSeq || floor==0 || floor>0xFFFFFFUL-SEQ_RESERVATION_BLOCK){
      Serial.printf("@JH:{\"type\":\"sequence_migration\",\"result\":\"rejected\",\"reason\":\"floor_below_current_or_out_of_range\",\"next_seq\":%lu}\n",(unsigned long)nextSeq);return;
    }
    // Reserve the entire following block on flash BEFORE using the floor.
    const uint32_t end=floor+SEQ_RESERVATION_BLOCK;
    if(seqStore.putUInt("seq_next",end)!=sizeof(uint32_t)){
      Serial.println("@JH:{\"type\":\"sequence_migration\",\"result\":\"failed\",\"reason\":\"nvs_write\"}");return;
    }
    nextSeq=floor;seqBlockEnd=end;
    Serial.printf("@JH:{\"type\":\"sequence_migration\",\"result\":\"ok\",\"src\":\"%04X\",\"next_seq\":%lu,\"reserved_until\":%lu}\n",MY_RESERVED_UNICAST,(unsigned long)nextSeq,(unsigned long)seqBlockEnd);
    return;
  }
  if(strncmp(cmd,"DEVKEY ",7)==0){
    // V1.58-TEST9: Device Key eines Knotens (Primaeradresse) – nie ausgeben.
    unsigned dst=0;char key[33]={0},extra=0;uint8_t parsed[16];
    if(sscanf(cmd+7,"%4x %32s %c",&dst,key,&extra)!=2 || dst<1 || dst>0x7FFF || !parseHexKey(key,parsed)){
      Serial.println("@JH:{\"type\":\"config_error\",\"reason\":\"invalid_devkey_command\"}");return;
    }
    DevKeyEntry* slot=nullptr;
    for(auto& d:devKeys) if(d.used && d.addr==dst){slot=&d;break;}
    if(!slot) for(auto& d:devKeys) if(!d.used){slot=&d;break;}
    if(!slot){Serial.println("@JH:{\"type\":\"config_error\",\"reason\":\"devkey_table_full\"}");return;}
    slot->addr=(uint16_t)dst;memcpy(slot->key,parsed,16);slot->used=true;
    memset(parsed,0,16);memset(key,0,sizeof(key));
    Serial.printf("@JH:{\"type\":\"config_key_ready\",\"dst\":\"%04X\"}\n",dst);return;
  }
  if(strcmp(cmd,"DEVKEYCLEAR")==0){
    for(auto& d:devKeys){memset(d.key,0,16);d.used=false;}
    Serial.println("@JH:{\"type\":\"config_key_ready\",\"dst\":\"none\"}");return;
  }
  // V1.58-TEST9: "CFG dddd <hex>" (DeviceKey, Antwort erwartet) / "SEND dddd <hex>" (AppKey, Unicast oder Gruppe)
  if(strncmp(cmd,"CFG ",4)==0 || strncmp(cmd,"SEND ",5)==0){
    const bool cfg=cmd[0]=='C';
    const char* arg=cmd+(cfg?4:5);
    while(*arg==' ')arg++;
    unsigned dst=0;
    if(strlen(arg)<6 || arg[4]!=' ' || sscanf(arg,"%4x",&dst)!=1){
      if(cfg)emitCfgResult((uint16_t)dst,"rejected","expected_CFG_DST_HEX");else emitSendResult((uint16_t)dst,"rejected","expected_SEND_DST_HEX",0);
      return;
    }
    uint8_t access[MAX_TX_ACCESS];size_t n=0;
    if(!parseHexBytes(arg+5,access,sizeof(access),n)){
      if(cfg)emitCfgResult((uint16_t)dst,"rejected","invalid_hex_or_length");else emitSendResult((uint16_t)dst,"rejected","invalid_hex_or_length",0);
      return;
    }
    if(cfg)cmdCfg((uint16_t)dst,access,n);else cmdSend((uint16_t)dst,access,n);
    return;
  }
  if(strncmp(cmd,"CFGGET ",7)==0){   // Altbefehl: CFGGET dddd 8008|800C
    unsigned dst=0,op=0;char extra=0;
    if(sscanf(cmd+7,"%4x %4x %c",&dst,&op,&extra)!=2 || (op!=0x800C && op!=0x8008)){
      emitCfgResult((uint16_t)dst,"rejected","unsupported_config_get");return;
    }
    uint8_t access[3]={(uint8_t)(op>>8),(uint8_t)op,0x00};
    cmdCfg((uint16_t)dst,access,op==0x8008?3:2);return;
  }
  if(strncmp(cmd,"GET ",4)==0){
    // GET 120B (legacy) or GET 0015 1224 (addressed).
    unsigned dst=RTR_ADDR,prop=0; char extra=0;
    const char* arg=cmd+4;
    while(*arg==' ')arg++;
    const size_t argLen=strlen(arg);
    bool syntax=false;
    if(argLen==4 && sscanf(arg,"%4x%c",&prop,&extra)==1) syntax=true;
    else if(argLen==9 && arg[4]==' ' && sscanf(arg,"%4x %4x%c",&dst,&prop,&extra)==2) syntax=true;
    if(!syntax || dst<1 || dst>0x7FFF || prop>0xFFFF){
      Serial.println("@JH:{\"type\":\"command_result\",\"command\":\"GET\",\"result\":\"rejected\",\"reason\":\"expected_GET_ID_or_GET_DST_ID\"}");return;
    }
    if(txBusy || rxWindow || millis()-bootTime<BASELINE_MS || !cryptoReady || !seqReady || !identityReady || addressCollision || !ble_hs_synced() ){
      const char* why=txBusy?"tx_busy":rxWindow?"rx_window_active":!cryptoReady?"crypto_not_ready":!seqReady?"sequence_not_ready":!identityReady?"identity_not_ready":addressCollision?"address_collision":!ble_hs_synced()?"ble_host_not_synced":"not_ready";
      Serial.printf("@JH:{\"type\":\"command_result\",\"command\":\"GET\",\"result\":\"blocked\",\"reason\":\"%s\"}\n",why);return;
    }
    sendPropertyGet((uint16_t)prop,(uint16_t)dst);return;
  }
  // V1.58-TEST8: "SDESC dddd [pppp]" / "SGET dddd [pppp]" (HEX)
  if(strncmp(cmd,"SDESC ",6)==0 || strncmp(cmd,"SGET ",5)==0){
    const bool desc=cmd[1]=='D';
    unsigned dst=0,prop=0;char extra=0;
    const char* arg=cmd+(desc?6:5);
    while(*arg==' ')arg++;
    const int n=sscanf(arg,"%4x %4x %c",&dst,&prop,&extra);
    if(n<1 || n>2 || dst<1 || dst>0x7FFF){emitSensorResult(desc?"SDESC":"SGET",(uint16_t)dst,"rejected","expected_DST_or_DST_PROP");return;}
    sendSensorRequest((uint16_t)dst,desc,n==2,(uint16_t)prop);return;
  }
  if(strncmp(cmd,"SET ",4)!=0){
    Serial.println("@JH:{\"type\":\"command_result\",\"result\":\"unsupported\",\"reason\":\"unknown_command\"}");return;
  }
  const char* p=cmd+4;
  while(*p==' ')p++;
  // V1.38 requires SET DST PROP VALUE, no legacy implicit destination.
  if(strlen(p)<10 || p[4]!=' ' || p[9]!=' '){emitWriteResult(0,"rejected","expected_SET_DST_ID_VALUE");return;}
  char dststr[5]={0};memcpy(dststr,p,4);
  for(int i=0;i<4;i++)if(!isxdigit((unsigned char)dststr[i])){emitWriteResult(0,"rejected","invalid_target");return;}
  unsigned dst=(unsigned)strtoul(dststr,nullptr,16);
  if(dst<1 || dst>0x7FFF){emitWriteResult(0,"rejected","invalid_target");return;}
  p+=5;

  char idstr[5]={0};memcpy(idstr,p,4);
  for(int i=0;i<4;i++)if(!isxdigit((unsigned char)idstr[i])){Serial.println("[SET] invalid property ID");return;}
  if(p[4]!=' '){Serial.println("[SET] separator missing");return;}
  unsigned prop=(unsigned)strtoul(idstr,nullptr,16);
  p+=5;
  uint8_t value[6];size_t n=0;
  int high=-1;
  while(*p){
    if(*p==' '){p++;continue;}
    char c=*p++;
    int digit=(c>='0'&&c<='9')?c-'0':(c>='A'&&c<='F')?c-'A'+10:(c>='a'&&c<='f')?c-'a'+10:-1;
    if(digit<0){Serial.println("[SET] invalid HEX value");return;}
    if(high<0)high=digit;
    else{if(n>=6){Serial.println("[SET] max 6 value bytes (unsegmented)");return;}value[n++]=(uint8_t)((high<<4)|digit);high=-1;}
  }
  if(high>=0 || n==0){Serial.println("[SET] even number of HEX digits required");return;}
  sendPropertySet((uint16_t)dst,(uint16_t)prop,value,n);
}

void setup() {
  Serial.begin(115200);
  delay(1200);
  Serial.println("\n==================================");
  Serial.printf(" ESP32-H2 JUNG MESH ANALYZER %s\n",FW_BUILD_ID);
  Serial.println(" DIAG d=BLE ONLY | Mesh GET ohne manuelles ARM");
  Serial.println(" RTR Property-Decoder 120B/1246 + Generic Level 8208");
  Serial.println(" Mesh-Rohdaten: standardmaessig deaktiviert");
  Serial.println(" TEST9: SEND <dst> <hex> | DEVKEY <addr> <key> | CFG <dst> <hex> | SAR-TX + Segment-Acks");
  Serial.println("==================================");
  keysParsed=false;
  cryptoReady=false;
  Serial.printf("Crypto: %s | NID=%02X AID=%02X | IV_INDEX=%lu\n",
    cryptoReady?"READY":"ERROR",nid,aid,(unsigned long)IV_INDEX);
  if(cryptoReady && nid!=EXPECTED_JUNG_NID)
    Serial.println("[WARN] Berechnete NID weicht von 0x69 ab; Schluessel/Netz pruefen.");
  // Bind the persistent sequence counter to ONE configured identity. A change of
  // address or key requires explicit offline review, not an automatic reset.
  bool nvsOpen=seqStore.begin("jungmeshseq",false);
  if(nvsOpen && CLIENT_ADDRESS_CONFIGURED && MY_RESERVED_UNICAST<0x8000) {
    uint16_t storedAddr=seqStore.getUShort("src_addr",0);
    if(storedAddr==0) {
      identityReady=seqStore.putUShort("src_addr",MY_RESERVED_UNICAST)==sizeof(uint16_t);
    } else if(storedAddr==MY_RESERVED_UNICAST) identityReady=true;
    else Serial.printf("[IDENTITY-ERROR] NVS SRC=%04X Sketch SRC=%04X. TX gesperrt; keine automatische NVS-Loeschung.\n",storedAddr,MY_RESERVED_UNICAST);
  } else Serial.println("[IDENTITY] Keine reservierte SRC konfiguriert. Mesh-TX gesperrt; passiver Scan und 'd' verfuegbar.");
  seqReady=nvsOpen && identityReady && reserveSeqBlock();
  Serial.printf("TX: %s | MY_ADDR=%04X | SEQ_START=%06lX | d=BLE-DIAG, v=VERIFY, 1=120B, 2=1246\n",
    (cryptoReady && seqReady && MY_RESERVED_UNICAST!=0)?"BEREIT":"GESPERRT",
    MY_RESERVED_UNICAST,(unsigned long)nextSeq);
  NimBLEDevice::init("");
  Serial.printf("[BLE] Host synced nach init: %u\n",ble_hs_synced()?1:0);
  NimBLEScan* scan=NimBLEDevice::getScan();
  scan->setScanCallbacks(&scanCallbacks,true);
  scan->setActiveScan(false);
  scan->setInterval(100);
  scan->setWindow(99);
  bool started=scan->start(0,false,true);
  Serial.printf("BLE Scan: %s\n",started?"STARTED":"FAILED");
  lastStatus=millis();
  lastScanCheck=lastStatus;
  bootTime=lastStatus;
}

void loop() {
  while(Serial.available()) {
    char c=(char)Serial.read();
    if(c=='\r')continue;
    if(c=='\n') {if(pcCommandLen){pcCommand[pcCommandLen]=0;handlePcCommand(pcCommand);pcCommandLen=0;}continue;}
    if(pcCommandLen || c=='G' || c=='S' || c=='K' || c=='C' || c=='I' || c=='D' || c=='A') {  // TEST9: 'D' fuer DEVKEY/DISARM
      if(pcCommandLen<sizeof(pcCommand)-1)pcCommand[pcCommandLen++]=c;
      else pcCommandLen=0;
      continue;
    }
    if(c=='d') sendSafeBleDiagnostic();   // TEST9: nur kleines d (grosses D beginnt DEVKEY)
    if(c=='a' || c=='x') Serial.println("[TX] Kein manuelles ARM/DISARM erforderlich");
    if(c=='1' || c=='2') sendPropertyGet(c=='1'?0x120B:0x1246,RTR_ADDR);
    if(c=='v' || c=='V') {
      Serial.printf("[VERIFY] SRC=%04X configured=%u identityNVS=%u seqReady=%u collision=%u seenOwnSrc=%lu relayEcho=%lu crypto=%u hostSync=%u armed=%u\n",
        MY_RESERVED_UNICAST,MY_RESERVED_UNICAST>0?1:0,identityReady?1:0,seqReady?1:0,
        addressCollision?1:0,(unsigned long)observedOwnSrc,(unsigned long)ownRelayEcho,cryptoReady?1:0,
        ble_hs_synced()?1:0,txArmed?1:0);
      Serial.println("[VERIFY] CDB-Reservierung, AppKey-Binding und legitime Provisionierung sind NICHT automatisch verifiziert.");
    }
    if(c=='?') {
      Serial.printf("[TX] SRC=%04X nextSEQ=%06lX TX_OK=%lu TX_FAIL=%lu\n",
        MY_RESERVED_UNICAST,(unsigned long)nextSeq,(unsigned long)txCount,(unsigned long)txFail);
      Serial.printf("[DIAG] d=BLE-Test (ohne Mesh), OK=%lu FAIL=%lu RC(data/addr/start/stop)=%d/%d/%d/%d\n",
        (unsigned long)diagOK,(unsigned long)diagFail,diagDataRC,diagAddrRC,diagStartRC,diagStopRC);
    }
  }
  uint32_t now=millis();
  txArmed = cryptoReady && seqReady && identityReady && !addressCollision && ble_hs_synced();
  if(pendingSet && now-lastGetTime>=GET_TIMEOUT_MS){
    pendingSet=false;
    rxWindow=false; // timeout: naechste Transaktion darf beginnen
    Serial.println("[SET] TIMEOUT: no confirmed AdminStatus");
    Serial.printf("@JH:{\"type\":\"write_result\",\"property_id\":\"%04X\",\"result\":\"timeout\"}\n",lastGetProp);
  }
  if(pendingCfg && now-lastGetTime>=CFG_TIMEOUT_MS){
    pendingCfg=false;rxWindow=false;
    Serial.printf("[CFG-TX] Keine Antwort von %04X innerhalb %lu ms\n",cfgDst,(unsigned long)CFG_TIMEOUT_MS);
    emitCfgResult(cfgDst,"timeout","no_reply");
  }
  for(auto& a:ackJobs){   // TEST9: Segment-Acks fuer an uns gerichtete lange Nachrichten
    if(a.used && (int32_t)(now-a.due)>=0 && !txBusy){
      txBusy=true;sendSegAck(a.dst,a.seqZero,a.mask);txBusy=false;a.used=false;now=millis();
    }
  }
  if(pendingSensor && now-lastGetTime>=SENSOR_TIMEOUT_MS){
    pendingSensor=false;rxWindow=false;
    Serial.printf("[SENSOR-TX] Keine Antwort von %04X innerhalb %lu ms\n",activeGetDst,(unsigned long)SENSOR_TIMEOUT_MS);
    emitSensorResult(sensorCmdDesc?"SDESC":"SGET",activeGetDst,"timeout","no_reply");
  }
  if(pendingGet && now-lastGetTime>=GET_TIMEOUT_MS){
    Serial.printf("[RX-TIMEOUT] Keine passende AdminStatus-Antwort auf %04X an %04X innerhalb %lu ms\n",
      lastGetProp,MY_RESERVED_UNICAST,(unsigned long)GET_TIMEOUT_MS);
    pendingGet=false;
    rxWindow=false; // GET Timeout: Fenster explizit freigeben
  }
  if(rxWindow && !pendingCfg && (int32_t)(now-rxWindowEnd)>=0){
    Serial.printf("[TEST-RESULT] prop=%04X TX=%lu blind=%lu ms RXmesh=%lu RX_RTR=%lu RX_TO_US=%lu MATCH=%s\n",
      lastGetProp,(unsigned long)txCount,(unsigned long)scanBlindMs,
      (unsigned long)rxWindowMesh,(unsigned long)rxWindowRTR,
      (unsigned long)rxWindowToUs,rxMatched?"JA":"NEIN");
    rxWindow=false;
  }
  if(now-lastScanCheck>=3000) {
    lastScanCheck=now;
    NimBLEScan* scan=NimBLEDevice::getScan();
    if(!scan->isScanning()) {
      Serial.println("[SCAN] Scan gestoppt - Neustart");
      bool ok=scan->start(0,false,true);
      if(ok)scanRestarts++;
      Serial.printf("[SCAN] Neustart: %s\n",ok?"OK":"FEHLER");
    }
  }
  if(now-lastStatus>=STATUS_MS) {
    uint32_t elapsed=now-lastStatus;
    float advRate=advCount*1000.0f/elapsed;
    float meshRate=meshCount*1000.0f/elapsed;
    // Heuristic load scale, not physical RF channel utilization.
    uint8_t load=0;
    if(meshRate>=1)load=1;
    if(meshRate>=5)load=2;
    if(meshRate>=15)load=3;
    if(meshRate>=30)load=4;
    if(meshRate>=60)load=5;
    const char* names[]={"Ruhig","Leicht","Mittel","Moderat","Stark","Kritisch"};
    Serial.printf("[3s] ADV/s=%.1f MESH/s=%.1f NID69=%lu Andere=%lu Beacon=%lu Quellen=%lu RSSIavg=%ld min=%d max=%d Last=%u %s NET_OK=%lu APP_OK=%lu DUP=%lu FAIL=%lu NID_FREMD=%lu CHG=%lu VENDOR=%lu LEVEL=%lu TX=%lu TXFAIL=%lu TXCHECK_OK=%lu TXCHECK_FAIL=%lu RX_TO_US=%lu REF_NET_OK=%lu REF_NET_FAIL=%lu REF_APP_OK=%lu REF_APP_FAIL=%lu LEGACY_OK=%lu LEGACY_FAIL=%lu DIAG_OK=%lu DIAG_FAIL=%lu TX_ARM=%u Scan=%s Restarts=%lu ADDR_COLL=%u OWN_ECHO=%lu SAR_OK=%lu SAR_LOST=%lu SAR_MICFAIL=%lu SAR_SKIP=%lu SAR_TX_OK=%lu SAR_TX_FAIL=%lu SEG_ACK_TX=%lu\n",
      advRate,meshRate,(unsigned long)jungNidCount,(unsigned long)otherNidCount,(unsigned long)beaconCount,(unsigned long)seenSources,
      rssiSamples?long(rssiSum/rssiSamples):0L,
      rssiSamples?rssiMin:0,rssiSamples?rssiMax:0,
      load,names[load],(unsigned long)netOK,(unsigned long)appOK,(unsigned long)duplicateCount,(unsigned long)failCount,(unsigned long)nidMismatchCount,
      (unsigned long)trackedChanges,(unsigned long)trackedVendor,(unsigned long)trackedLevels,
      (unsigned long)txCount,(unsigned long)txFail,
      (unsigned long)txSelfTestOK,(unsigned long)txSelfTestFail,(unsigned long)rxToUs,
      (unsigned long)refNetOK,(unsigned long)refNetFail,(unsigned long)refAppOK,(unsigned long)refAppFail,
      (unsigned long)legacyStartOK,(unsigned long)legacyStartFail,(unsigned long)diagOK,(unsigned long)diagFail,txArmed?1:0,
      NimBLEDevice::getScan()->isScanning()?"AN":"AUS",(unsigned long)scanRestarts,addressCollision?1:0,(unsigned long)ownRelayEcho,
      (unsigned long)sarOK,(unsigned long)sarLost,(unsigned long)sarMicFail,(unsigned long)sarSkipped,
      (unsigned long)sarTxOK,(unsigned long)sarTxFail,(unsigned long)segAckTx);
    emitPcStatus(advRate,meshRate,load,rssiSamples?long(rssiSum/rssiSamples):0L,elapsed);
    advCount=meshCount=beaconCount=netOK=appOK=failCount=duplicateCount=nidMismatchCount=0;
    trackedChanges=trackedVendor=trackedLevels=0;
    jungNidCount=otherNidCount=meshDumpCount=0;
    rssiSum=rssiSamples=0;rssiMin=127;rssiMax=-127;
    lastStatus=now;
  }
  delay(10);
}
