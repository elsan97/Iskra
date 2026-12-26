// Iskra: encrypted ESP-NOW flood mesh for ESP32-2432S028R (CYD)
#include <WiFi.h>
#include <esp_wifi.h>
#include <esp_now.h>
#include <TFT_eSPI.h>
#include <XPT2046_Touchscreen.h>
#include <mbedtls/gcm.h>
#include <mbedtls/pkcs5.h>

const uint8_t CHANNEL = 1, MAX_TTL = 5, MAXTEXT = 32, LINES = 7, SEEN = 128;
const uint8_t BCAST[6] = {255, 255, 255, 255, 255, 255};
const char *KEYS[4] = {"1234567890", "qwertyuiop", "asdfghjkl?", "zxcvbnm .!"};

struct __attribute__((packed)) Plain { uint8_t type; uint16_t from; uint32_t ref; char text[MAXTEXT + 1]; };
struct __attribute__((packed)) Packet { uint8_t magic, ttl, nonce[12], tag[16], body[sizeof(Plain)]; };
struct Line { String text; uint32_t id; uint8_t acks; bool mine; };

TFT_eSPI tft;
SPIClass touchSpi(VSPI);
XPT2046_Touchscreen ts(33, 36);
mbedtls_gcm_context gcm;
QueueHandle_t rx;
Line lines[LINES];
uint8_t seen[SEEN][12], seenPos = 0;
String input;
uint16_t myId;
bool ready = false, wasDown = false;

void onRecv(const uint8_t *mac, const uint8_t *data, int len) {
  if (len == sizeof(Packet)) xQueueSend(rx, data, 0);
}

bool isSeen(const uint8_t *n) {
  for (auto &s : seen) if (!memcmp(s, n, 12)) return true;
  return false;
}
void markSeen(const uint8_t *n) { memcpy(seen[seenPos], n, 12); seenPos = (seenPos + 1) % SEEN; }

void drawLog() {
  tft.fillRect(0, 0, 320, 116, TFT_BLACK);
  for (int i = 0; i < LINES; i++) {
    tft.setTextColor(lines[i].mine ? TFT_GREEN : TFT_WHITE);
    String s = lines[i].text;
    if (lines[i].mine && lines[i].acks) s += "  +" + String(lines[i].acks);
    tft.drawString(s, 2, i * 16, 2);
  }
}
void addLine(const String &t, uint32_t id, bool mine) {
  for (int i = 0; i < LINES - 1; i++) lines[i] = lines[i + 1];
  lines[LINES - 1] = {t, id, 0, mine};
  drawLog();
}
void drawInput() {
  tft.fillRect(0, 118, 320, 20, TFT_NAVY);
  tft.setTextColor(TFT_YELLOW);
  String shown = input;
  if (!ready) for (auto &c : shown) c = '*';
  tft.drawString((ready ? "> " : "password (8+): ") + shown, 4, 120, 2);
}
void key(int x, int y, int w, const String &label) {
  tft.drawRect(x, y, w, 20, TFT_DARKGREY);
  tft.setTextColor(TFT_WHITE);
  tft.drawCentreString(label, x + w / 2, y + 2, 2);
}
void drawKeys() {
  for (int r = 0; r < 4; r++)
    for (int c = 0; c < 10; c++) key(c * 32, 140 + r * 20, 32, String(KEYS[r][c]));
  key(0, 220, 64, "DEL"); key(64, 220, 64, "OK"); key(128, 220, 64, "SOS"); key(192, 220, 128, "SEND");
}

void setKey(const String &pass) {
  uint8_t k[32];
  mbedtls_md_context_t md;
  mbedtls_md_init(&md);
  mbedtls_md_setup(&md, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
  mbedtls_pkcs5_pbkdf2_hmac(&md, (const uint8_t *)pass.c_str(), pass.length(),
                            (const uint8_t *)"iskra-v1", 8, 20000, 32, k);
  mbedtls_md_free(&md);
  mbedtls_gcm_setkey(&gcm, MBEDTLS_CIPHER_ID_AES, k, 256);
  memset(k, 0, sizeof(k));
}

void radioSend(const Packet &k) { esp_now_send(BCAST, (const uint8_t *)&k, sizeof(k)); }

// type 1 = message, type 2 = delivery receipt
uint32_t transmit(uint8_t type, const String &text, uint32_t ref) {
  Plain p = {};
  p.type = type; p.from = myId; p.ref = ref;
  strncpy(p.text, text.c_str(), MAXTEXT);
  Packet k = {};
  k.magic = 'I'; k.ttl = MAX_TTL;
  esp_fill_random(k.nonce, 12);
  mbedtls_gcm_crypt_and_tag(&gcm, MBEDTLS_GCM_ENCRYPT, sizeof(Plain), k.nonce, 12,
                            &k.magic, 1, (const uint8_t *)&p, k.body, 16, k.tag);
  markSeen(k.nonce);
  radioSend(k);
  uint32_t id;
  memcpy(&id, k.nonce, 4);
  return id;
}

void handle(Packet &k) {
  if (k.magic != 'I' || isSeen(k.nonce)) return;
  Plain p;
  // wrong password or tampered data: drop, never relay
  if (mbedtls_gcm_auth_decrypt(&gcm, sizeof(Plain), k.nonce, 12, &k.magic, 1,
                               k.tag, 16, k.body, (uint8_t *)&p)) return;
  markSeen(k.nonce);
  p.text[MAXTEXT] = 0;
  if (k.ttl > 1) {
    k.ttl = min(k.ttl, MAX_TTL) - 1;
    delay(random(3, 25));
    radioSend(k);
  }
  uint32_t id;
  memcpy(&id, k.nonce, 4);
  if (p.type == 1) {
    addLine(String(p.from, HEX) + ": " + p.text, id, false);
    delay(random(10, 80));
    transmit(2, "", id);
  } else if (p.type == 2) {
    for (auto &l : lines)
      if (l.mine && l.id == p.ref) { l.acks++; drawLog(); }
  }
}

void sendMsg(const String &t) {
  if (!ready || !t.length()) return;
  uint32_t id = transmit(1, t, 0);
  addLine("me: " + t, id, true);
}

void tap(int x, int y) {
  if (y < 140) return;
  int r = (y - 140) / 20;
  if (r < 4) { if (input.length() < MAXTEXT) input += KEYS[r][x / 32]; }
  else if (x < 64) { if (input.length()) input.remove(input.length() - 1); }
  else if (x < 128) sendMsg("OK");
  else if (x < 192) sendMsg("SOS");
  else if (ready) { sendMsg(input); input = ""; }
  else if (input.length() >= 8) {
    setKey(input);
    input = "";
    ready = true;
    addLine("ready, my id: " + String(myId, HEX), 0, false);
  }
  drawInput();
}

void setup() {
  tft.init();
  tft.setRotation(1);
  tft.fillScreen(TFT_BLACK);
  touchSpi.begin(25, 39, 32, 33);
  ts.begin(touchSpi);
  ts.setRotation(1);

  WiFi.mode(WIFI_STA);
  esp_wifi_set_protocol(WIFI_IF_STA, WIFI_PROTOCOL_LR);  // long range mode
  esp_wifi_set_channel(CHANNEL, WIFI_SECOND_CHAN_NONE);
  rx = xQueueCreate(16, sizeof(Packet));
  mbedtls_gcm_init(&gcm);
  esp_now_init();
  esp_wifi_config_espnow_rate(WIFI_IF_STA, WIFI_PHY_RATE_LORA_250K);
  esp_now_register_recv_cb(onRecv);
  esp_now_peer_info_t peer = {};
  memcpy(peer.peer_addr, BCAST, 6);
  peer.channel = CHANNEL;
  esp_now_add_peer(&peer);

  uint8_t mac[6];
  WiFi.macAddress(mac);
  myId = (mac[4] << 8) | mac[5];
  drawKeys();
  drawInput();
}

void loop() {
  Packet k;
  while (xQueueReceive(rx, &k, 0)) if (ready) handle(k);
  bool down = ts.touched();
  if (down && !wasDown) {
    TS_Point p = ts.getPoint();
    tap(constrain(map(p.x, 200, 3700, 0, 319), 0, 319),
        constrain(map(p.y, 240, 3800, 0, 239), 0, 239));
  }
  wasDown = down;
  delay(10);
}
