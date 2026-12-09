
#include <Arduino.h>
#include <M5Unified.h>
#include <WiFi.h>
#include <HTTPClient.h>
#include <PicoMQTT.h>
#include <Preferences.h>
#include "MqttPacket.h"

// Journal distant (supervision Othman, reseau TAB5 uniquement).
void addEvent(const String& event);
void sendQueuedSupervisionEvent();

#include <mbedtls/version.h>
#include <mbedtls/ssl.h>
#include <mbedtls/entropy.h>
#include <mbedtls/ctr_drbg.h>
#include <mbedtls/x509_crt.h>
#include <mbedtls/pk.h>

// ==========================================================
// TAB5 KERIM - DEFENSE CENTER V2.0
//
// MODE 1 : MQTT OPEN  :1884  - PicoMQTT
// MODE 2 : MQTT AUTH  :1885  - PicoMQTT
// MODE 3 : MQTTS      :8883  - mbedTLS + MQTT 3.1.1 minimal
//
// LABORATOIRE UNIQUEMENT
//
// Mode 3 :
// - TLS serveur avec certificat autosigne
// - Authentification MQTT
// - Publication sur lab/telemetry uniquement
// - QoS 0 et QoS 1
// - Une connexion TLS traitee a la fois
// - Pas de broker multi-abonnes en mode 3
//
// Certificat et cle de test inclus uniquement pour le labo.
// ==========================================================

// ================= WIFI TAB5 =================

#define SDIO2_CLK GPIO_NUM_12
#define SDIO2_CMD GPIO_NUM_13
#define SDIO2_D0  GPIO_NUM_11
#define SDIO2_D1  GPIO_NUM_10
#define SDIO2_D2  GPIO_NUM_9
#define SDIO2_D3  GPIO_NUM_8
#define SDIO2_RST GPIO_NUM_15

const char* AP_SSID = "TAB5";

// Conserver ici le mot de passe Wi-Fi deja configure.
const char* AP_PASSWORD = "REPLACE_WITH_LOCAL_WIFI_PASSWORD";

// Identifiants MQTT du banc.
// Remplacer le mot de passe si necessaire.
const char* MQTT_USER = "test_pub";
const char* MQTT_PASSWORD = "REPLACE_WITH_LOCAL_MQTT_PASSWORD";

const char* TOPIC = "lab/telemetry";

// Adresse du Mac sur le reseau TAB5 : reconfigurer si DHCP change son IP.
const IPAddress SUPERVISION_IP(192, 168, 4, 2);
constexpr uint16_t SUPERVISION_PORT = 8000;
constexpr uint32_t SUPERVISION_RETRY_MS = 3500;
constexpr uint8_t SUPERVISION_QUEUE_CAPACITY = 24;


constexpr uint16_t PORT_OPEN = 1884;
constexpr uint16_t PORT_AUTH = 1885;
constexpr uint16_t PORT_TLS  = 8883;

// ================= CERTIFICAT TLS =================
//
// Certificat autosigne de demonstration.
// IP couverte : 192.168.4.1
// Cle privee publique dans ce sketch : LAB ONLY.
//
// Ne jamais utiliser cette paire en production.
//

static const char TLS_CERT[] = R"PEM(
PASTE_YOUR_OWN_TEST_CERTIFICATE_PEM_HERE
)PEM";

static const char TLS_KEY[] = R"PEM(
PASTE_YOUR_OWN_TEST_PRIVATE_KEY_PEM_HERE
)PEM";

// ================= INTERFACE =================

constexpr uint32_t UI_BG     = 0x081018;
constexpr uint32_t UI_PANEL  = 0x102430;
constexpr uint32_t UI_CYAN   = 0x00CFCF;
constexpr uint32_t UI_WHITE  = 0xFFFFFF;
constexpr uint32_t UI_GREEN  = 0x00C853;
constexpr uint32_t UI_ORANGE = 0xFF9000;
constexpr uint32_t UI_RED    = 0xCC3030;
constexpr uint32_t UI_BLUE   = 0x0066FF;
constexpr uint32_t UI_MUTED  = 0xA5B7C5;

struct TouchButton {
  int x, y, w, h;
  bool active;
};

TouchButton buttonMode[3];

Preferences prefs;

uint8_t currentMode = 1;

bool brokerReady = false;
bool needsRedraw = true;

uint32_t lastRefresh = 0;
uint32_t totalMessages = 0;
uint32_t acceptedLogins = 0;
uint32_t deniedLogins = 0;

String eventLines[6];
uint8_t eventCount = 0;

// File d'attente de petits evenements : les callbacks MQTT/TLS ne font pas de HTTP.
struct SupervisionEvent {
  String name;
  uint8_t mode;
};
SupervisionEvent supervisionQueue[SUPERVISION_QUEUE_CAPACITY];
uint8_t supervisionHead = 0;
uint8_t supervisionCount = 0;
uint32_t supervisionLastAttempt = 0;
uint32_t supervisionDrops = 0;


// ================= SERVEURS =================

WiFiServer openSocket(PORT_OPEN);
WiFiServer authSocket(PORT_AUTH);
WiFiServer tlsSocket(PORT_TLS);

PicoMQTT::Server openBroker(openSocket);

// ================= AUTH MQTT =================

bool credentialsValid(
    const char* username,
    const char* password
) {
  if (!username || !password) return false;

  return strcmp(username, MQTT_USER) == 0 &&
         strcmp(password, MQTT_PASSWORD) == 0;
}

class AuthBroker : public PicoMQTT::Server {
 public:
  explicit AuthBroker(WiFiServer& socket)
    : PicoMQTT::Server(socket) {}

 protected:
  PicoMQTT::ConnectReturnCode auth(
      const char* clientId,
      const char* username,
      const char* password
  ) override {

    (void)clientId;

    if (!username || !password ||
        !username[0] || !password[0]) {

      deniedLogins++;
      addEvent("AUTH: REJECT missing credentials");

      return PicoMQTT::CRC_NOT_AUTHORIZED;
    }

    if (credentialsValid(username, password)) {

      acceptedLogins++;
      addEvent("AUTH: ACCEPT valid credentials");

      return PicoMQTT::CRC_ACCEPTED;
    }

    deniedLogins++;
    addEvent("AUTH: REJECT invalid credentials");

    return PicoMQTT::CRC_BAD_USERNAME_OR_PASSWORD;
  }
};

AuthBroker authBroker(authSocket);

// ================= TLS MBEDTLS =================

mbedtls_entropy_context tlsEntropy;
mbedtls_ctr_drbg_context tlsRng;
mbedtls_x509_crt tlsCertificate;
mbedtls_pk_context tlsPrivateKey;
mbedtls_ssl_config tlsConfig;

bool tlsReady = false;

constexpr uint32_t TLS_TIMEOUT_MS = 7000;
constexpr size_t MQTT_MAX_PACKET = 1024;

// ================= EVENEMENTS =================

// Messages strictement factuels ; aucun secret ou payload brut transmis au serveur.
String classifySupervisionEvent(const String& event) {
  if (event.startsWith("RX ")) {
    // La valeur injectee est repertoriee sans transmettre tout le payload.
    if (event.indexOf("\"temperature_c\":99") >= 0) return "MQTT_MESSAGE_RX_99C";
    if (event.indexOf("\"temperature_c\":25") >= 0) return "MQTT_MESSAGE_RX_25C";
    return "MQTT_MESSAGE_RECEIVED";
  }
  if (event.startsWith("AUTH: ACCEPT")) return "MQTT_AUTH_ACCEPT";
  if (event.startsWith("AUTH: REJECT")) return "MQTT_AUTH_REJECT";
  if (event.startsWith("MQTTS AUTH: ACCEPT")) return "MQTTS_AUTH_ACCEPT";
  if (event.startsWith("MQTTS AUTH: REJECT")) return "MQTTS_AUTH_REJECT";
  if (event.startsWith("TLS: incoming")) return "TLS_CLIENT_INCOMING";
  if (event.startsWith("TLS: handshake failed") || event.startsWith("TLS: handshake timeout"))
    return "TLS_HANDSHAKE_FAILED";
  if (event.startsWith("TLS: handshake successful")) return "TLS_HANDSHAKE_SUCCESS";
  if (event.startsWith("TLS: negotiated TLSv1.2")) return "TLS_VERSION_1_2";
  if (event.startsWith("TLS: negotiated TLSv1.3")) return "TLS_VERSION_1_3";
  if (event.startsWith("MQTTS ACL: DENY")) return "MQTTS_TOPIC_DENIED";
  if (event.startsWith("MQTT OPEN ready")) return "MQTT_OPEN_READY";
  if (event.startsWith("MQTT AUTH ready")) return "MQTT_AUTH_READY";
  if (event.startsWith("MQTTS TLS server ready")) return "MQTTS_SERVER_READY";
  return "";
}

void queueSupervisionEvent(const String& name) {
  if (name.length() == 0) return;
  if (supervisionCount >= SUPERVISION_QUEUE_CAPACITY) {
    // Jamais de blocage des tests : on conserve les evenements les plus recents.
    supervisionHead = (supervisionHead + 1) % SUPERVISION_QUEUE_CAPACITY;
    supervisionCount--;
    supervisionDrops++;
  }
  uint8_t tail = (supervisionHead + supervisionCount) % SUPERVISION_QUEUE_CAPACITY;
  supervisionQueue[tail].name = name;
  supervisionQueue[tail].mode = currentMode;
  supervisionCount++;
}

// Appeler UNIQUEMENT depuis loop(), hors callbacks PicoMQTT et hors session TLS.
void sendQueuedSupervisionEvent() {
  if (supervisionCount == 0 || !brokerReady) return;
  if (WiFi.softAPgetStationNum() == 0) return;
  if (millis() - supervisionLastAttempt < SUPERVISION_RETRY_MS) return;
  supervisionLastAttempt = millis();

  const SupervisionEvent& evt = supervisionQueue[supervisionHead];
  WiFiClient client;
  HTTPClient http;
  http.setConnectTimeout(350);
  http.setTimeout(800);
  const String url = String("http://") + SUPERVISION_IP.toString() +
                     ":" + String(SUPERVISION_PORT) + "/events";
  if (!http.begin(client, url)) {
    Serial.println("SUPERVISION KERIM: HTTP init failed");
    return;
  }
  http.addHeader("Content-Type", "application/json");
  const String json = String("{\"device\":\"TAB5_KERIM\",\"mode\":") +
     String(evt.mode) + ",\"scenario\":\"SERVER\",\"event\":\"" +
     evt.name + "\",\"verdict\":\"OBSERVED\"}";
  const int code = http.POST(json);
  http.end();
  Serial.println("SUPERVISION KERIM: HTTP " + String(code) + " | " + evt.name);
  if (code == 201) {
    supervisionQueue[supervisionHead].name = "";
    supervisionHead = (supervisionHead + 1) % SUPERVISION_QUEUE_CAPACITY;
    supervisionCount--;
  }
}

void addEvent(const String& event) {

  String entry = String(millis()) + " ms | " + event;

  Serial.println(entry);

  queueSupervisionEvent(classifySupervisionEvent(event));

  for (int i = 5; i > 0; --i) {
    eventLines[i] = eventLines[i - 1];
  }

  eventLines[0] = entry;

  if (eventCount < 6) eventCount++;

  needsRedraw = true;
}

String trimText(const String& input, size_t maxChars) {

  if (input.length() <= maxChars) return input;

  if (maxChars <= 3) return input.substring(0, maxChars);

  return input.substring(0, maxChars - 3) + "...";
}

void onMessage(
    const char* topic,
    const char* payload
) {

  totalMessages++;

  String msg = String(topic) + " = " + String(payload);

  addEvent("RX " + trimText(msg, 95));
}

// ================= DESSIN =================

void label(
    const String& s,
    int x,
    int y,
    uint32_t color,
    int size = 2
) {

  M5.Display.setTextDatum(top_left);
  M5.Display.setTextColor(color);
  M5.Display.setTextSize(size);
  M5.Display.drawString(s, x, y);
}

void button(
    TouchButton& b,
    int x, int y, int w, int h,
    const String& title,
    uint32_t color,
    bool enabled = true
) {

  b = {x, y, w, h, enabled};

  M5.Display.fillRoundRect(
      x, y, w, h, 12,
      enabled ? color : UI_PANEL
  );

  M5.Display.drawRoundRect(
      x, y, w, h, 12,
      enabled ? UI_WHITE : UI_MUTED
  );

  M5.Display.setTextDatum(middle_center);

  M5.Display.setTextColor(
      enabled ? UI_WHITE : UI_MUTED
  );

  M5.Display.setTextSize(2);

  M5.Display.drawString(
      title,
      x + w / 2,
      y + h / 2
  );
}

bool touched(
    const TouchButton& b,
    int x,
    int y
) {

  return b.active &&
         x >= b.x &&
         x < b.x + b.w &&
         y >= b.y &&
         y < b.y + b.h;
}

void drawScreen() {

  const int w = M5.Display.width();
  const int h = M5.Display.height();

  M5.Display.fillScreen(UI_BG);

  M5.Display.fillRect(0, 0, w, 80, UI_PANEL);

  label(
      "TAB5 KERIM - DEFENSE CENTER",
      28, 22, UI_WHITE, 3
  );

  label(
      "Wi-Fi " + String(AP_SSID) +
      " | IP " + WiFi.softAPIP().toString() +
      " | clients " + String(WiFi.softAPgetStationNum()),
      32, 99, UI_CYAN, 2
  );

  label(
      "Choose security mode (device restarts to switch)",
      32, 138, UI_MUTED, 1
  );

  const int gap = 14;
  const int cardW = (w - 64 - 2 * gap) / 3;
  const int top = 170;

  button(
      buttonMode[0],
      32, top, cardW, 105,
      "1. MQTT OPEN :1884",
      currentMode == 1 ? UI_GREEN : UI_BLUE
  );

  button(
      buttonMode[1],
      32 + cardW + gap,
      top, cardW, 105,
      "2. MQTT AUTH :1885",
      currentMode == 2 ? UI_GREEN : UI_BLUE
  );

  button(
      buttonMode[2],
      32 + 2 * (cardW + gap),
      top, cardW, 105,
      "3. MQTTS :8883",
      currentMode == 3 ? UI_GREEN : UI_BLUE
  );

  M5.Display.fillRoundRect(
      32, 292, w - 64, 106, 12, UI_PANEL
  );

  if (currentMode == 1) {

    label(
        "ACTIVE: MQTT OPEN - no credentials, no TLS",
        50, 312, UI_GREEN, 2
    );

    label(
        "Broker: 192.168.4.1:1884 | Topic: lab/telemetry",
        50, 360, UI_WHITE, 1
    );

  } else if (currentMode == 2) {

    label(
        "ACTIVE: MQTT AUTH - username/password, NO TLS",
        50, 312, UI_GREEN, 2
    );

    label(
        "Broker: 192.168.4.1:1885 | ACL: NOT IMPLEMENTED",
        50, 360, UI_ORANGE, 1
    );

  } else {

    label(
        "ACTIVE: MQTTS - TLS + MQTT AUTH",
        50, 312,
        tlsReady ? UI_GREEN : UI_RED,
        2
    );

    label(
        "Broker: 192.168.4.1:8883 | PUB: lab/telemetry",
        50, 360, UI_WHITE, 1
    );
  }

  label(
      "Broker: " +
      String(brokerReady ? "RUNNING" : "NOT RUNNING") +
      " | RX: " + String(totalMessages) +
      " | AUTH accept/reject: " +
      String(acceptedLogins) + "/" +
      String(deniedLogins),
      35, 416, UI_CYAN, 1
  );

  label("RECENT EVENTS", 35, 454, UI_WHITE, 2);

  M5.Display.fillRoundRect(
      32, 486, w - 64, 145, 12, UI_PANEL
  );

  for (int i = 0; i < eventCount; i++) {

    label(
        trimText(eventLines[i], 145),
        45, 494 + i * 22,
        UI_MUTED, 1
    );
  }

  label(
      "LAB ONLY | TLS test certificate | MQTT 3.1.1",
      35, h - 48, UI_ORANGE, 1
  );

  needsRedraw = false;
}

// ================= CONFIGURATION TLS =================

bool initializeTLS() {

  mbedtls_entropy_init(&tlsEntropy);
  mbedtls_ctr_drbg_init(&tlsRng);
  mbedtls_x509_crt_init(&tlsCertificate);
  mbedtls_pk_init(&tlsPrivateKey);
  mbedtls_ssl_config_init(&tlsConfig);

  const char* personalization = "tab5-mqtts-lab";

  int ret = mbedtls_ctr_drbg_seed(
      &tlsRng,
      mbedtls_entropy_func,
      &tlsEntropy,
      reinterpret_cast<const unsigned char*>(personalization),
      strlen(personalization)
  );

  if (ret != 0) {
    addEvent("TLS ERROR: random generator");
    return false;
  }

  ret = mbedtls_x509_crt_parse(
      &tlsCertificate,
      reinterpret_cast<const unsigned char*>(TLS_CERT),
      strlen(TLS_CERT) + 1
  );

  if (ret != 0) {
    addEvent("TLS ERROR: certificate parse " + String(ret));
    return false;
  }

#if MBEDTLS_VERSION_MAJOR >= 3

  ret = mbedtls_pk_parse_key(
      &tlsPrivateKey,
      reinterpret_cast<const unsigned char*>(TLS_KEY),
      strlen(TLS_KEY) + 1,
      nullptr, 0,
      mbedtls_ctr_drbg_random,
      &tlsRng
  );

#else

  ret = mbedtls_pk_parse_key(
      &tlsPrivateKey,
      reinterpret_cast<const unsigned char*>(TLS_KEY),
      strlen(TLS_KEY) + 1,
      nullptr, 0
  );

#endif

  if (ret != 0) {
    addEvent("TLS ERROR: private key parse " + String(ret));
    return false;
  }

  ret = mbedtls_ssl_config_defaults(
      &tlsConfig,
      MBEDTLS_SSL_IS_SERVER,
      MBEDTLS_SSL_TRANSPORT_STREAM,
      MBEDTLS_SSL_PRESET_DEFAULT
  );

  if (ret != 0) {
    addEvent("TLS ERROR: config " + String(ret));
    return false;
  }

  mbedtls_ssl_conf_rng(
      &tlsConfig,
      mbedtls_ctr_drbg_random,
      &tlsRng
  );

  // Authentification par identifiants MQTT.
  // Aucun certificat client obligatoire.
  mbedtls_ssl_conf_authmode(
      &tlsConfig,
      MBEDTLS_SSL_VERIFY_NONE
  );

  ret = mbedtls_ssl_conf_own_cert(
      &tlsConfig,
      &tlsCertificate,
      &tlsPrivateKey
  );

  if (ret != 0) {
    addEvent("TLS ERROR: certificate/key mismatch");
    return false;
  }

  tlsSocket.begin();

  tlsReady = true;

  addEvent("MQTTS TLS server ready :8883");

  return true;
}

// ================= TRANSPORT TLS =================

int tlsSend(
    void* ctx,
    const unsigned char* buffer,
    size_t length
) {

  WiFiClient* client = static_cast<WiFiClient*>(ctx);

  if (!client->connected()) return -1;

  size_t written = client->write(buffer, length);

  if (written == 0) {
    return MBEDTLS_ERR_SSL_WANT_WRITE;
  }

  return static_cast<int>(written);
}

int tlsReceive(
    void* ctx,
    unsigned char* buffer,
    size_t length
) {

  WiFiClient* client = static_cast<WiFiClient*>(ctx);

  int availableBytes = client->available();

  if (availableBytes <= 0) {

    if (!client->connected()) return 0;

    return MBEDTLS_ERR_SSL_WANT_READ;
  }

  int count = client->read(
      buffer,
      min(length, static_cast<size_t>(availableBytes))
  );

  if (count < 0) {
    return MBEDTLS_ERR_SSL_WANT_READ;
  }

  return count;
}

bool tlsWriteAll(
    mbedtls_ssl_context& ssl,
    const uint8_t* data,
    size_t length
) {

  size_t sent = 0;
  uint32_t started = millis();

  while (sent < length) {

    if (millis() - started > TLS_TIMEOUT_MS) {
      return false;
    }

    int ret = mbedtls_ssl_write(
        &ssl,
        data + sent,
        length - sent
    );

    if (ret > 0) {
      sent += ret;
      continue;
    }

    if (ret == MBEDTLS_ERR_SSL_WANT_READ ||
        ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
      delay(2);
      continue;
    }

    return false;
  }

  return true;
}

bool tlsReadExact(
    mbedtls_ssl_context& ssl,
    uint8_t* data,
    size_t length,
    uint32_t timeoutMs = 3000
) {

  size_t received = 0;
  uint32_t started = millis();

  while (received < length) {

    if (millis() - started > timeoutMs) {
      return false;
    }

    int ret = mbedtls_ssl_read(
        &ssl,
        data + received,
        length - received
    );

    if (ret > 0) {
      received += ret;
      continue;
    }

    if (ret == MBEDTLS_ERR_SSL_WANT_READ ||
        ret == MBEDTLS_ERR_SSL_WANT_WRITE) {
      delay(2);
      continue;
    }

    return false;
  }

  return true;
}

// ================= MQTT 3.1.1 =================
// Declaration anticipee pour les prototypes Arduino

bool readMqttPacket(
    mbedtls_ssl_context& ssl,
    MqttPacket& packet
) {

  if (!tlsReadExact(ssl, &packet.header, 1)) {
    return false;
  }

  uint32_t multiplier = 1;
  packet.length = 0;

  for (int i = 0; i < 4; i++) {

    uint8_t digit;

    if (!tlsReadExact(ssl, &digit, 1)) {
      return false;
    }

    packet.length += (digit & 127) * multiplier;

    if ((digit & 128) == 0) break;

    if (i == 3) return false;

    multiplier *= 128;
  }

  if (packet.length > MQTT_MAX_PACKET) {
    addEvent("MQTT: packet too large");
    return false;
  }

  if (packet.length == 0) return true;

  return tlsReadExact(
      ssl,
      packet.data,
      packet.length
  );
}

bool readMqttString(
    const uint8_t* data,
    size_t length,
    size_t& pos,
    String& output
) {

  if (pos + 2 > length) return false;

  uint16_t n =
      (uint16_t(data[pos]) << 8) |
      data[pos + 1];

  pos += 2;

  if (pos + n > length) return false;

  output = "";

  for (uint16_t i = 0; i < n; i++) {
    output += char(data[pos + i]);
  }

  pos += n;

  return true;
}

bool sendConnack(
    mbedtls_ssl_context& ssl,
    uint8_t returnCode
) {

  const uint8_t response[] = {
    0x20, 0x02, 0x00, returnCode
  };

  return tlsWriteAll(
      ssl, response, sizeof(response)
  );
}

bool authenticateMqtt(
    mbedtls_ssl_context& ssl,
    const MqttPacket& packet
) {

  // MQTT CONNECT est de type 1, flags a zero.
  if (packet.header != 0x10) {
    addEvent("MQTTS: invalid CONNECT");
    return false;
  }

  const uint8_t* d = packet.data;
  size_t n = packet.length;

  // CONNECT MQTT 3.1.1
  // 00 04 'M' 'Q' 'T' 'T' 04 FLAGS KEEPALIVE...

  if (n < 10 ||
      d[0] != 0 ||
      d[1] != 4 ||
      memcmp(d + 2, "MQTT", 4) != 0 ||
      d[6] != 4) {

    sendConnack(ssl, 1);
    addEvent("MQTTS: unsupported MQTT protocol");

    return false;
  }

  uint8_t flags = d[7];

  if ((flags & 0x01) ||
      (!(flags & 0x80) && (flags & 0x40))) {
    addEvent("MQTTS: invalid CONNECT flags");
    return false;
  }

  size_t pos = 10;

  String clientId;
  String username;
  String password;

  if (!readMqttString(d, n, pos, clientId)) {
    return false;
  }

  // Ignorer les champs Will si presents.
  if (flags & 0x04) {

    String willTopic;
    String willPayload;

    if (!readMqttString(d, n, pos, willTopic) ||
        !readMqttString(d, n, pos, willPayload)) {
      return false;
    }
  }

  if (flags & 0x80) {
    if (!readMqttString(d, n, pos, username)) {
      return false;
    }
  }

  if (flags & 0x40) {
    if (!readMqttString(d, n, pos, password)) {
      return false;
    }
  }

  if (!(flags & 0x80) ||
      !(flags & 0x40)) {

    deniedLogins++;

    sendConnack(ssl, 5);

    addEvent("MQTTS AUTH: REJECT missing credentials");

    return false;
  }

  if (!credentialsValid(
      username.c_str(),
      password.c_str()
  )) {

    deniedLogins++;

    sendConnack(ssl, 4);

    addEvent("MQTTS AUTH: REJECT invalid credentials");

    return false;
  }

  acceptedLogins++;

  sendConnack(ssl, 0);

  addEvent("MQTTS AUTH: ACCEPT valid credentials");

  return true;
}

bool handlePublish(
    mbedtls_ssl_context& ssl,
    const MqttPacket& packet
) {

  uint8_t qos = (packet.header >> 1) & 0x03;

  if (qos == 3) return false;

  size_t pos = 0;
  String topic;

  if (!readMqttString(
      packet.data,
      packet.length,
      pos,
      topic
  )) {
    return false;
  }

  uint16_t packetId = 0;

  if (qos > 0) {

    if (pos + 2 > packet.length) return false;

    packetId =
        (uint16_t(packet.data[pos]) << 8) |
        packet.data[pos + 1];

    pos += 2;
  }

  // Restriction du topic autorise.
  if (topic != TOPIC) {

    addEvent("MQTTS ACL: DENY " + trimText(topic, 40));

    return false;
  }

  String payload = "";

  for (size_t i = pos; i < packet.length; i++) {
    payload += char(packet.data[i]);
  }

  onMessage(topic.c_str(), payload.c_str());

  if (qos == 1) {

    uint8_t puback[] = {
      0x40, 0x02,
      uint8_t(packetId >> 8),
      uint8_t(packetId & 0xFF)
    };

    return tlsWriteAll(
        ssl, puback, sizeof(puback)
    );
  }

  // QoS 2 non implemente.
  return qos == 0;
}

void handleMqttSession(
    mbedtls_ssl_context& ssl
) {

  MqttPacket packet;

  if (!readMqttPacket(ssl, packet)) {
    return;
  }

  if (!authenticateMqtt(ssl, packet)) {
    return;
  }

  uint32_t lastActivity = millis();

  while (millis() - lastActivity < 12000) {

    MqttPacket next;

    if (!readMqttPacket(ssl, next)) {
      break;
    }

    lastActivity = millis();

    uint8_t type = next.header >> 4;

    switch (type) {

      case 3: // PUBLISH

        if (!handlePublish(ssl, next)) {
          return;
        }

        break;

      case 12: { // PINGREQ

        uint8_t resp[] = {0xD0, 0x00};

        if (!tlsWriteAll(ssl, resp, sizeof(resp))) {
          return;
        }

        break;
      }

      case 14: // DISCONNECT
        return;

      case 8: { // SUBSCRIBE non supporte

        if (next.length < 2) return;

        uint8_t response[] = {
          0x90, 0x03,
          next.data[0],
          next.data[1],
          0x80
        };

        tlsWriteAll(
            ssl, response, sizeof(response)
        );

        break;
      }

      default:
        addEvent("MQTTS: unsupported packet " + String(type));
        return;
    }
  }
}

// ================= SESSION TLS =================

void handleTlsClient(WiFiClient& client) {

  mbedtls_ssl_context ssl;
  mbedtls_ssl_init(&ssl);

  int ret = mbedtls_ssl_setup(
      &ssl,
      &tlsConfig
  );

  if (ret != 0) {

    addEvent("TLS: setup failed " + String(ret));

    client.stop();
    mbedtls_ssl_free(&ssl);

    return;
  }

  mbedtls_ssl_set_bio(
      &ssl,
      &client,
      tlsSend,
      tlsReceive,
      nullptr
  );

  uint32_t started = millis();

  while (true) {

    ret = mbedtls_ssl_handshake(&ssl);

    if (ret == 0) {
      break;
    }

    if (ret != MBEDTLS_ERR_SSL_WANT_READ &&
        ret != MBEDTLS_ERR_SSL_WANT_WRITE) {

      addEvent("TLS: handshake failed " + String(ret));

      client.stop();
      mbedtls_ssl_free(&ssl);

      return;
    }

    if (millis() - started > TLS_TIMEOUT_MS) {

      addEvent("TLS: handshake timeout");

      client.stop();
      mbedtls_ssl_free(&ssl);

      return;
    }

    delay(2);
  }

  addEvent("TLS: handshake successful");

  const char* version = mbedtls_ssl_get_version(&ssl);

  if (version) {
    addEvent("TLS: negotiated " + String(version));
  }

  handleMqttSession(ssl);

  // Nettoyage.
  // Fermer sans attendre indefiniment le close_notify pair.
  mbedtls_ssl_close_notify(&ssl);

  client.stop();

  mbedtls_ssl_free(&ssl);
}

// ================= SELECTION MODE =================

void selectMode(uint8_t mode) {

  if (mode < 1 || mode > 3) return;

  if (mode == currentMode) return;

  prefs.putUChar("mode", mode);

  addEvent(
      "Changing mode to " +
      String(mode) +
      " - reboot"
  );

  M5.Display.fillScreen(UI_BG);

  label(
      "SWITCHING MODE...",
      85, 235, UI_CYAN, 3
  );

  delay(750);

  ESP.restart();
}

// ================= SETUP =================

void setup() {

  Serial.begin(115200);

  M5.begin(M5.config());

  M5.Display.setRotation(1);

  WiFi.setPins(
      SDIO2_CLK,
      SDIO2_CMD,
      SDIO2_D0,
      SDIO2_D1,
      SDIO2_D2,
      SDIO2_D3,
      SDIO2_RST
  );

  WiFi.mode(WIFI_AP);

  WiFi.softAPConfig(
      IPAddress(192,168,4,1),
      IPAddress(192,168,4,1),
      IPAddress(255,255,255,0)
  );

  bool apOk = WiFi.softAP(
      AP_SSID,
      AP_PASSWORD
  );

  prefs.begin("kerim-defense", false);

  currentMode = prefs.getUChar("mode", 1);

  if (currentMode < 1 || currentMode > 3) {
    currentMode = 1;
  }

  Serial.println();
  Serial.println("========== TAB5 DEFENSE V2.0 ==========");
  Serial.println("SSID: " + String(AP_SSID));
  Serial.println("IP: " + WiFi.softAPIP().toString());
  Serial.println("Mode: " + String(currentMode));

  if (!apOk) {

    addEvent("ERROR: Wi-Fi AP failed");

    drawScreen();

    return;
  }

  if (currentMode == 1) {

    openBroker.subscribe(
        TOPIC,
        onMessage
    );

    openBroker.begin();

    brokerReady = true;

    addEvent("MQTT OPEN ready :1884");

  } else if (currentMode == 2) {

    authBroker.subscribe(
        TOPIC,
        onMessage
    );

    authBroker.begin();

    brokerReady = true;

    addEvent("MQTT AUTH ready :1885");

  } else {

    brokerReady = initializeTLS();

    if (!brokerReady) {
      addEvent("MQTTS FAILED: TLS initialization error");
    }
  }

  drawScreen();
}

// ================= LOOP =================

void loop() {

  M5.update();

  if (brokerReady) {

    if (currentMode == 1) {
      openBroker.loop();
    }

    if (currentMode == 2) {
      authBroker.loop();
    }

    if (currentMode == 3 && tlsReady) {

      WiFiClient client = tlsSocket.available();

      if (client) {

        addEvent("TLS: incoming client");

        handleTlsClient(client);

        needsRedraw = true;
      }
    }
  }

  // Un petit envoi au plus par cycle de retry, hors traitements MQTT/TLS.
  sendQueuedSupervisionEvent();

  auto touch = M5.Touch.getDetail();

  if (touch.wasPressed()) {

    if (touched(
        buttonMode[0],
        touch.x, touch.y
    )) {
      selectMode(1);
    }

    else if (touched(
        buttonMode[1],
        touch.x, touch.y
    )) {
      selectMode(2);
    }

    else if (touched(
        buttonMode[2],
        touch.x, touch.y
    )) {
      selectMode(3);
    }
  }

  if (millis() - lastRefresh > 1800) {

    lastRefresh = millis();

    needsRedraw = true;
  }

  if (needsRedraw) {
    drawScreen();
  }

  delay(8);
}
