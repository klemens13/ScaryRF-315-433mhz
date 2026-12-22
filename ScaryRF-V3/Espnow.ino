#include "scrbtm.h"
#include <esp_now.h>
#include <WiFi.h>
#include <NimBLEDevice.h>

// ====================================================================
//  ESP-NOW remote control
//  Permite que dois ScaryRF conversem sem WiFi/roteador: um atua como
//  CONTROLLER (envia comandos) e o outro como TARGET (executa).
//
//  Comandos suportados (payload = 1 byte):
//    0x01 Deauth ALL      - inicia o deauther contra todas as redes
//    0x02 BLE Spam        - inicia o BLE spam no modo configurado
//    0x03 RAW capture     - captura + replay RAW na frequencia atual
//    0x04 Replay last     - retransmite o ultimo sinal decodificado
//    0x05 Set frequency   - sintoniza o alvo (byte extra = indice da lista)
//    0x06 Test All (.sub) - reproduz todos os .sub da pasta /Subghz
//    0xFF Ping            - apenas acorda/toca o alvo (teste de alcance)
// ====================================================================

#define ESPNOW_CHANNEL 1
#define ESPNOW_MAX_PEERS 8

enum EspNowCmd : uint8_t {
  EN_CMD_DEAUTH_ALL  = 0x01,
  EN_CMD_BLE_SPAM    = 0x02,
  EN_CMD_RAW_REPLAY  = 0x03,
  EN_CMD_REPLAY_LAST = 0x04,
  EN_CMD_SET_FREQ    = 0x05,
  EN_CMD_TEST_ALL    = 0x06,
  EN_CMD_PING        = 0xFF
};

typedef struct __attribute__((packed)) {
  uint8_t cmd;
  uint8_t arg;
} espnow_pkt_t;

static bool espnowReady = false;
static uint8_t enPeers[ESPNOW_MAX_PEERS][6];
static int enPeerCount = 0;
static volatile bool enGotPacket = false;
static espnow_pkt_t enLastRx;

#if defined(ESP32)
void IRAM_ATTR espnowRecvCb(const uint8_t *mac, const uint8_t *data, int len) {
#else
void IRAM_ATTR espnowRecvCb(const esp_now_recv_info_t *info, const uint8_t *data, int len) {
#endif
  if (len >= (int)sizeof(espnow_pkt_t)) {
    memcpy(&enLastRx, data, sizeof(espnow_pkt_t));
    enGotPacket = true;
  }
}

bool espnowInit() {
  if (espnowReady) return true;
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  if (esp_now_init() != ESP_OK) return false;
  esp_now_register_recv_cb(espnowRecvCb);
  espnowReady = true;
  return true;
}

void espnowDeinit() {
  if (!espnowReady) return;
  esp_now_deinit();
  espnowReady = false;
}

// ==================== TARGET (responder) ====================
// Escuta comandos e executa a ferramenta pedida. Sai com LEFT.
void EspnowTarget() {
  if (!espnowInit()) {
    showMessage("ESP-NOW init", "failed");
    delay(1200);
    return;
  }

  static const CmdEntry cmds[] = { { CMD_LEFT, "Exit" } };
  unsigned long lastDraw = 0;
  char lastInfo[24] = "waiting...";

  while (true) {
    if (btnLeft.isPressed()) break;

    if (enGotPacket) {
      enGotPacket = false;
      snprintf(lastInfo, sizeof(lastInfo), "cmd 0x%02X", enLastRx.cmd);

      switch (enLastRx.cmd) {
        case EN_CMD_SET_FREQ: {
          int idx = enLastRx.arg;
          if (idx >= 0 && idx < (int)FREQ_LIST_LEN) applyFreqIndex(idx);
          break;
        }
        case EN_CMD_REPLAY_LAST:
          if (rfData.receivedValue != 0) retransmitSignal(rfData.mhz);
          else rawFallbackReplay(rfData.mhz);
          break;
        case EN_CMD_RAW_REPLAY:
          rawFallbackReplay(currentFreq);
          break;
        case EN_CMD_CAPTURE_LOG: { // captura ao vivo e grava em autoNNNN.sub
          mySwitch.enableReceive(RX_PIN);
          unsigned long tc0 = millis();
          while (millis() - tc0 < 5000 && rfData.receivedValue == 0) {
            if (btnLeft.isPressed()) break;
            if (mySwitch.available()) {
              unsigned long v = mySwitch.getReceivedValue();
              if (v != 0) {
                rfData.receivedValue = v;
                rfData.receivedBitLength = mySwitch.getReceivedBitlength();
                rfData.receivedProtocol = mySwitch.getReceivedProtocol();
                rfData.receivedDelay = mySwitch.getReceivedDelay();
                rfData.mhz = currentFreq;
              }
              mySwitch.resetAvailable();
            }
            delay(5);
          }
          if (rfData.receivedValue != 0) autoLogSave();
          break;
        }
        case EN_CMD_TEST_ALL:
          if (sdAvailable) playAllSubs("/Subghz/");
          break;
        case EN_CMD_BLE_SPAM:
          Blesetup();
          while (!btnLeft.isPressed()) Bleloop();
          NimBLEDevice::deinit(true);
          break;
        case EN_CMD_DEAUTH_ALL:
          mySwitch.disableReceive();
          detachInterrupt(digitalPinToInterrupt(RX_PIN));
          startDeauth(0, DEAUTH_TYPE_ALL, 1);
          while (!btnLeft.isPressed()) delay(20);
          stopDeauth();
          mySwitch.enableReceive(RX_PIN);
          break;
        case EN_CMD_PING:
        default:
          break; // ping so atualiza o contador/tela
      }
    }

    if (millis() - lastDraw > 250) {
      lastDraw = millis();
      u8g2.clearBuffer();
      u8g2.setFont(u8g2_font_6x10_tf);
      u8g2.drawStr(0, 12, "ESP-NOW Target");
      u8g2.setCursor(0, 28);
      u8g2.printf("RX: %s", lastInfo);
      u8g2.setCursor(0, 40);
      u8g2.printf("Freq: %.3f MHz", currentFreq);
      drawCommandBar(cmds, 1);
      u8g2.sendBuffer();
    }
    delay(10);
  }

  espnowDeinit();
  showMessage("ESP-NOW", "Stopped");
  delay(600);
}

// ==================== CONTROLLER (remoto) ====================
// Escolhe um comando na lista e dispara via broadcast. Sai com LEFT.
void EspnowController() {
  if (!espnowInit()) {
    showMessage("ESP-NOW init", "failed");
    delay(1200);
    return;
  }

  static const char *cmdNames[] = {
    "Ping", "Set Freq", "Replay Last", "RAW Replay",
    "Test All", "BLE Spam", "Deauth ALL"
  };
  static const uint8_t cmdIds[] = {
    EN_CMD_PING, EN_CMD_SET_FREQ, EN_CMD_REPLAY_LAST, EN_CMD_RAW_REPLAY,
    EN_CMD_TEST_ALL, EN_CMD_BLE_SPAM, EN_CMD_DEAUTH_ALL
  };
  const int cmdCount = sizeof(cmdNames) / sizeof(cmdNames[0]);

  int sel = 0;       // comando selecionado
  int freqSel = 10;  // indice de frequencia (para Set Freq)
  bool redraw = true;
  unsigned long sentAt = 0;

  static const CmdEntry cmds[] = {
    { CMD_OK, "Send" }, { CMD_RIGHT, "Arg+" }, { CMD_LEFT, "Exit" }
  };

  while (true) {
    if (btnLeft.isPressed()) break;
    if (btnDown.isPressed()) { sel = (sel + 1) % cmdCount; redraw = true; delay(150); }
    if (btnUp.isPressed())   { sel = (sel + cmdCount - 1) % cmdCount; redraw = true; delay(150); }

    // RIGHT ajusta o argumento: para Set Freq troca a frequencia; nos demais
    // funciona como repetidor (envia de novo).
    if (btnRight.isPressed()) {
      if (cmdIds[sel] == EN_CMD_SET_FREQ) {
        freqSel = (freqSel + 1) % FREQ_LIST_LEN;
        redraw = true;
      }
    }

    if (btnOk.isPressed()) {
      espnow_pkt_t pkt;
      pkt.cmd = cmdIds[sel];
      pkt.arg = (cmdIds[sel] == EN_CMD_SET_FREQ) ? (uint8_t)freqSel : 0;

      // Broadcast para todos os alvos dentro do alcance.
      uint8_t bcast[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
      esp_now_peer_info_t peer = {};
      memcpy(peer.peer_addr, bcast, 6);
      peer.channel = ESPNOW_CHANNEL;
      peer.encrypt = false;
      if (esp_now_add_peer(&peer) == ESP_OK)
        esp_now_send(bcast, (uint8_t *)&pkt, sizeof(pkt));

      sentAt = millis();
      redraw = true;
      delay(150);
    }

    if (redraw || millis() - sentAt < 1000) {
      redraw = false;
      u8g2.clearBuffer();
      u8g2.setFont(u8g2_font_6x10_tf);
      u8g2.drawStr(0, 12, "ESP-NOW Remote");
      u8g2.setCursor(0, 28);
      u8g2.printf("> %s", cmdNames[sel]);
      if (cmdIds[sel] == EN_CMD_SET_FREQ) {
        u8g2.setCursor(0, 40);
        u8g2.printf("Freq: %.3f", subghz_frequency_list[freqSel] / 1000000.0);
      } else if (millis() - sentAt < 1000) {
        u8g2.setCursor(0, 40);
        u8g2.print("Sent.");
      }
      drawCommandBar(cmds, 3);
      u8g2.sendBuffer();
    }
    delay(10);
  }

  espnowDeinit();
}
