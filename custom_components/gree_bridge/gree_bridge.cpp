#include "gree_bridge.h"
#include "gree_crypto.h"
#include "esphome/core/log.h"
#include <ArduinoJson.h>
#include <cstdio>
#include "esphome/components/wifi/wifi_component.h"

namespace esphome {
namespace gree_bridge {

static const char *const TAG = "gree_bridge";
static const int UDP_PORT = 7000;

void GreeBridge::setup() {
  ESP_LOGCONFIG(TAG, "Setting up Gree Bridge...");
  if (mac_.empty()) {
    uint8_t mac[6];
    wifi::global_wifi_component->get_wifi_mac_address(mac);
    char mac_str[13];
    snprintf(mac_str, sizeof(mac_str), "%02x%02x%02x%02x%02x%02x", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    mac_ = mac_str;
  }
  udp_.begin(UDP_PORT);
}

std::string GreeBridge::get_aes_key() {
  if (aes_key_text_ != nullptr && aes_key_text_->state.length() > 0) return aes_key_text_->state;
  return aes_key_;
}

std::string GreeBridge::get_name() {
  if (name_text_ != nullptr && name_text_->state.length() > 0) return name_text_->state;
  return name_;
}

std::string GreeBridge::get_model() {
  if (model_text_ != nullptr && model_text_->state.length() > 0) return model_text_->state;
  return model_;
}

std::string GreeBridge::get_mid() {
  if (mid_text_ != nullptr && mid_text_->state.length() > 0) return mid_text_->state;
  return mid_;
}

void GreeBridge::loop() {
  handle_udp_packet();
  handle_uart();

  uint32_t now = millis();
  if (now - last_request_time_ > 10000) {
    send_request_to_ac();
    last_request_time_ = now;
  }
}

void GreeBridge::handle_udp_packet() {
  int packetSize = udp_.parsePacket();
  if (packetSize) {
    std::vector<char> buffer(packetSize + 1);
    udp_.read(buffer.data(), packetSize);
    buffer[packetSize] = '\0';
    std::string request(buffer.data());

    ESP_LOGD(TAG, "Received UDP packet from %s:%d: %s", udp_.remoteIP().toString().c_str(), udp_.remotePort(), request.c_str());

    DynamicJsonDocument doc(2048);
    DeserializationError error = deserializeJson(doc, request);
    if (error) {
      ESP_LOGE(TAG, "Failed to parse JSON: %s", error.c_str());
      return;
    }

    std::string t = doc["t"] | "";
    if (t == "scan") {
      handle_scan(request, udp_.remoteIP(), udp_.remotePort());
    } else if (t == "pack") {
      std::string pack = doc["pack"] | "";
      std::string decrypted = GreeCrypto::decrypt(pack, get_aes_key());
      if (decrypted.empty()) {
        ESP_LOGE(TAG, "Failed to decrypt pack");
        return;
      }
      ESP_LOGD(TAG, "Decrypted pack: %s", decrypted.c_str());

      DynamicJsonDocument pack_doc(2048);
      error = deserializeJson(pack_doc, decrypted);
      if (error) {
        ESP_LOGE(TAG, "Failed to parse decrypted JSON: %s", error.c_str());
        return;
      }

      std::string pack_t = pack_doc["t"] | "";
      if (pack_t == "bind") {
        handle_bind(decrypted, udp_.remoteIP(), udp_.remotePort());
      } else if (pack_t == "status") {
        handle_status(decrypted, udp_.remoteIP(), udp_.remotePort());
      } else if (pack_t == "cmd") {
        handle_cmd(decrypted, udp_.remoteIP(), udp_.remotePort());
      }
    }
  }
}

void GreeBridge::send_udp_packet(const std::string &payload, const IPAddress &remote_ip, uint16_t remote_port) {
  ESP_LOGD(TAG, "Sending UDP packet to %s:%d: %s", remote_ip.toString().c_str(), remote_port, payload.c_str());
  udp_.beginPacket(remote_ip, remote_port);
  udp_.write((const uint8_t *)payload.c_str(), payload.size());
  udp_.endPacket();
}

void GreeBridge::handle_scan(const std::string &request, const IPAddress &remote_ip, uint16_t remote_port) {
  DynamicJsonDocument response_pack(1024);
  response_pack["t"] = "dev";
  response_pack["cid"] = mac_;
  response_pack["bc"] = "gree";
  response_pack["brand"] = "gree";
  response_pack["catalog"] = "gree";
  response_pack["mac"] = mac_;
  response_pack["mid"] = get_mid();
  response_pack["model"] = get_model();
  response_pack["name"] = get_name();
  response_pack["series"] = "gree";
  response_pack["vender"] = "1";
  response_pack["ver"] = "V1.1.13";
  response_pack["lock"] = 0;

  std::string pack_str;
  serializeJson(response_pack, pack_str);
  std::string encrypted_pack = GreeCrypto::encrypt(pack_str, get_aes_key());

  DynamicJsonDocument response(1024);
  response["t"] = "pack";
  response["i"] = 1;
  response["uid"] = 0;
  response["cid"] = mac_;
  response["tcid"] = "";
  response["pack"] = encrypted_pack;

  std::string response_str;
  serializeJson(response, response_str);
  send_udp_packet(response_str, remote_ip, remote_port);
}

void GreeBridge::handle_bind(const std::string &request, const IPAddress &remote_ip, uint16_t remote_port) {
  DynamicJsonDocument response_pack(1024);
  response_pack["t"] = "bindok";
  response_pack["mac"] = mac_;
  response_pack["key"] = get_aes_key();
  response_pack["r"] = 200;

  std::string pack_str;
  serializeJson(response_pack, pack_str);
  std::string encrypted_pack = GreeCrypto::encrypt(pack_str, get_aes_key());

  DynamicJsonDocument response(1024);
  response["t"] = "pack";
  response["i"] = 1;
  response["uid"] = 0;
  response["cid"] = mac_;
  response["tcid"] = "app";
  response["pack"] = encrypted_pack;

  std::string response_str;
  serializeJson(response, response_str);
  send_udp_packet(response_str, remote_ip, remote_port);
}

void GreeBridge::handle_status(const std::string &request, const IPAddress &remote_ip, uint16_t remote_port) {
  DynamicJsonDocument doc(1024);
  deserializeJson(doc, request);

  DynamicJsonDocument response_pack(1024);
  response_pack["t"] = "dat";
  response_pack["mac"] = mac_;
  response_pack["r"] = 200;

  JsonArray cols = response_pack.createNestedArray("cols");
  JsonArray dat = response_pack.createNestedArray("dat");

  auto add_col = [&](const char *name, int value) {
    cols.add(name);
    dat.add(value);
  };

  add_col("Pow", state_.pow);
  add_col("Mod", state_.mod);
  add_col("SetTem", state_.set_tem);
  add_col("WdSpd", state_.wd_spd);
  if (xfan_enabled_) add_col("Blo", state_.blo);
  if (health_enabled_) add_col("Health", state_.health);
  add_col("SwhSlp", state_.swh_slp);
  add_col("Lig", state_.lig);
  if (swing_lr_enabled_) add_col("SwingLfRig", state_.swing_lr);
  if (swing_ud_enabled_) add_col("SwUpDn", state_.swing_ud);
  if (quiet_enabled_) add_col("Quiet", state_.quiet);
  if (turbo_enabled_) add_col("Tur", state_.tur);
  add_col("StHt", state_.st_ht);
  add_col("TemUn", state_.tem_un);
  add_col("TemRec", state_.tem_rec);
  add_col("SvSt", state_.sv_st);
  add_col("TemSen", state_.tem_sen + 40);

  std::string pack_str;
  serializeJson(response_pack, pack_str);
  std::string encrypted_pack = GreeCrypto::encrypt(pack_str, get_aes_key());

  DynamicJsonDocument response(2048);
  response["t"] = "pack";
  response["i"] = 0;
  response["uid"] = 0;
  response["cid"] = mac_;
  response["tcid"] = "";
  response["pack"] = encrypted_pack;

  std::string response_str;
  serializeJson(response, response_str);
  send_udp_packet(response_str, remote_ip, remote_port);
}

void GreeBridge::handle_cmd(const std::string &request, const IPAddress &remote_ip, uint16_t remote_port) {
  DynamicJsonDocument doc(2048);
  deserializeJson(doc, request);

  JsonArray opt = doc["opt"];
  JsonArray p = doc["p"];

  bool changed = false;
  for (size_t i = 0; i < opt.size(); i++) {
    std::string key = opt[i];
    int val = p[i];
    if (key == "Pow") { state_.pow = val; changed = true; }
    else if (key == "Mod") { state_.mod = val; changed = true; }
    else if (key == "SetTem") { state_.set_tem = val; changed = true; }
    else if (key == "WdSpd") { state_.wd_spd = val; changed = true; }
    else if (key == "Blo" && xfan_enabled_) { state_.blo = val; changed = true; }
    else if (key == "Health" && health_enabled_) { state_.health = val; changed = true; }
    else if (key == "SwhSlp") { state_.swh_slp = val; changed = true; }
    else if (key == "Lig") { state_.lig = val; changed = true; }
    else if (key == "SwingLfRig" && swing_lr_enabled_) { state_.swing_lr = val; changed = true; }
    else if (key == "SwUpDn" && swing_ud_enabled_) { state_.swing_ud = val; changed = true; }
    else if (key == "Quiet" && quiet_enabled_) { state_.quiet = val; changed = true; }
    else if (key == "Tur" && turbo_enabled_) { state_.tur = val; changed = true; }
    else if (key == "StHt") { state_.st_ht = val; changed = true; }
    else if (key == "TemUn") { state_.tem_un = val; changed = true; }
  }

  if (changed) {
    force_update_ = true;
    send_request_to_ac();
  }

  DynamicJsonDocument response_pack(1024);
  response_pack["t"] = "res";
  response_pack["mac"] = mac_;
  response_pack["r"] = 200;
  response_pack["opt"] = doc["opt"];
  response_pack["p"] = doc["p"];
  response_pack["val"] = doc["p"];

  std::string pack_str;
  serializeJson(response_pack, pack_str);
  std::string encrypted_pack = GreeCrypto::encrypt(pack_str, get_aes_key());

  DynamicJsonDocument response(1024);
  response["t"] = "pack";
  response["i"] = 0;
  response["uid"] = 0;
  response["cid"] = mac_;
  response["tcid"] = "";
  response["pack"] = encrypted_pack;

  std::string response_str;
  serializeJson(response, response_str);
  send_udp_packet(response_str, remote_ip, remote_port);
}

void GreeBridge::handle_uart() {
  while (available()) {
    uint8_t c;
    read_byte(&c);
    uart_buffer_.push_back(c);

    if (uart_buffer_.size() >= 2) {
      if (uart_buffer_[0] != 0x7E || uart_buffer_[1] != 0x7E) {
        uart_buffer_.erase(uart_buffer_.begin());
        continue;
      }
      if (uart_buffer_.size() >= 3) {
        uint8_t len = uart_buffer_[2];
        if (uart_buffer_.size() >= (size_t)(len + 3)) {
          std::vector<uint8_t> packet(uart_buffer_.begin(), uart_buffer_.begin() + len + 3);
          uart_buffer_.erase(uart_buffer_.begin(), uart_buffer_.begin() + len + 3);
          parse_uart_packet(packet);
        }
      }
    }
  }
}

void GreeBridge::parse_uart_packet(const std::vector<uint8_t> &packet) {
  uint8_t len = packet[2];
  uint8_t crc = packet[len + 2];
  uint32_t sum = 0;
  for (int i = 2; i < len + 2; i++) sum += packet[i];
  if ((sum % 256) != crc) {
    ESP_LOGE(TAG, "UART CRC mismatch: expected %02X, got %02X", (uint8_t)(sum % 256), crc);
    return;
  }

  uint8_t type = packet[2];
  if (type == 0x2F || type == 0x31) {
    // Byte 4: Power
    state_.pow = (packet[4] == 0x04) ? 1 : 0;

    // Byte 8: Mode & Fan
    uint8_t mode_fan = packet[8];
    uint8_t mode = mode_fan & 0xF0;
    if (mode == 0x80) state_.mod = 0;
    else if (mode == 0x90) state_.mod = 1;
    else if (mode == 0xA0) state_.mod = 2;
    else if (mode == 0xB0) state_.mod = 3;
    else if (mode == 0xC0) state_.mod = 4;

    uint8_t fan = mode_fan & 0x0F;
    if (fan == 0) state_.wd_spd = 0;
    else if (fan == 1) state_.wd_spd = 1;
    else if (fan == 2) state_.wd_spd = 3; // Med
    else if (fan == 3) state_.wd_spd = 5; // High

    // Byte 9: Temperature
    state_.set_tem = (packet[9] >> 4) + 16;

    // Byte 10: Turbo & Display
    state_.tur = (packet[10] & 0x01) ? 1 : 0;
    state_.lig = (packet[10] & 0x04) ? 1 : 0;

    // Byte 12: Swing
    state_.swing_ud = 0;
    uint8_t swing = packet[12];
    if (swing == 0x10) state_.swing_ud = 1; // Full range
    else if (swing == 0x20) state_.swing_ud = 2; // Fixed top (1/5)
    else if (swing == 0x30) state_.swing_ud = 3; // 2/5
    else if (swing == 0x40) state_.swing_ud = 4; // 3/5
    else if (swing == 0x50) state_.swing_ud = 5; // 4/5
    else if (swing == 0x60) state_.swing_ud = 6; // 5/5

    // Byte 13: Health & X-Fan
    if (packet.size() > 13) {
      state_.health = (packet[13] & 0x01) ? 1 : 0;
      state_.blo = (packet[13] & 0x02) ? 1 : 0;
    }

    // Byte 15: ECO / Quiet?
    if (packet.size() > 15) {
      state_.sv_st = (packet[15] & 0x40) ? 1 : 0;
    }

    // Byte 46: Indoor Temp
    if (packet.size() > 46) {
      state_.tem_sen = packet[46] - 40;
    }

    ESP_LOGD(TAG, "Parsed AC state: Pow=%d, Mod=%d, Tem=%d, Fan=%d, RoomTem=%d", state_.pow, state_.mod, state_.set_tem, state_.wd_spd, state_.tem_sen);
  }
}

void GreeBridge::send_uart_packet(uint8_t len, const std::vector<uint8_t> &data) {
  std::vector<uint8_t> packet;
  packet.push_back(0x7E);
  packet.push_back(0x7E);
  packet.push_back(len);
  packet.insert(packet.end(), data.begin(), data.end());

  uint32_t sum = len;
  for (uint8_t b : data) sum += b;
  packet.push_back(sum % 256);

  write_array(packet.data(), packet.size());
  ESP_LOGD(TAG, "Sent UART packet, len %02X", len);
}

void GreeBridge::send_request_to_ac() {
  std::vector<uint8_t> data(43, 0);
  data[0] = 0x01; // Byte 3
  data[4] = force_update_ ? 0xAF : 0x00;
  force_update_ = false;

  // Byte 8: Mode + Fan
  uint8_t mode_byte = 0;
  if (state_.pow == 0) mode_byte = 0x10;
  else {
    if (state_.mod == 0) mode_byte = 0x80;
    else if (state_.mod == 1) mode_byte = 0x90;
    else if (state_.mod == 2) mode_byte = 0xA0;
    else if (state_.mod == 3) mode_byte = 0xB0;
    else if (state_.mod == 4) mode_byte = 0xC0;

    if (state_.wd_spd == 0) mode_byte |= 0;
    else if (state_.wd_spd == 1) mode_byte |= 1;
    else if (state_.wd_spd <= 3) mode_byte |= 2;
    else mode_byte |= 3;
  }
  data[5] = mode_byte;

  // Byte 9: Temp
  data[6] = (state_.set_tem - 16) << 4;

  // Byte 10: Turbo & Display
  if (state_.tur) data[7] |= 0x01;
  if (state_.lig) data[7] |= 0x04;

  data[8] = 0x02; // Byte 11

  // Byte 12: Swing
  if (state_.swing_ud == 1) data[9] = 0x14; // Full range
  else if (state_.swing_ud == 2) data[9] = 0x20; // 1/5
  else if (state_.swing_ud == 3) data[9] = 0x30; // 2/5
  else if (state_.swing_ud == 4) data[9] = 0x40; // 3/5
  else if (state_.swing_ud == 5) data[9] = 0x50; // 4/5
  else if (state_.swing_ud == 6) data[9] = 0x60; // 5/5

  // Byte 13: Health & X-Fan
  if (state_.health) data[10] |= 0x01;
  if (state_.blo) data[10] |= 0x02;

  // Byte 15: ECO
  if (state_.sv_st) data[12] |= 0x40;

  send_uart_packet(0x2C, data);
}

void GreeBridge::dump_config() {
  ESP_LOGCONFIG(TAG, "Gree Bridge:");
  ESP_LOGCONFIG(TAG, "  Name: %s", name_.c_str());
  ESP_LOGCONFIG(TAG, "  Model: %s", model_.c_str());
  ESP_LOGCONFIG(TAG, "  MID: %s", mid_.c_str());
  ESP_LOGCONFIG(TAG, "  MAC: %s", mac_.c_str());
}

}  // namespace gree_bridge
}  // namespace esphome
