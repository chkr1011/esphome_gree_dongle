#pragma once

#include "esphome/core/component.h"
#include "esphome/components/uart/uart.h"
#include "esphome/components/text/text.h"
#include <string>
#include <vector>
#include <WiFiUdp.h>

namespace esphome {
namespace gree_bridge {

class GreeBridge : public Component, public uart::UARTDevice {
 public:
  void setup() override;
  void loop() override;
  void dump_config() override;
  float get_setup_priority() const override { return setup_priority::AFTER_WIFI; }

  void set_aes_key(const std::string &key) { aes_key_ = key; }
  void set_name(const std::string &name) { name_ = name; }
  void set_model(const std::string &model) { model_ = model; }
  void set_mid(const std::string &mid) { mid_ = mid; }
  void set_mac(const std::string &mac) { mac_ = mac; }

  void set_aes_key_text(text::Text *t) { aes_key_text_ = t; }
  void set_name_text(text::Text *t) { name_text_ = t; }
  void set_model_text(text::Text *t) { model_text_ = t; }
  void set_mid_text(text::Text *t) { mid_text_ = t; }

  void set_xfan_enabled(bool enabled) { xfan_enabled_ = enabled; }
  void set_health_enabled(bool enabled) { health_enabled_ = enabled; }
  void set_quiet_enabled(bool enabled) { quiet_enabled_ = enabled; }
  void set_turbo_enabled(bool enabled) { turbo_enabled_ = enabled; }
  void set_swing_lr_enabled(bool enabled) { swing_lr_enabled_ = enabled; }
  void set_swing_ud_enabled(bool enabled) { swing_ud_enabled_ = enabled; }

 protected:
  void handle_udp_packet();
  void handle_scan(const std::string &request, const IPAddress &remote_ip, uint16_t remote_port);
  void handle_bind(const std::string &request, const IPAddress &remote_ip, uint16_t remote_port);
  void handle_status(const std::string &request, const IPAddress &remote_ip, uint16_t remote_port);
  void handle_cmd(const std::string &request, const IPAddress &remote_ip, uint16_t remote_port);

  void send_udp_packet(const std::string &payload, const IPAddress &remote_ip, uint16_t remote_port);

  void handle_uart();
  void parse_uart_packet(const std::vector<uint8_t> &packet);
  void send_uart_packet(uint8_t type, const std::vector<uint8_t> &data);
  void send_request_to_ac();

  struct ACState {
    uint8_t pow = 0;
    uint8_t mod = 0;
    uint8_t set_tem = 25;
    uint8_t wd_spd = 0;
    uint8_t air = 0;
    uint8_t blo = 0;
    uint8_t health = 0;
    uint8_t swh_slp = 0;
    uint8_t lig = 1;
    uint8_t swing_lr = 0;
    uint8_t swing_ud = 0;
    uint8_t quiet = 0;
    uint8_t tur = 0;
    uint8_t st_ht = 0;
    uint8_t tem_un = 0;
    uint8_t tem_rec = 0;
    uint8_t sv_st = 0;
    uint8_t tem_sen = 25;
  } state_;

  std::vector<uint8_t> uart_buffer_;
  uint32_t last_request_time_ = 0;
  bool force_update_ = false;

  WiFiUDP udp_;
  std::string get_aes_key();
  std::string get_name();
  std::string get_model();
  std::string get_mid();

  std::string aes_key_;
  std::string name_;
  std::string model_;
  std::string mid_;
  std::string mac_;

  text::Text *aes_key_text_{nullptr};
  text::Text *name_text_{nullptr};
  text::Text *model_text_{nullptr};
  text::Text *mid_text_{nullptr};

  bool xfan_enabled_;
  bool health_enabled_;
  bool quiet_enabled_;
  bool turbo_enabled_;
  bool swing_lr_enabled_;
  bool swing_ud_enabled_;
};

}  // namespace gree_bridge
}  // namespace esphome
