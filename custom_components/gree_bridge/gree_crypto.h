#pragma once

#include <string>
#include <vector>
#include <cstdint>

namespace esphome {
namespace gree_bridge {

class GreeCrypto {
 public:
  static std::string encrypt(const std::string &data, const std::string &key);
  static std::string decrypt(const std::string &data, const std::string &key);

 private:
  static std::vector<uint8_t> aes128_ecb_encrypt(const std::vector<uint8_t> &data, const std::vector<uint8_t> &key);
  static std::vector<uint8_t> aes128_ecb_decrypt(const std::vector<uint8_t> &data, const std::vector<uint8_t> &key);
};

}  // namespace gree_bridge
}  // namespace esphome
