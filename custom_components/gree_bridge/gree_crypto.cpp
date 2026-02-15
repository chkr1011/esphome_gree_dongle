#include "gree_crypto.h"
#include "esphome/core/helpers.h"
#include "esphome/core/log.h"
#include <cstring>
#include <algorithm>
#include <cctype>

namespace esphome {
namespace gree_bridge {

static const char *const TAG = "gree_crypto";

// Simple AES-128 ECB implementation (simplified for clarity, using a known public domain implementation logic)
// Based on tiny-AES-c but integrated here.

#define Nb 4
#define Nk 4
#define Nr 10

typedef uint8_t state_t[4][4];

static uint8_t get_sbox_value(uint8_t num) {
  static const uint8_t sbox[256] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
  };
  return sbox[num];
}

static uint8_t get_sbox_invert(uint8_t num) {
  static const uint8_t rsbox[256] = {
    0x52, 0x09, 0x6a, 0xd5, 0x30, 0x36, 0xa5, 0x38, 0xbf, 0x40, 0xa3, 0x9e, 0x81, 0xf3, 0xd7, 0xfb,
    0x7c, 0xe3, 0x39, 0x82, 0x9b, 0x2f, 0xff, 0x87, 0x34, 0x8e, 0x43, 0x44, 0xc4, 0xde, 0xe9, 0xcb,
    0x54, 0x7b, 0x94, 0x32, 0xa6, 0xc2, 0x23, 0x3d, 0xee, 0x4c, 0x95, 0x0b, 0x42, 0xfa, 0xc3, 0x4e,
    0x08, 0x2e, 0xa1, 0x66, 0x28, 0xd9, 0x24, 0xb2, 0x76, 0x5b, 0xa2, 0x49, 0x6d, 0x8b, 0xd1, 0x25,
    0x72, 0xf8, 0xf6, 0x64, 0x86, 0x68, 0x98, 0x16, 0xd4, 0xa4, 0x5c, 0xcc, 0x5d, 0x65, 0xb6, 0x92,
    0x6c, 0x70, 0x48, 0x50, 0xfd, 0xed, 0xb9, 0xda, 0x5e, 0x15, 0x46, 0x57, 0xa7, 0x8d, 0x9d, 0x84,
    0x90, 0xd8, 0xab, 0x00, 0x8c, 0xbc, 0xd3, 0x0a, 0xf7, 0xe4, 0x58, 0x05, 0xb8, 0xb3, 0x45, 0x06,
    0xd0, 0x2c, 0x1e, 0x8f, 0xca, 0x3f, 0x0f, 0x02, 0xc1, 0xaf, 0xbd, 0x03, 0x01, 0x13, 0x8a, 0x6b,
    0x3a, 0x91, 0x11, 0x41, 0x4f, 0x67, 0xdc, 0xea, 0x97, 0xf2, 0xcf, 0xce, 0xf0, 0xb4, 0xe6, 0x73,
    0x96, 0xac, 0x74, 0x22, 0xe7, 0xad, 0x35, 0x85, 0xe2, 0xf9, 0x37, 0xe8, 0x1c, 0x75, 0xdf, 0x6e,
    0x47, 0xf1, 0x1a, 0x71, 0x1d, 0x29, 0xc5, 0x89, 0x6f, 0xb7, 0x62, 0x0e, 0xaa, 0x18, 0xbe, 0x1b,
    0xfc, 0x56, 0x3e, 0x4b, 0xc6, 0xd2, 0x79, 0x20, 0x9a, 0xdb, 0xc0, 0xfe, 0x78, 0xcd, 0x5a, 0xf4,
    0x1f, 0xdd, 0xa8, 0x33, 0x88, 0x07, 0xc7, 0x31, 0xb1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xec, 0x5f,
    0x60, 0x51, 0x7f, 0xa9, 0x19, 0xb5, 0x4a, 0x0d, 0x2d, 0xe5, 0x7a, 0x9f, 0x93, 0xc9, 0x9c, 0xef,
    0xa0, 0xe0, 0x3b, 0x4d, 0xae, 0x2a, 0xf5, 0xb0, 0xc8, 0xeb, 0xbb, 0x3c, 0x83, 0x53, 0x99, 0x61,
    0x17, 0x2b, 0x04, 0x7e, 0xba, 0x77, 0xd6, 0x26, 0xe1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0c, 0x7d
  };
  return rsbox[num];
}

static void key_expansion(uint8_t *round_key, const uint8_t *key) {
  uint32_t i, j, k;
  uint8_t tempa[4];
  static const uint8_t rcon[11] = { 0x8d, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36 };

  for (i = 0; i < Nk; ++i) {
    round_key[(i * 4) + 0] = key[(i * 4) + 0];
    round_key[(i * 4) + 1] = key[(i * 4) + 1];
    round_key[(i * 4) + 2] = key[(i * 4) + 2];
    round_key[(i * 4) + 3] = key[(i * 4) + 3];
  }

  for (i = Nk; i < Nb * (Nr + 1); ++i) {
    k = (i - 1) * 4;
    tempa[0] = round_key[k + 0];
    tempa[1] = round_key[k + 1];
    tempa[2] = round_key[k + 2];
    tempa[3] = round_key[k + 3];

    if (i % Nk == 0) {
      const uint8_t u8tmp = tempa[0];
      tempa[0] = tempa[1];
      tempa[1] = tempa[2];
      tempa[2] = tempa[3];
      tempa[3] = u8tmp;

      tempa[0] = get_sbox_value(tempa[0]);
      tempa[1] = get_sbox_value(tempa[1]);
      tempa[2] = get_sbox_value(tempa[2]);
      tempa[3] = get_sbox_value(tempa[3]);

      tempa[0] = tempa[0] ^ rcon[i / Nk];
    }
    j = i * 4;
    k = (i - Nk) * 4;
    round_key[j + 0] = round_key[k + 0] ^ tempa[0];
    round_key[j + 1] = round_key[k + 1] ^ tempa[1];
    round_key[j + 2] = round_key[k + 2] ^ tempa[2];
    round_key[j + 3] = round_key[k + 3] ^ tempa[3];
  }
}

static void add_round_key(uint8_t round, state_t *state, const uint8_t *round_key) {
  for (uint8_t i = 0; i < 4; ++i) {
    for (uint8_t j = 0; j < 4; ++j) {
      (*state)[i][j] ^= round_key[(round * Nb * 4) + (i * Nb) + j];
    }
  }
}

static void sub_bytes(state_t *state) {
  for (uint8_t i = 0; i < 4; ++i) {
    for (uint8_t j = 0; j < 4; ++j) {
      (*state)[i][j] = get_sbox_value((*state)[i][j]);
    }
  }
}

static void shift_rows(state_t *state) {
  uint8_t temp;
  temp = (*state)[0][1];
  (*state)[0][1] = (*state)[1][1];
  (*state)[1][1] = (*state)[2][1];
  (*state)[2][1] = (*state)[3][1];
  (*state)[3][1] = temp;

  temp = (*state)[0][2];
  (*state)[0][2] = (*state)[2][2];
  (*state)[2][2] = temp;
  temp = (*state)[1][2];
  (*state)[1][2] = (*state)[3][2];
  (*state)[3][2] = temp;

  temp = (*state)[0][3];
  (*state)[0][3] = (*state)[3][3];
  (*state)[3][3] = (*state)[2][3];
  (*state)[2][3] = (*state)[1][3];
  (*state)[1][3] = temp;
}

static uint8_t xtime(uint8_t x) {
  return ((x << 1) ^ (((x >> 7) & 1) * 0x1b));
}

static void mix_columns(state_t *state) {
  uint8_t Tmp, Tm, t;
  for (uint8_t i = 0; i < 4; ++i) {
    t = (*state)[i][0];
    Tmp = (*state)[i][0] ^ (*state)[i][1] ^ (*state)[i][2] ^ (*state)[i][3];
    Tm = (*state)[i][0] ^ (*state)[i][1];
    Tm = xtime(Tm);
    (*state)[i][0] ^= Tm ^ Tmp;
    Tm = (*state)[i][1] ^ (*state)[i][2];
    Tm = xtime(Tm);
    (*state)[i][1] ^= Tm ^ Tmp;
    Tm = (*state)[i][2] ^ (*state)[i][3];
    Tm = xtime(Tm);
    (*state)[i][2] ^= Tm ^ Tmp;
    Tm = (*state)[i][3] ^ t;
    Tm = xtime(Tm);
    (*state)[i][3] ^= Tm ^ Tmp;
  }
}

static void inv_mix_columns(state_t *state) {
  int i;
  uint8_t a, b, c, d;
  for (i = 0; i < 4; ++i) {
    a = (*state)[i][0];
    b = (*state)[i][1];
    c = (*state)[i][2];
    d = (*state)[i][3];

    (*state)[i][0] = (uint8_t)(xtime(xtime(xtime(a ^ b ^ c))) ^ xtime(xtime(a ^ c)) ^ xtime(a ^ b) ^ b ^ c ^ d);
    (*state)[i][1] = (uint8_t)(xtime(xtime(xtime(a ^ b ^ c))) ^ xtime(xtime(b ^ d)) ^ xtime(b ^ c) ^ a ^ c ^ d);
    (*state)[i][2] = (uint8_t)(xtime(xtime(xtime(b ^ c ^ d))) ^ xtime(xtime(a ^ c)) ^ xtime(c ^ d) ^ a ^ b ^ d);
    (*state)[i][3] = (uint8_t)(xtime(xtime(xtime(a ^ c ^ d))) ^ xtime(xtime(b ^ d)) ^ xtime(a ^ d) ^ a ^ b ^ c);
  }
}

static void inv_sub_bytes(state_t *state) {
  for (uint8_t i = 0; i < 4; ++i) {
    for (uint8_t j = 0; j < 4; ++j) {
      (*state)[i][j] = get_sbox_invert((*state)[i][j]);
    }
  }
}

static void inv_shift_rows(state_t *state) {
  uint8_t temp;
  temp = (*state)[3][1];
  (*state)[3][1] = (*state)[2][1];
  (*state)[2][1] = (*state)[1][1];
  (*state)[1][1] = (*state)[0][1];
  (*state)[0][1] = temp;

  temp = (*state)[0][2];
  (*state)[0][2] = (*state)[2][2];
  (*state)[2][2] = temp;
  temp = (*state)[1][2];
  (*state)[1][2] = (*state)[3][2];
  (*state)[3][2] = temp;

  temp = (*state)[0][3];
  (*state)[0][3] = (*state)[1][3];
  (*state)[1][3] = (*state)[2][3];
  (*state)[2][3] = (*state)[3][3];
  (*state)[3][3] = temp;
}

static void cipher(state_t *state, const uint8_t *round_key) {
  uint8_t round = 0;
  add_round_key(0, state, round_key);
  for (round = 1; round < Nr; ++round) {
    sub_bytes(state);
    shift_rows(state);
    mix_columns(state);
    add_round_key(round, state, round_key);
  }
  sub_bytes(state);
  shift_rows(state);
  add_round_key(Nr, state, round_key);
}

static void inv_cipher(state_t *state, const uint8_t *round_key) {
  uint8_t round = 0;
  add_round_key(Nr, state, round_key);
  for (round = (Nr - 1); round > 0; --round) {
    inv_shift_rows(state);
    inv_sub_bytes(state);
    add_round_key(round, state, round_key);
    inv_mix_columns(state);
  }
  inv_shift_rows(state);
  inv_sub_bytes(state);
  add_round_key(0, state, round_key);
}

std::vector<uint8_t> GreeCrypto::aes128_ecb_encrypt(const std::vector<uint8_t> &data, const std::vector<uint8_t> &key) {
  std::vector<uint8_t> out;
  uint8_t round_key[176];
  key_expansion(round_key, key.data());

  for (size_t i = 0; i < data.size(); i += 16) {
    state_t state;
    std::memcpy(&state, &data[i], 16);
    cipher(&state, round_key);
    out.insert(out.end(), (uint8_t *)&state, (uint8_t *)&state + 16);
  }
  return out;
}

std::vector<uint8_t> GreeCrypto::aes128_ecb_decrypt(const std::vector<uint8_t> &data, const std::vector<uint8_t> &key) {
  std::vector<uint8_t> out;
  uint8_t round_key[176];
  key_expansion(round_key, key.data());

  for (size_t i = 0; i < data.size(); i += 16) {
    state_t state;
    std::memcpy(&state, &data[i], 16);
    inv_cipher(&state, round_key);
    out.insert(out.end(), (uint8_t *)&state, (uint8_t *)&state + 16);
  }
  return out;
}

static const char base64_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static std::string base64_encode_local(const uint8_t *data, size_t len) {
  std::string res;
  int i = 0, j = 0;
  uint8_t char_array_3[3], char_array_4[4];

  while (len--) {
    char_array_3[i++] = *(data++);
    if (i == 3) {
      char_array_4[0] = (char_array_3[0] & 0xfc) >> 2;
      char_array_4[1] = ((char_array_3[0] & 0x03) << 4) + ((char_array_3[1] & 0xf0) >> 4);
      char_array_4[2] = ((char_array_3[1] & 0x0f) << 2) + ((char_array_3[2] & 0xc0) >> 6);
      char_array_4[3] = char_array_3[2] & 0x3f;
      for (i = 0; i < 4; i++) res += base64_chars[char_array_4[i]];
      i = 0;
    }
  }
  if (i) {
    for (j = i; j < 3; j++) char_array_3[j] = '\0';
    char_array_4[0] = (char_array_3[0] & 0xfc) >> 2;
    char_array_4[1] = ((char_array_3[0] & 0x03) << 4) + ((char_array_3[1] & 0xf0) >> 4);
    char_array_4[2] = ((char_array_3[1] & 0x0f) << 2) + ((char_array_3[2] & 0xc0) >> 6);
    char_array_4[3] = char_array_3[2] & 0x3f;
    for (j = 0; (j < i + 1); j++) res += base64_chars[char_array_4[j]];
    while ((i++ < 3)) res += '=';
  }
  return res;
}

static std::vector<uint8_t> base64_decode_local(const std::string &encoded_string) {
  int in_len = encoded_string.size();
  int i = 0, j = 0, in_ = 0;
  uint8_t char_array_4[4], char_array_3[3];
  std::vector<uint8_t> ret;

  while (in_len-- && (encoded_string[in_] != '=') && (isalnum(encoded_string[in_]) || (encoded_string[in_] == '+') || (encoded_string[in_] == '/'))) {
    char_array_4[i++] = encoded_string[in_]; in_++;
    if (i == 4) {
      for (i = 0; i < 4; i++) {
        const char *p = strchr(base64_chars, char_array_4[i]);
        char_array_4[i] = p ? p - base64_chars : 0;
      }
      char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
      char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
      char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];
      for (i = 0; (i < 3); i++) ret.push_back(char_array_3[i]);
      i = 0;
    }
  }
  if (i) {
    for (j = i; j < 4; j++) char_array_4[j] = 0;
    for (j = 0; j < 4; j++) {
      const char *p = strchr(base64_chars, char_array_4[j]);
      char_array_4[j] = p ? p - base64_chars : 0;
    }
    char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
    char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
    char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];
    for (j = 0; (j < i - 1); j++) ret.push_back(char_array_3[j]);
  }
  return ret;
}

std::string GreeCrypto::encrypt(const std::string &data, const std::string &key) {
  std::vector<uint8_t> key_vec(key.begin(), key.end());
  if (key_vec.size() < 16) key_vec.resize(16, 0);

  // PKCS7 Padding
  std::vector<uint8_t> data_vec(data.begin(), data.end());
  uint8_t padding = 16 - (data_vec.size() % 16);
  for (int i = 0; i < padding; i++) data_vec.push_back(padding);

  std::vector<uint8_t> encrypted = aes128_ecb_encrypt(data_vec, key_vec);
  return base64_encode_local(encrypted.data(), encrypted.size());
}

std::string GreeCrypto::decrypt(const std::string &data, const std::string &key) {
  std::vector<uint8_t> key_vec(key.begin(), key.end());
  if (key_vec.size() < 16) key_vec.resize(16, 0);

  // Base64 decode
  std::vector<uint8_t> decoded_vec = base64_decode_local(data);
  if (decoded_vec.empty() || decoded_vec.size() % 16 != 0) return "";

  std::vector<uint8_t> decrypted = aes128_ecb_decrypt(decoded_vec, key_vec);

  // PKCS7 Unpadding
  if (decrypted.empty()) return "";
  uint8_t padding = decrypted.back();
  if (padding > 16 || padding == 0) return "";
  if (padding > decrypted.size()) return "";
  for (int i = 0; i < padding; i++) {
    if (decrypted[decrypted.size() - 1 - i] != padding) return "";
  }
  decrypted.resize(decrypted.size() - padding);

  return std::string(decrypted.begin(), decrypted.end());
}

}  // namespace gree_bridge
}  // namespace esphome
