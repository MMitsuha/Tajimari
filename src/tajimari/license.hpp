#pragma once

#include <array>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "tajimari/ed25519.hpp"

namespace tajimari::license {

// Serial state flags matching TajimariSerialState values in tajimari_sdk.h.
constexpr int kSerialOk = 0;
constexpr int kSerialCorrupted = 0x00000001;
constexpr int kSerialInvalid = 0x00000002;
constexpr int kSerialRevoked = 0x00000004;
constexpr int kSerialExpired = 0x00000008;
constexpr int kSerialTimeLimitExceeded = 0x00000010;
constexpr int kSerialHwidMismatch = 0x00000020;
constexpr int kSerialBuildExpired = 0x00000040;

struct Date {
    uint16_t year = 0;
    uint8_t month = 0;
    uint8_t day = 0;
};

bool date_is_set(const Date& date);
Date current_date();

struct SerialData {
    int state = kSerialInvalid;
    std::string user_name;
    std::string email;
    Date expire;
    Date max_build;
    int running_time = 0;
    std::string required_hwid;
    std::vector<uint8_t> user_data;
};

struct SerialSpec {
    std::string user_name;
    std::string email;
    Date expire;
    Date max_build;
    int running_time = 0;
    std::string required_hwid;
    std::vector<uint8_t> user_data;
};

// Serial wire formats:
//   HMAC mode:    "TJ1.<base64url(payload)>.<base64url(hmac-sha256)>"
//   Ed25519 mode: "TJE1.<base64url(payload)>.<base64url(ed25519 signature)>"
std::string create_serial(const SerialSpec& spec,
                          std::span<const uint8_t> secret);
std::string create_serial_ed25519(const SerialSpec& spec,
                                  const ed25519::Seed& seed);

// Verifies the serial signature and runtime constraints. Returns true only
// when `out.state == kSerialOk`.
bool verify_serial(const std::string& serial,
                   std::span<const uint8_t> secret,
                   const std::string& current_hwid,
                   const Date& build_date,
                   int elapsed_minutes,
                   SerialData& out);
bool verify_serial_ed25519(const std::string& serial,
                           const ed25519::PublicKey& public_key,
                           const std::string& current_hwid,
                           const Date& build_date,
                           int elapsed_minutes,
                           SerialData& out);

std::string current_hwid();

std::string hex_encode(std::span<const uint8_t> bytes);
bool hex_decode(const std::string& text, std::vector<uint8_t>& bytes);

}  // namespace tajimari::license
