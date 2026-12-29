#include "tajimari/license.hpp"

#include <algorithm>
#include <cstring>
#include <ctime>
#include <string>
#include <string_view>
#include <vector>

#include "tajimari/base.hpp"
#include "tajimari/crypto.hpp"
#include "tajimari/platform.hpp"

namespace tajimari::license {

namespace {

constexpr size_t kMaxSerialText = 4096;
constexpr char kBase64UrlAlphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

std::string base64url_encode(std::span<const uint8_t> data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    for (size_t i = 0; i < data.size(); i += 3) {
        const size_t rem = data.size() - i;
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (rem > 1) v |= static_cast<uint32_t>(data[i + 1]) << 8;
        if (rem > 2) v |= static_cast<uint32_t>(data[i + 2]);
        out.push_back(kBase64UrlAlphabet[(v >> 18) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(v >> 12) & 0x3F]);
        if (rem > 1) out.push_back(kBase64UrlAlphabet[(v >> 6) & 0x3F]);
        if (rem > 2) out.push_back(kBase64UrlAlphabet[v & 0x3F]);
    }
    return out;
}

bool base64url_decode(std::string_view text, std::vector<uint8_t>& out) {
    out.clear();
    if (text.empty() || text.size() > kMaxSerialText) {
        return false;
    }
    int buffer = 0;
    int bits = 0;
    for (char c : text) {
        if (c == '=') continue;
        int value = -1;
        if (c >= 'A' && c <= 'Z') value = c - 'A';
        else if (c >= 'a' && c <= 'z') value = c - 'a' + 26;
        else if (c >= '0' && c <= '9') value = c - '0' + 52;
        else if (c == '-' || c == '+') value = 62;
        else if (c == '_' || c == '/') value = 63;
        if (value < 0) return false;
        buffer = (buffer << 6) | value;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buffer >> bits) & 0xFF));
        }
    }
    // Reject non-canonical trailing non-zero padding bits (RFC 4648 §3.5).
    if (bits >= 6 || (bits > 0 && (buffer & ((1 << bits) - 1)) != 0)) {
        return false;
    }
    return true;
}

bool constant_time_equal(std::span<const uint8_t> a,
                         std::span<const uint8_t> b) {
    if (a.size() != b.size()) return false;
    uint8_t diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

void append_date(std::vector<uint8_t>& out, const Date& date) {
    append_u16(out, date.year);
    append_u8(out, date.month);
    append_u8(out, date.day);
}

void append_string(std::vector<uint8_t>& out, const std::string& value) {
    const size_t length = std::min<size_t>(value.size(), 0xFFFFU);
    append_u16(out, static_cast<uint16_t>(length));
    out.insert(out.end(), value.begin(),
               value.begin() + static_cast<std::ptrdiff_t>(length));
}

void append_blob(std::vector<uint8_t>& out, std::span<const uint8_t> bytes) {
    const size_t length = std::min<size_t>(bytes.size(), 0xFFU);
    append_u8(out, static_cast<uint8_t>(length));
    out.insert(out.end(), bytes.begin(),
               bytes.begin() + static_cast<std::ptrdiff_t>(length));
}

bool read_date(std::span<const uint8_t> data, size_t& cursor, Date& date) {
    if (cursor + 4 > data.size()) return false;
    date = {read_u16(data, cursor), read_u8(data, cursor + 2),
            read_u8(data, cursor + 3)};
    cursor += 4;
    return true;
}

bool read_string(std::span<const uint8_t> data, size_t& cursor,
                 std::string& value) {
    if (cursor + 2 > data.size()) return false;
    const uint16_t length = read_u16(data, cursor);
    cursor += 2;
    if (length > data.size() - cursor) return false;
    value.assign(reinterpret_cast<const char*>(data.data() + cursor), length);
    cursor += length;
    return true;
}

bool read_blob(std::span<const uint8_t> data, size_t& cursor,
               std::vector<uint8_t>& value) {
    if (cursor + 1 > data.size()) return false;
    const uint8_t length = data[cursor++];
    if (length > data.size() - cursor) return false;
    value.assign(data.begin() + static_cast<std::ptrdiff_t>(cursor),
                 data.begin() + static_cast<std::ptrdiff_t>(cursor + length));
    cursor += length;
    return true;
}

bool date_before(const Date& a, const Date& b) {
    if (a.year != b.year) return a.year < b.year;
    if (a.month != b.month) return a.month < b.month;
    return a.day < b.day;
}

std::vector<uint8_t> encode_serial_payload(const SerialSpec& spec) {
    const std::string magic = TAJIMARI_OBFSTR("TJL1");
    const uint8_t version = spec.has_code_key ? 2U : 1U;
    std::vector<uint8_t> payload;
    payload.reserve(64 + spec.user_name.size() + spec.email.size() +
                    spec.required_hwid.size() + spec.user_data.size());
    payload.insert(payload.end(), magic.begin(), magic.end());
    payload.push_back(version);
    payload.push_back(0);
    append_date(payload, spec.expire);
    append_date(payload, spec.max_build);
    append_u32(payload, static_cast<uint32_t>(spec.running_time));
    append_string(payload, spec.user_name);
    append_string(payload, spec.email);
    append_string(payload, spec.required_hwid);
    append_blob(payload, spec.user_data);
    if (spec.has_code_key) {
        append_bytes(payload, spec.code_key);
    }
    return payload;
}

bool validate_serial_payload(
    std::span<const uint8_t> payload,
    const std::string& serial_text,
    const std::string& hwid, const Date& build_date,
    int elapsed_minutes,
    std::span<const std::array<uint8_t, 32>> revoked_hashes,
    SerialData& out) {
    const std::string magic = TAJIMARI_OBFSTR("TJL1");
    if (payload.size() < 16 ||
        std::memcmp(payload.data(), magic.data(), 4) != 0 ||
        (payload[4] != 1 && payload[4] != 2)) {
        out.state = kSerialCorrupted;
        return false;
    }
    const uint8_t version = payload[4];
    size_t cursor = 6;
    if (!read_date(payload, cursor, out.expire) ||
        !read_date(payload, cursor, out.max_build) ||
        cursor + 4 > payload.size()) {
        out.state = kSerialCorrupted;
        return false;
    }
    out.running_time = static_cast<int32_t>(read_u32(payload, cursor));
    cursor += 4;
    if (!read_string(payload, cursor, out.user_name) ||
        !read_string(payload, cursor, out.email) ||
        !read_string(payload, cursor, out.required_hwid) ||
        !read_blob(payload, cursor, out.user_data)) {
        out.state = kSerialCorrupted;
        return false;
    }
    if (version >= 2) {
        if (cursor + 32 != payload.size()) {
            out.state = kSerialCorrupted;
            return false;
        }
        std::memcpy(out.code_key.data(), payload.data() + cursor, 32);
        out.has_code_key = true;
        cursor += 32;
    } else if (cursor != payload.size()) {
        out.state = kSerialCorrupted;
        return false;
    }

    int state = kSerialOk;
    if (!revoked_hashes.empty()) {
        const std::array<uint8_t, 32> digest = serial_hash(serial_text);
        for (const std::array<uint8_t, 32>& entry : revoked_hashes) {
            if (constant_time_equal(digest, entry)) {
                state |= kSerialRevoked;
                break;
            }
        }
    }
    if (date_is_set(out.expire) && date_before(out.expire, current_date())) {
        state |= kSerialExpired;
    }
    if (date_is_set(out.max_build) && date_is_set(build_date) &&
        date_before(out.max_build, build_date)) {
        state |= kSerialBuildExpired;
    }
    if (out.running_time > 0 && elapsed_minutes >= out.running_time) {
        state |= kSerialTimeLimitExceeded;
    }
    if (!out.required_hwid.empty() && out.required_hwid != hwid) {
        state |= kSerialHwidMismatch;
    }
    out.state = state;
    if (state != kSerialOk) {
        out.has_code_key = false;
        out.code_key.fill(0);
        return false;
    }
    return true;
}

bool split_serial(std::string_view serial, std::string_view prefix,
                  std::vector<uint8_t>& payload,
                  std::vector<uint8_t>& signature) {
    if (serial.size() > kMaxSerialText || !serial.starts_with(prefix)) {
        return false;
    }
    const size_t body_start = prefix.size();
    const size_t dot = serial.find('.', body_start);
    if (dot == std::string_view::npos ||
        serial.find('.', dot + 1) != std::string_view::npos) {
        return false;
    }
    return base64url_decode(serial.substr(body_start, dot - body_start),
                            payload) &&
           base64url_decode(serial.substr(dot + 1), signature);
}

std::string format_serial(std::string_view prefix,
                          std::span<const uint8_t> payload,
                          std::span<const uint8_t> signature) {
    return std::string(prefix) + base64url_encode(payload) + "." +
           base64url_encode(signature);
}

template <typename VerifyFn>
bool verify_serial_impl(
    const std::string& serial, std::string_view prefix,
    VerifyFn&& verify_signature, const std::string& hwid,
    const Date& build_date, int elapsed_minutes,
    std::span<const std::array<uint8_t, 32>> revoked_hashes,
    SerialData& out) {
    out = SerialData{};
    out.state = kSerialInvalid;
    std::vector<uint8_t> payload;
    std::vector<uint8_t> signature;
    if (!split_serial(serial, prefix, payload, signature) ||
        !verify_signature(payload, signature)) {
        return false;
    }
    return validate_serial_payload(payload, serial, hwid, build_date,
                                   elapsed_minutes, revoked_hashes, out);
}

}  // namespace

std::array<uint8_t, 32> derive_code_key(std::span<const uint8_t> key_material) {
    const std::string label = TAJIMARI_OBFSTR("TJ-code-key-v1:");
    std::vector<uint8_t> buf;
    buf.reserve(label.size() + key_material.size());
    buf.insert(buf.end(), label.begin(), label.end());
    append_bytes(buf, key_material);
    return crypto::sha256(buf);
}

std::array<uint8_t, 32> serial_hash(std::string_view serial) {
    return crypto::sha256(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(serial.data()), serial.size()));
}

bool date_is_set(const Date& date) {
    return date.year != 0 && date.month != 0 && date.day != 0;
}

Date current_date() {
    std::time_t now = std::time(nullptr);
    std::tm local{};
#if defined(_WIN32)
    localtime_s(&local, &now);
#else
    localtime_r(&now, &local);
#endif
    return {static_cast<uint16_t>(local.tm_year + 1900),
            static_cast<uint8_t>(local.tm_mon + 1),
            static_cast<uint8_t>(local.tm_mday)};
}

std::string create_serial(const SerialSpec& spec,
                          std::span<const uint8_t> secret) {
    if (secret.empty()) {
        throw Error("license secret is empty");
    }
    SerialSpec effective = spec;
    if (!effective.has_code_key) {
        effective.code_key = derive_code_key(secret);
        effective.has_code_key = true;
    }
    std::vector<uint8_t> payload = encode_serial_payload(effective);
    std::array<uint8_t, 32> mac = crypto::hmac_sha256(secret, payload);
    return format_serial(TAJIMARI_OBFSTR("TJ1."), payload, mac);
}

std::string create_serial_ed25519(const SerialSpec& spec,
                                  const ed25519::Seed& seed) {
    SerialSpec effective = spec;
    if (!effective.has_code_key) {
        effective.code_key = derive_code_key(seed);
        effective.has_code_key = true;
    }
    std::vector<uint8_t> payload = encode_serial_payload(effective);
    ed25519::PublicKey public_key = ed25519::public_key_from_seed(seed);
    ed25519::Signature signature = ed25519::sign(payload, seed, public_key);
    return format_serial(TAJIMARI_OBFSTR("TJE1."), payload, signature);
}

bool verify_serial(const std::string& serial, std::span<const uint8_t> secret,
                   const std::string& hwid, const Date& build_date,
                   int elapsed_minutes, SerialData& out,
                   std::span<const std::array<uint8_t, 32>> revoked_hashes) {
    if (secret.empty()) {
        out = SerialData{};
        out.state = kSerialInvalid;
        return false;
    }
    const std::string prefix = TAJIMARI_OBFSTR("TJ1.");
    return verify_serial_impl(
        serial, prefix,
        [&](const std::vector<uint8_t>& payload,
            const std::vector<uint8_t>& mac) {
            std::array<uint8_t, 32> expected =
                crypto::hmac_sha256(secret, payload);
            return constant_time_equal(mac, expected);
        },
        hwid, build_date, elapsed_minutes, revoked_hashes, out);
}

bool verify_serial_ed25519(
    const std::string& serial,
    const ed25519::PublicKey& public_key,
    const std::string& hwid, const Date& build_date,
    int elapsed_minutes, SerialData& out,
    std::span<const std::array<uint8_t, 32>> revoked_hashes) {
    const std::string prefix = TAJIMARI_OBFSTR("TJE1.");
    return verify_serial_impl(
        serial, prefix,
        [&](const std::vector<uint8_t>& payload,
            const std::vector<uint8_t>& sig_bytes) {
            if (sig_bytes.size() != 64) return false;
            ed25519::Signature signature{};
            std::memcpy(signature.data(), sig_bytes.data(), signature.size());
            return ed25519::verify(payload, signature, public_key);
        },
        hwid, build_date, elapsed_minutes, revoked_hashes, out);
}

std::string current_hwid() {
    std::string raw = TAJIMARI_OBFSTR("TJHWID-v1:") + platform::hardware_identifier();
    std::array<uint8_t, 32> digest = crypto::sha256(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(raw.data()),
                                 raw.size()));
    return hex_encode(digest);
}

std::string hex_encode(std::span<const uint8_t> bytes) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(bytes.size() * 2);
    for (uint8_t byte : bytes) {
        out.push_back(kHex[(byte >> 4) & 0xF]);
        out.push_back(kHex[byte & 0xF]);
    }
    return out;
}

bool hex_decode(const std::string& text, std::vector<uint8_t>& bytes) {
    bytes.clear();
    if ((text.size() % 2) != 0) return false;
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    bytes.reserve(text.size() / 2);
    for (size_t i = 0; i < text.size(); i += 2) {
        const int high = nibble(text[i]);
        const int low = nibble(text[i + 1]);
        if (high < 0 || low < 0) return false;
        bytes.push_back(static_cast<uint8_t>((high << 4) | low));
    }
    return true;
}

}  // namespace tajimari::license
