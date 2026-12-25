#include "tajimari/license.hpp"

#include <algorithm>
#include <cctype>
#include <cstring>
#include <ctime>
#include <string>
#include <vector>

#include "tajimari/base.hpp"
#include "tajimari/crypto.hpp"
#include "tajimari/platform.hpp"

namespace tajimari::license {

namespace {

constexpr size_t kMaxSerialText = 4096;

const char kBase64UrlAlphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

std::string base64url_encode(std::span<const uint8_t> data) {
    std::string out;
    out.reserve(((data.size() + 2) / 3) * 4);
    size_t i = 0;
    while (i + 3 <= data.size()) {
        uint32_t v = (static_cast<uint32_t>(data[i]) << 16) |
                     (static_cast<uint32_t>(data[i + 1]) << 8) |
                     static_cast<uint32_t>(data[i + 2]);
        out.push_back(kBase64UrlAlphabet[(v >> 18) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(v >> 12) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(v >> 6) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[v & 0x3F]);
        i += 3;
    }
    if (i < data.size()) {
        uint32_t v = static_cast<uint32_t>(data[i]) << 16;
        if (i + 1 < data.size()) {
            v |= static_cast<uint32_t>(data[i + 1]) << 8;
        }
        out.push_back(kBase64UrlAlphabet[(v >> 18) & 0x3F]);
        out.push_back(kBase64UrlAlphabet[(v >> 12) & 0x3F]);
        if (i + 1 < data.size()) {
            out.push_back(kBase64UrlAlphabet[(v >> 6) & 0x3F]);
        }
    }
    return out;
}

bool base64url_decode(const std::string& text, std::vector<uint8_t>& out) {
    out.clear();
    if (text.empty() || text.size() > kMaxSerialText) {
        return false;
    }
    int buffer = 0;
    int bits = 0;
    for (char c : text) {
        if (c == '=') {
            continue;
        }
        int value = -1;
        if (c >= 'A' && c <= 'Z') value = c - 'A';
        else if (c >= 'a' && c <= 'z') value = c - 'a' + 26;
        else if (c >= '0' && c <= '9') value = c - '0' + 52;
        else if (c == '-' || c == '+') value = 62;
        else if (c == '_' || c == '/') value = 63;
        if (value < 0) {
            return false;
        }
        buffer = (buffer << 6) | value;
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out.push_back(static_cast<uint8_t>((buffer >> bits) & 0xFF));
        }
    }
    return true;
}

bool constant_time_equal(std::span<const uint8_t> a,
                         std::span<const uint8_t> b) {
    if (a.size() != b.size()) {
        return false;
    }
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
    size_t length = std::min<size_t>(value.size(), 0xFFFFU);
    append_u16(out, static_cast<uint16_t>(length));
    out.insert(out.end(), value.begin(), value.begin() + static_cast<std::ptrdiff_t>(length));
}

void append_blob(std::vector<uint8_t>& out, std::span<const uint8_t> bytes) {
    size_t length = std::min<size_t>(bytes.size(), 0xFFU);
    append_u8(out, static_cast<uint8_t>(length));
    out.insert(out.end(), bytes.begin(), bytes.begin() + static_cast<std::ptrdiff_t>(length));
}

bool read_date(std::span<const uint8_t> data, size_t& cursor, Date& date) {
    if (cursor + 4 > data.size()) return false;
    date.year = read_u16(data, cursor);
    date.month = read_u8(data, cursor + 2);
    date.day = read_u8(data, cursor + 3);
    cursor += 4;
    return true;
}

bool read_string(std::span<const uint8_t> data, size_t& cursor,
                 std::string& value) {
    if (cursor + 2 > data.size()) return false;
    uint16_t length = read_u16(data, cursor);
    cursor += 2;
    if (length > data.size() - cursor) return false;
    value.assign(reinterpret_cast<const char*>(data.data() + cursor), length);
    cursor += length;
    return true;
}

bool read_blob(std::span<const uint8_t> data, size_t& cursor,
               std::vector<uint8_t>& value) {
    if (cursor + 1 > data.size()) return false;
    uint8_t length = data[cursor++];
    if (length > data.size() - cursor) return false;
    value.assign(data.begin() + static_cast<std::ptrdiff_t>(cursor),
                 data.begin() + static_cast<std::ptrdiff_t>(cursor + length));
    cursor += length;
    return true;
}

bool compare_date(const Date& a, const Date& b) {
    if (a.year != b.year) return a.year < b.year;
    if (a.month != b.month) return a.month < b.month;
    return a.day < b.day;
}

}  // namespace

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
    Date date;
    date.year = static_cast<uint16_t>(local.tm_year + 1900);
    date.month = static_cast<uint8_t>(local.tm_mon + 1);
    date.day = static_cast<uint8_t>(local.tm_mday);
    return date;
}

namespace {

std::vector<uint8_t> encode_serial_payload(const SerialSpec& spec) {
    std::vector<uint8_t> payload;
    payload.reserve(128 + spec.user_name.size() + spec.email.size() +
                    spec.required_hwid.size() + spec.user_data.size());
    append_u8(payload, 'T');
    append_u8(payload, 'J');
    append_u8(payload, 'L');
    append_u8(payload, '1');
    append_u8(payload, 1);  // version
    append_u8(payload, 0);  // flags
    append_date(payload, spec.expire);
    append_date(payload, spec.max_build);
    append_u32(payload, static_cast<uint32_t>(spec.running_time));
    append_string(payload, spec.user_name);
    append_string(payload, spec.email);
    append_string(payload, spec.required_hwid);
    append_blob(payload, spec.user_data);
    return payload;
}

bool validate_serial_payload(std::span<const uint8_t> payload,
                             const std::string& current_hwid,
                             const Date& build_date, int elapsed_minutes,
                             SerialData& out) {
    if (payload.size() < 16 || payload[0] != 'T' || payload[1] != 'J' ||
        payload[2] != 'L' || payload[3] != '1' || payload[4] != 1) {
        out.state = SERIAL_STATE_FLAG_CORRUPTED;
        return false;
    }
    size_t cursor = 6;
    if (!read_date(payload, cursor, out.expire) ||
        !read_date(payload, cursor, out.max_build) ||
        cursor + 4 > payload.size()) {
        out.state = SERIAL_STATE_FLAG_CORRUPTED;
        return false;
    }
    out.running_time = static_cast<int32_t>(read_u32(payload, cursor));
    cursor += 4;
    if (!read_string(payload, cursor, out.user_name) ||
        !read_string(payload, cursor, out.email) ||
        !read_string(payload, cursor, out.required_hwid) ||
        !read_blob(payload, cursor, out.user_data) || cursor != payload.size()) {
        out.state = SERIAL_STATE_FLAG_CORRUPTED;
        return false;
    }
    int state = SERIAL_STATE_SUCCESS;
    Date today = current_date();
    if (date_is_set(out.expire) && compare_date(out.expire, today)) {
        state |= SERIAL_STATE_FLAG_DATE_EXPIRED;
    }
    if (date_is_set(out.max_build) && date_is_set(build_date) &&
        compare_date(out.max_build, build_date)) {
        state |= SERIAL_STATE_FLAG_MAX_BUILD_EXPIRED;
    }
    if (out.running_time > 0 && elapsed_minutes >= out.running_time) {
        state |= SERIAL_STATE_FLAG_RUNNING_TIME_OVER;
    }
    if (!out.required_hwid.empty() &&
        out.required_hwid != current_hwid) {
        state |= SERIAL_STATE_FLAG_BAD_HWID;
    }
    out.state = state;
    return state == SERIAL_STATE_SUCCESS;
}

bool split_serial(const std::string& serial, const char* prefix,
                  std::vector<uint8_t>& payload,
                  std::vector<uint8_t>& signature) {
    size_t prefix_length = std::strlen(prefix);
    if (serial.size() > kMaxSerialText ||
        serial.compare(0, prefix_length, prefix) != 0) {
        return false;
    }
    size_t first = prefix_length;
    size_t second = serial.find('.', first);
    if (second == std::string::npos ||
        serial.find('.', second + 1) != std::string::npos) {
        return false;
    }
    return base64url_decode(serial.substr(first, second - first), payload) &&
           base64url_decode(serial.substr(second + 1), signature);
}

}  // namespace

std::string create_serial(const SerialSpec& spec,
                          std::span<const uint8_t> secret) {
    if (secret.empty()) {
        throw Error("license secret is empty");
    }
    std::vector<uint8_t> payload = encode_serial_payload(spec);
    std::array<uint8_t, 32> mac = crypto::hmac_sha256(secret, payload);
    return "TJ1." + base64url_encode(payload) + "." +
           base64url_encode(std::span<const uint8_t>(mac.data(), mac.size()));
}

std::string create_serial_ed25519(const SerialSpec& spec,
                                  const ed25519::Seed& seed) {
    std::vector<uint8_t> payload = encode_serial_payload(spec);
    ed25519::PublicKey public_key = ed25519::public_key_from_seed(seed);
    ed25519::Signature signature = ed25519::sign(payload, seed, public_key);
    return "TJE1." + base64url_encode(payload) + "." +
           base64url_encode(
               std::span<const uint8_t>(signature.data(), signature.size()));
}

bool verify_serial(const std::string& serial,
                   std::span<const uint8_t> secret,
                   const std::string& current_hwid,
                   const Date& build_date,
                   int elapsed_minutes,
                   SerialData& out) {
    out = SerialData{};
    out.state = SERIAL_STATE_FLAG_INVALID;
    if (secret.empty()) {
        return false;
    }
    std::vector<uint8_t> payload;
    std::vector<uint8_t> mac;
    if (!split_serial(serial, "TJ1.", payload, mac)) {
        out.state = SERIAL_STATE_FLAG_INVALID;
        return false;
    }
    std::array<uint8_t, 32> expected = crypto::hmac_sha256(secret, payload);
    if (!constant_time_equal(
            std::span<const uint8_t>(mac.data(), mac.size()),
            std::span<const uint8_t>(expected.data(), expected.size()))) {
        return false;
    }
    return validate_serial_payload(payload, current_hwid, build_date,
                                   elapsed_minutes, out);
}

bool verify_serial_ed25519(const std::string& serial,
                           const ed25519::PublicKey& public_key,
                           const std::string& current_hwid,
                           const Date& build_date,
                           int elapsed_minutes,
                           SerialData& out) {
    out = SerialData{};
    out.state = SERIAL_STATE_FLAG_INVALID;
    std::vector<uint8_t> payload;
    std::vector<uint8_t> signature_bytes;
    if (!split_serial(serial, "TJE1.", payload, signature_bytes)) {
        out.state = SERIAL_STATE_FLAG_INVALID;
        return false;
    }
    if (signature_bytes.size() != 64) {
        return false;
    }
    ed25519::Signature signature{};
    std::memcpy(signature.data(), signature_bytes.data(), signature.size());
    if (!ed25519::verify(payload, signature, public_key)) {
        return false;
    }
    return validate_serial_payload(payload, current_hwid, build_date,
                                   elapsed_minutes, out);
}

std::string current_hwid() {
    std::string raw = "TJHWID-v1:";
    raw += platform::hardware_identifier();
    std::array<uint8_t, 32> digest = crypto::sha256(
        std::span<const uint8_t>(reinterpret_cast<const uint8_t*>(raw.data()),
                                 raw.size()));
    return hex_encode(std::span<const uint8_t>(digest.data(), digest.size()));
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
    if ((text.size() % 2) != 0) {
        return false;
    }
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    bytes.reserve(text.size() / 2);
    for (size_t i = 0; i < text.size(); i += 2) {
        int high = nibble(text[i]);
        int low = nibble(text[i + 1]);
        if (high < 0 || low < 0) {
            return false;
        }
        bytes.push_back(static_cast<uint8_t>((high << 4) | low));
    }
    return true;
}

}  // namespace tajimari::license
