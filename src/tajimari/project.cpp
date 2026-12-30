#include "tajimari/project.hpp"

#include <algorithm>
#include <cstring>
#include <sstream>
#include <string>
#include <vector>

#include "tajimari/archive.hpp"
#include "tajimari/base.hpp"
#include "tajimari/crypto.hpp"
#include "tajimari/license.hpp"
#include "tajimari/platform.hpp"
#include "tajimari/runtime_config.hpp"

namespace tajimari::project {

namespace {

std::string mode_to_string(targetvm::ProtectionMode mode) {
    switch (mode) {
        case targetvm::ProtectionMode::Native: return "native";
        case targetvm::ProtectionMode::Mutation: return "mutation";
        case targetvm::ProtectionMode::Virtualization: return "virtualization";
        case targetvm::ProtectionMode::Ultra: return "ultra";
    }
    return "virtualization";
}

targetvm::ProtectionMode parse_mode(const std::string& s) {
    if (s == "native") return targetvm::ProtectionMode::Native;
    if (s == "mutation") return targetvm::ProtectionMode::Mutation;
    if (s == "virtualization") return targetvm::ProtectionMode::Virtualization;
    if (s == "ultra") return targetvm::ProtectionMode::Ultra;
    throw Error("invalid protection mode in project file: " + s);
}

bool parse_bool(const std::string& s) {
    if (s == "1" || s == "true" || s == "yes") return true;
    if (s == "0" || s == "false" || s == "no") return false;
    throw Error("invalid boolean in project file: " + s);
}

std::array<uint8_t, 32> parse_hex32_proj(const std::string& hex,
                                         const std::string& field) {
    std::vector<uint8_t> raw;
    if (!license::hex_decode(hex, raw) || raw.size() != 32) {
        throw Error("invalid 64-hex value for project field: " + field);
    }
    std::array<uint8_t, 32> out{};
    std::memcpy(out.data(), raw.data(), 32);
    return out;
}

std::string escape_value(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        if (c == '\\') out += "\\\\";
        else if (c == '\n') out += "\\n";
        else if (c == '\r') out += "\\r";
        else if (c == '|') out += "\\p";
        else out.push_back(c);
    }
    return out;
}

std::string unescape_value(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '\\' && i + 1 < s.size()) {
            const char n = s[++i];
            if (n == '\\') out.push_back('\\');
            else if (n == 'n') out.push_back('\n');
            else if (n == 'r') out.push_back('\r');
            else if (n == 'p') out.push_back('|');
            else out.push_back(n);
        } else {
            out.push_back(s[i]);
        }
    }
    return out;
}

std::vector<std::string> split_pipe(const std::string& s) {
    std::vector<std::string> parts;
    size_t start = 0;
    while (start <= s.size()) {
        size_t pos = s.find('|', start);
        if (pos == std::string::npos) {
            parts.push_back(unescape_value(s.substr(start)));
            break;
        }
        parts.push_back(unescape_value(s.substr(start, pos - start)));
        start = pos + 1;
    }
    return parts;
}

}  // namespace

void save_project(const std::string& path,
                  const packager::PackRequest& req) {
    std::ostringstream out;
    out << "[tajimari-project]\n";
    out << "version=1\n";
    if (!req.input_path.empty()) out << "input=" << escape_value(req.input_path) << "\n";
    if (!req.output_path.empty()) out << "output=" << escape_value(req.output_path) << "\n";
    if (!req.shell_path.empty()) out << "shell=" << escape_value(req.shell_path) << "\n";
    if (!req.symbols_path.empty()) out << "symbols=" << escape_value(req.symbols_path) << "\n";
    out << "compress=" << (req.compress ? "true" : "false") << "\n";
    out << "virtualize_guard=" << (req.virtualize_guard ? "true" : "false") << "\n";
    out << "target_vm=" << (req.target_vm ? "true" : "false") << "\n";
    out << "anti_debug=" << (req.anti_debug ? "true" : "false") << "\n";
    out << "anti_vm=" << (req.anti_vm ? "true" : "false") << "\n";
    out << "memory_protection=" << (req.memory_protection ? "true" : "false") << "\n";
    out << "import_protection=" << (req.import_protection ? "true" : "false") << "\n";
    out << "string_protection=" << (req.string_protection ? "true" : "false") << "\n";
    out << "resource_protection=" << (req.resource_protection ? "true" : "false") << "\n";
    out << "in_place=" << (req.in_place ? "true" : "false") << "\n";
    out << "default_vm_mode=" << mode_to_string(req.default_vm_mode) << "\n";
    out << "vm_count=" << std::clamp<uint32_t>(req.vm_count, 1, 8) << "\n";
    if (req.seed.has_value()) {
        out << "seed=" << *req.seed << "\n";
    }
    if (req.license_secret.has_value()) {
        out << "license_secret=" << license::hex_encode(*req.license_secret) << "\n";
    }
    if (req.license_public_key.has_value()) {
        out << "license_public_key=" << license::hex_encode(*req.license_public_key) << "\n";
    }
    if (req.lock_key.has_value()) {
        out << "lock_key=" << license::hex_encode(*req.lock_key) << "\n";
    }
    if (!req.watermark.empty()) {
        out << "watermark=" << license::hex_encode(req.watermark) << "\n";
    }
    for (const auto& h : req.revoked_serial_hashes) {
        out << "revoke_hash=" << license::hex_encode(h) << "\n";
    }
    for (const auto& [name, vpath] : req.virtual_files) {
        out << "virtual_file=" << escape_value(name) << "|" << escape_value(vpath) << "\n";
    }
    for (const targetvm::FunctionRule& r : req.function_rules) {
        out << "function=0x" << hex_u64(r.address) << "|" << mode_to_string(r.mode)
            << "|" << (r.lock_to_key ? "1" : "0") << "\n";
    }
    for (const std::string& name : req.selected_function_names) {
        out << "virtualize_name=" << escape_value(name) << "\n";
    }
    for (const std::string& name : req.mutate_function_names) {
        out << "mutate_name=" << escape_value(name) << "\n";
    }
    for (const std::string& name : req.ultra_function_names) {
        out << "ultra_name=" << escape_value(name) << "\n";
    }
    for (const std::string& name : req.lock_function_names) {
        out << "lock_name=" << escape_value(name) << "\n";
    }

    const std::string text = out.str();
    platform::write_file(
        path, std::span<const uint8_t>(
                  reinterpret_cast<const uint8_t*>(text.data()), text.size()));
}

packager::PackRequest load_project(const std::string& path) {
    const std::vector<uint8_t> raw = platform::read_file(path);
    std::string text(reinterpret_cast<const char*>(raw.data()), raw.size());
    if (text.size() >= 3 &&
        static_cast<unsigned char>(text[0]) == 0xEF &&
        static_cast<unsigned char>(text[1]) == 0xBB &&
        static_cast<unsigned char>(text[2]) == 0xBF) {
        text.erase(0, 3);
    }
    std::istringstream in(text);

    packager::PackRequest req;
    std::string line;
    bool saw_header = false;
    while (std::getline(in, line)) {
        while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) {
            line.pop_back();
        }
        if (line.empty() || line[0] == '#' || line[0] == ';') continue;
        if (line == "[tajimari-project]") {
            saw_header = true;
            continue;
        }
        const size_t eq = line.find('=');
        if (eq == std::string::npos) {
            throw Error("malformed line in project file: " + line);
        }
        const std::string key = line.substr(0, eq);
        const std::string val = line.substr(eq + 1);

        if (key == "version") {
            if (val != "1") throw Error("unsupported project version: " + val);
        } else if (key == "input") {
            req.input_path = unescape_value(val);
        } else if (key == "output") {
            req.output_path = unescape_value(val);
        } else if (key == "shell") {
            req.shell_path = unescape_value(val);
        } else if (key == "symbols") {
            req.symbols_path = unescape_value(val);
        } else if (key == "compress") {
            req.compress = parse_bool(val);
        } else if (key == "virtualize_guard") {
            req.virtualize_guard = parse_bool(val);
        } else if (key == "target_vm") {
            req.target_vm = parse_bool(val);
        } else if (key == "anti_debug") {
            req.anti_debug = parse_bool(val);
        } else if (key == "anti_vm") {
            req.anti_vm = parse_bool(val);
        } else if (key == "memory_protection") {
            req.memory_protection = parse_bool(val);
        } else if (key == "import_protection") {
            req.import_protection = parse_bool(val);
        } else if (key == "string_protection") {
            req.string_protection = parse_bool(val);
        } else if (key == "resource_protection") {
            req.resource_protection = parse_bool(val);
        } else if (key == "in_place") {
            req.in_place = parse_bool(val);
        } else if (key == "default_vm_mode") {
            req.default_vm_mode = parse_mode(val);
        } else if (key == "vm_count") {
            const uint64_t n = std::stoull(val);
            if (n < 1 || n > 8) throw Error("project vm_count must be 1..8");
            req.vm_count = static_cast<uint32_t>(n);
        } else if (key == "seed") {
            req.seed = std::stoull(val, nullptr, 0);
        } else if (key == "license_secret") {
            req.license_secret = parse_hex32_proj(val, key);
        } else if (key == "license_public_key") {
            req.license_public_key = parse_hex32_proj(val, key);
        } else if (key == "lock_key") {
            req.lock_key = parse_hex32_proj(val, key);
        } else if (key == "watermark") {
            std::vector<uint8_t> wm;
            if (!license::hex_decode(val, wm)) {
                throw Error("invalid hex watermark in project file");
            }
            req.watermark = std::move(wm);
        } else if (key == "revoke_hash") {
            req.revoked_serial_hashes.push_back(parse_hex32_proj(val, key));
        } else if (key == "virtual_file") {
            auto parts = split_pipe(val);
            if (parts.size() != 2 || parts[0].empty() || parts[1].empty()) {
                throw Error("invalid virtual_file entry in project file");
            }
            req.virtual_files.emplace_back(parts[0], parts[1]);
        } else if (key == "function") {
            auto parts = split_pipe(val);
            if (parts.size() != 3) {
                throw Error("invalid function entry in project file");
            }
            targetvm::FunctionRule rule;
            rule.address = std::stoull(parts[0], nullptr, 0);
            rule.mode = parse_mode(parts[1]);
            rule.lock_to_key = parse_bool(parts[2]);
            req.function_rules.push_back(rule);
        } else if (key == "virtualize_name") {
            req.selected_function_names.push_back(unescape_value(val));
        } else if (key == "mutate_name") {
            req.mutate_function_names.push_back(unescape_value(val));
        } else if (key == "ultra_name") {
            req.ultra_function_names.push_back(unescape_value(val));
        } else if (key == "lock_name") {
            req.lock_function_names.push_back(unescape_value(val));
        }
    }
    if (!saw_header) {
        throw Error("file is not a valid .tjproj project: " + path);
    }
    return req;
}

std::vector<uint8_t> parse_watermark_spec(const std::string& spec) {
    if (spec.empty()) {
        throw Error("watermark specification is empty");
    }
    if (spec.rfind("hex:", 0) == 0) {
        std::vector<uint8_t> raw;
        if (!license::hex_decode(spec.substr(4), raw) || raw.empty()) {
            throw Error("invalid hex watermark: " + spec);
        }
        return raw;
    }
    return std::vector<uint8_t>(spec.begin(), spec.end());
}

WatermarkScanResult scan_watermark(
    std::span<const uint8_t> file_bytes,
    std::span<const uint8_t> expected_watermark) {
    WatermarkScanResult res;

    // 1. Check packed Tajimari archive runtime trailer (`TJRT` v4).
    if (const auto footer_opt = pack::parse_footer(file_bytes);
        footer_opt.has_value()) {
        try {
            const pack::Unpacked unpacked = pack::unpack(file_bytes);
            const runtime::Extracted extracted =
                runtime::extract_config(unpacked.payload);
            if (!extracted.config.watermark.empty()) {
                res.found = true;
                res.watermark = extracted.config.watermark;
                res.location = "archive-trailer";
                if (!expected_watermark.empty()) {
                    res.matched_expected =
                        res.watermark.size() == expected_watermark.size() &&
                        std::equal(res.watermark.begin(), res.watermark.end(),
                                   expected_watermark.begin());
                }
                return res;
            }
        } catch (...) {
        }
    }

    // 2. Scan raw/in-place binaries for an embedded obfuscated watermark record:
    //    [8-byte derived marker][u16 len][obfuscated bytes][u32 fnv32]
    const std::string marker_seed = "TJ-in-place-watermark-v1";
    const auto marker_hash = crypto::sha256(std::span<const uint8_t>(
        reinterpret_cast<const uint8_t*>(marker_seed.data()),
        marker_seed.size()));
    for (size_t i = 0; i + 14 <= file_bytes.size(); ++i) {
        if (std::memcmp(file_bytes.data() + i, marker_hash.data(), 8) != 0) {
            continue;
        }
        const uint16_t len = read_u16(file_bytes, i + 8, "watermark len");
        if (len == 0 || len > 4096 || i + 14 + len > file_bytes.size()) {
            continue;
        }
        std::vector<uint8_t> decoded(len);
        for (size_t j = 0; j < len; ++j) {
            decoded[j] = static_cast<uint8_t>(
                file_bytes[i + 10 + j] ^
                marker_hash[(8 + j) % marker_hash.size()] ^
                static_cast<uint8_t>(j * 0x5DU));
        }
        const uint32_t stored_crc =
            read_u32(file_bytes, i + 10 + len, "watermark crc");
        const uint32_t calc_crc = static_cast<uint32_t>(fnv1a64(decoded));
        if (stored_crc == calc_crc) {
            res.found = true;
            res.watermark = std::move(decoded);
            res.location = "embedded@0x" + hex_u64(i);
            if (!expected_watermark.empty()) {
                res.matched_expected =
                    res.watermark.size() == expected_watermark.size() &&
                    std::equal(res.watermark.begin(), res.watermark.end(),
                               expected_watermark.begin());
            }
            return res;
        }
    }
    return res;
}

}  // namespace tajimari::project
