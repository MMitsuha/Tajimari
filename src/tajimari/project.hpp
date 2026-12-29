#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "tajimari/packager.hpp"

namespace tajimari::project {

// Saves a PackRequest configuration (input/output paths, protection flags,
// external symbols, license keys, revocation list, watermark, virtual files,
// and per-function rules) to a human-readable UTF-8 `.tjproj` file.
void save_project(const std::string& path, const packager::PackRequest& request);

// Loads a `.tjproj` project file back into a PackRequest.
packager::PackRequest load_project(const std::string& path);

// Parses a CLI/GUI watermark specification:
//   "hex:<even-hex-bytes>" -> raw bytes
//   "<utf8-text>"          -> UTF-8 bytes
std::vector<uint8_t> parse_watermark_spec(const std::string& spec);

struct WatermarkScanResult {
    bool found = false;
    bool matched_expected = false;
    std::vector<uint8_t> watermark;
    std::string location;
};

// Scans a protected executable (either Tajimari archive `TJRT` v4 trailer or
// an in-place injected binary) for an embedded watermark. If
// `expected_watermark` is non-empty, sets `matched_expected` accordingly.
WatermarkScanResult scan_watermark(
    std::span<const uint8_t> file_bytes,
    std::span<const uint8_t> expected_watermark = {});

}  // namespace tajimari::project
