#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace tajimari::cli {

// Run the CLI commands. self_image is the current Tajimari executable image
// (used as the shell template when packing); self_path is its canonical path.
int run(const std::vector<std::string>& arguments,
         std::span<const uint8_t> self_image,
         const std::string& self_path);

}  // namespace tajimari::cli
