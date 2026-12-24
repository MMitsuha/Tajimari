#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace tajimari::shell {

// Runs a protected executable whose image contains a Tajimari footer. The
// payload is unpacked into a temporary directory and launched with all
// arguments forwarded unchanged.
int execute_packed(std::span<const uint8_t> self_image,
                   const std::vector<std::string>& argv);

}  // namespace tajimari::shell
