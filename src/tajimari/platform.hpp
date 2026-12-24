#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace tajimari::platform {

// Returns the canonical path of the currently running executable.
std::string executable_path(const std::string& fallback);

std::vector<uint8_t> read_file(const std::string& path);
void write_file(const std::string& path, std::span<const uint8_t> bytes);
void make_executable(const std::string& path);

// A fresh temporary directory owned by this process.
std::string make_temp_directory();

// Loads an executable image as a native module for VM native-call execution.
struct LoadedImage {
    void* handle = nullptr;
    uint64_t host_base = 0;
};

LoadedImage load_image(const std::string& path, uint64_t target_image_base);
void unload_image(LoadedImage& image);

// Runs an executable directly (not through a shell) and returns its exit status.
int spawn_process(const std::string& executable_path,
                  const std::vector<std::string>& arguments);

// Best-effort debugger/tracer check. Supported on Windows and Linux; macOS
// returns false because there is no portable non-invasive check in this layer.
bool debugger_present();

}  // namespace tajimari::platform
