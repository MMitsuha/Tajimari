#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <vector>

namespace tajimari::platform {

// Returns process command-line arguments encoded as UTF-8.
std::vector<std::string> command_line_arguments(int argc, char** argv);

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
    bool manually_mapped = false;
};

LoadedImage load_image(const std::string& path, uint64_t target_image_base);
// Loads an executable image directly from memory (zero plaintext temp file on
// disk): on Windows uses the manual PE64 mapper; on Linux uses memfd_create +
// /proc/self/fd/<fd>. Returns an empty handle when unsupported or unavailable
// so the caller can fall back to load_image().
LoadedImage load_image_from_memory(std::span<const uint8_t> image_bytes,
                                   uint64_t target_image_base);
void unload_image(LoadedImage& image);

// Runs an executable directly (not through a shell) and returns its exit status.
int spawn_process(const std::string& executable_path,
                  const std::vector<std::string>& arguments);

// Re-signs an executable with an ad-hoc signature on macOS (no-op on other
// platforms). Needed after scrubbing code from the payload because Apple
// Silicon requires valid code signatures for execution, and used when packing
// to replace the stub's default signing identifier with the target's name.
void ad_hoc_sign(const std::string& path, const std::string& identifier = {});

// Executable memory used for per-protection generated native handler stubs
// and native callback trampolines. Returns nullptr when executable memory is
// unavailable. The mapping is writable between allocate_executable_code and
// seal_executable_code; set_executable_code_writable toggles write access for
// lazily appended stubs.
void* allocate_executable_code(size_t size);
void seal_executable_code(void* address, size_t size);
void set_executable_code_writable(void* address, size_t size, bool writable);
void free_executable_code(void* address, size_t size);

// Queries the host virtual-memory region containing `address`. Used by the
// native bridge to safely locate callback pointers embedded in structures
// passed to native libraries. Returns false for unmapped or inaccessible
// addresses.
struct MemoryRegionInfo {
    uint64_t base = 0;
    uint64_t size = 0;
    bool readable = false;
    bool writable = false;
    bool executable = false;
};

bool query_memory_region(const void* address, MemoryRegionInfo* region);

// Copies up to `size` bytes from `source` into `destination` using an
// OS-level read primitive, returning the number of bytes successfully copied.
// Unmapped pages produce a short/zero result rather than a signal or an
// instrumented out-of-bounds read; used by the structure scanner.
size_t safe_read_memory(const void* source, void* destination, size_t size);

// Returns the host thread-local storage / TEB base address used to emulate
// x86-64 segment-override accesses (for example Linux `fs:[0x28]` stack
// canaries and Windows x64 `gs:[offset]` TEB accesses).
uint64_t thread_local_base();

// Temporarily grants write access to the pages covering [address, address+size)
// so the native bridge can patch read-only data structures for the duration
// of a native call. If the pages are already writable the returned scope is a
// no-op. On success, `end_memory_write` restores the original protection.
struct MemoryWriteScope {
    void* address = nullptr;
    size_t size = 0;
    uint64_t previous_protection = 0;
};

bool begin_memory_write(void* address, size_t size, MemoryWriteScope* scope);
void end_memory_write(const MemoryWriteScope& scope);

// Raw platform machine identifier (UUID / machine-id / computer name) used by
// the licensing runtime to derive a stable HWID. Never empty.
std::string hardware_identifier();

// Best-effort debugger/tracer check across Windows, macOS, and Linux.
bool debugger_present();

// Best-effort virtualization/hypervisor detection used by --anti-vm.
bool virtual_machine_present();

}  // namespace tajimari::platform
