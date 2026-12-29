#include "tajimari/platform.hpp"

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <mutex>
#include <string>
#include <system_error>
#include <unordered_map>
#include <vector>

#include "tajimari/base.hpp"

#ifdef _WIN32
#include <windows.h>
#include <intrin.h>
#else
#include <dlfcn.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>
#if defined(__APPLE__)
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <sys/proc.h>
#include <sys/sysctl.h>
#else
#include <link.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#endif
#endif

namespace tajimari::platform {

namespace {

#ifdef _WIN32
std::wstring to_wide(const std::string& text) {
    const int length = static_cast<int>(text.size());
    const int needed = MultiByteToWideChar(CP_UTF8, 0, text.data(), length, nullptr, 0);
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    if (needed > 0) {
        MultiByteToWideChar(CP_UTF8, 0, text.data(), length, wide.data(), needed);
    }
    return wide;
}

std::string from_wide(const std::wstring& wide) {
    const int length = static_cast<int>(wide.size());
    const int needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), length, nullptr, 0,
                                           nullptr, nullptr);
    std::string narrow(static_cast<size_t>(needed), '\0');
    if (needed > 0) {
        WideCharToMultiByte(CP_UTF8, 0, wide.data(), length, narrow.data(), needed,
                            nullptr, nullptr);
    }
    return narrow;
}

std::wstring quote_windows_argument(const std::wstring& argument) {
    std::wstring result;
    result.push_back(L'"');
    size_t backslashes = 0;
    for (wchar_t ch : argument) {
        if (ch == L'\\') {
            ++backslashes;
        } else if (ch == L'"') {
            result.append(backslashes * 2 + 1, L'\\');
            result.push_back(L'"');
            backslashes = 0;
        } else {
            result.append(backslashes, L'\\');
            result.push_back(ch);
            backslashes = 0;
        }
    }
    result.append(backslashes * 2, L'\\');
    result.push_back(L'"');
    return result;
}
#else
std::string canonical_path(const std::string& path, bool weakly = false) {
    std::error_code error;
    const auto resolved = weakly ? std::filesystem::weakly_canonical(path, error)
                                 : std::filesystem::canonical(path, error);
    return error ? path : resolved.string();
}

int fork_exec_wait(const char* path, char* const argv[],
                   bool silence_output, const char* context) {
    (void)context;
    const pid_t pid = ::fork();
    if (pid < 0) {
        throw Error(TAJIMARI_MSG(std::string("fork failed") + context));
    }
    if (pid == 0) {
        if (silence_output) {
            const int null_fd = ::open("/dev/null", O_WRONLY);
            if (null_fd >= 0) {
                ::dup2(null_fd, STDOUT_FILENO);
                ::dup2(null_fd, STDERR_FILENO);
                ::close(null_fd);
            }
        }
        ::execv(path, argv);
        _exit(127);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            throw Error(TAJIMARI_MSG(std::string("waitpid failed") + context));
        }
    }
    return status;
}
#endif

#if defined(__linux__)
// glibc rejects dlopen() on PIE executables because of DF_1_PIE. The target
// payload is already a temporary copy, so clear that flag to allow loading it
// as a native module for target-VM execution.
void clear_elf_pie_flag(const std::string& path) {
    try {
        std::vector<uint8_t> data = read_file(path);
        if (data.size() < 64 || data[4] != 2 || data[5] != 1) {
            return;
        }
        const std::span<const uint8_t> view(data);
        const uint64_t phoff = read_u64(view, 32, "ELF phoff");
        const uint16_t phentsize = read_u16(view, 54, "ELF phentsize");
        const uint16_t phnum = read_u16(view, 56, "ELF phnum");
        if (phentsize < 56 || phoff > data.size()) {
            return;
        }
        for (uint16_t i = 0; i < phnum; ++i) {
            const uint64_t ph = phoff + static_cast<uint64_t>(i) * phentsize;
            if (ph > data.size() || 56 > data.size() - ph) {
                return;
            }
            if (read_u32(view, static_cast<size_t>(ph), "ELF p_type") != 2) {  // PT_DYNAMIC
                continue;
            }
            const uint64_t offset = read_u64(view, static_cast<size_t>(ph + 8), "ELF p_offset");
            const uint64_t filesz = read_u64(view, static_cast<size_t>(ph + 32), "ELF p_filesz");
            if (offset > data.size()) {
                return;
            }
            const uint64_t end = filesz > data.size() - offset ? data.size() : offset + filesz;
            for (uint64_t entry = offset; entry + 16 <= end; entry += 16) {
                const int64_t tag = read_i64(view, static_cast<size_t>(entry), "ELF d_tag");
                if (tag == 0) {
                    return;
                }
                if (tag == 0x6ffffffb) {  // DT_FLAGS_1
                    const uint64_t value = read_u64(view, static_cast<size_t>(entry + 8), "ELF d_val");
                    const uint64_t cleared = value & ~0x08000000ULL;  // DF_1_PIE
                    if (cleared != value) {
                        for (int b = 0; b < 8; ++b) {
                            data[static_cast<size_t>(entry + 8 + b)] =
                                static_cast<uint8_t>((cleared >> (b * 8)) & 0xFF);
                        }
                        write_file(path, data);
                    }
                    return;
                }
            }
            return;
        }
    } catch (...) {
    }
}
#endif

#if defined(__APPLE__)
std::string sysctl_string(const char* name) {
    char buffer[128] = {0};
    size_t size = sizeof(buffer) - 1;
    if (::sysctlbyname(name, buffer, &size, nullptr, 0) != 0 || size == 0) {
        return {};
    }
    buffer[std::min(size, sizeof(buffer) - 1)] = '\0';
    return std::string(buffer);
}
#endif

#if !defined(_WIN32) && !defined(__APPLE__)
std::string read_first_line(const char* path) {
    std::ifstream file(path);
    std::string line;
    if (!file || !std::getline(file, line)) {
        return {};
    }
    while (!line.empty() &&
           (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) {
        line.pop_back();
    }
    return line;
}
#endif

#if defined(_WIN32) || defined(__APPLE__) || defined(__linux__)
bool cpuid_hypervisor_bit() {
#if defined(_WIN32) && (defined(_M_X64) || defined(_M_IX86))
    int regs[4] = {0, 0, 0, 0};
    __cpuid(regs, 1);
    return (regs[2] & (1 << 31)) != 0;
#elif !defined(_WIN32) && (defined(__x86_64__) || defined(__i386__))
    unsigned int eax = 1, ebx = 0, ecx = 0, edx = 0;
    __asm__ __volatile__("cpuid"
                         : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         :
                         : "memory");
    return (ecx & (1U << 31)) != 0;
#else
    return false;
#endif
}
#endif

struct PageWriteLease {
    size_t refcount = 0;
    uint64_t previous_protection = 0;
};

struct MemoryWriteState {
    std::mutex mutex;
    uint64_t next_scope_id = 1;
    std::unordered_map<uint64_t, PageWriteLease> pages;
    std::unordered_map<uint64_t, std::vector<uint64_t>> scopes;
};

MemoryWriteState& memory_write_state() {
    // Heap-allocated so delayed atexit/destructor callbacks can still safely
    // acquire or release write scopes during process shutdown.
    static auto* state = new MemoryWriteState();
    return *state;
}

uint64_t host_page_size() {
#ifdef _WIN32
    SYSTEM_INFO sys_info{};
    GetSystemInfo(&sys_info);
    return sys_info.dwPageSize > 0 ? static_cast<uint64_t>(sys_info.dwPageSize) : 4096ULL;
#else
    const long value = ::sysconf(_SC_PAGESIZE);
    return value > 0 ? static_cast<uint64_t>(value) : 4096ULL;
#endif
}

bool set_page_protection(uint64_t page_address, uint64_t page_size,
                         uint64_t protection, uint64_t* previous_out) {
    auto* ptr = reinterpret_cast<void*>(static_cast<uintptr_t>(page_address));
#ifdef _WIN32
    DWORD previous = 0;
    if (!VirtualProtect(ptr, static_cast<SIZE_T>(page_size),
                        static_cast<DWORD>(protection), &previous)) {
        return false;
    }
    if (previous_out != nullptr) {
        *previous_out = static_cast<uint64_t>(previous);
    }
    return true;
#else
    (void)previous_out;
    return ::mprotect(ptr, static_cast<size_t>(page_size), static_cast<int>(protection)) == 0;
#endif
}

void release_leased_pages_locked(MemoryWriteState& state,
                                 const std::vector<uint64_t>& pages,
                                 uint64_t page_size) {
    for (auto it = pages.rbegin(); it != pages.rend(); ++it) {
        auto pit = state.pages.find(*it);
        if (pit == state.pages.end()) {
            continue;
        }
        if (pit->second.refcount > 1) {
            --pit->second.refcount;
            continue;
        }
        const uint64_t previous = pit->second.previous_protection;
        state.pages.erase(pit);
        (void)set_page_protection(*it, page_size, previous, nullptr);
    }
}

}  // namespace

std::string executable_path(const std::string& fallback) {
#ifdef _WIN32
    std::vector<wchar_t> buffer(1024);
    for (int attempt = 0; attempt < 16; ++attempt) {
        const DWORD length = GetModuleFileNameW(
            nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (length == 0) {
            break;
        }
        if (length < buffer.size()) {
            return from_wide(std::wstring(buffer.data(), length));
        }
        buffer.resize(buffer.size() * 2);
    }
    return fallback;
#elif defined(__APPLE__)
    std::vector<char> buffer(1024);
    uint32_t size = static_cast<uint32_t>(buffer.size());
    if (_NSGetExecutablePath(buffer.data(), &size) != 0) {
        buffer.resize(size + 1);
        size = static_cast<uint32_t>(buffer.size());
        if (_NSGetExecutablePath(buffer.data(), &size) != 0) {
            return fallback;
        }
    }
    return canonical_path(std::string(buffer.data()));
#else
    std::vector<char> buffer(8192);
    for (;;) {
        const ssize_t length = ::readlink("/proc/self/exe", buffer.data(), buffer.size());
        if (length < 0) {
            return fallback;
        }
        if (static_cast<size_t>(length) < buffer.size()) {
            return canonical_path(std::string(buffer.data(), static_cast<size_t>(length)));
        }
        buffer.resize(buffer.size() * 2);
    }
#endif
}

std::vector<uint8_t> read_file(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw Error(TAJIMARI_MSG("cannot open file: " + path));
    }
    input.seekg(0, std::ios::end);
    const std::streamoff length = input.tellg();
    if (length < 0) {
        throw Error(TAJIMARI_MSG("cannot determine file size: " + path));
    }
    input.seekg(0, std::ios::beg);

    std::vector<uint8_t> bytes(static_cast<size_t>(length));
    if (length > 0) {
        input.read(reinterpret_cast<char*>(bytes.data()), length);
        if (!input) {
            throw Error(TAJIMARI_MSG("failed to read file: " + path));
        }
    }
    return bytes;
}

void write_file(const std::string& path, std::span<const uint8_t> bytes) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) {
        throw Error(TAJIMARI_MSG("cannot create file: " + path));
    }
    if (!bytes.empty()) {
        output.write(reinterpret_cast<const char*>(bytes.data()),
                     static_cast<std::streamsize>(bytes.size()));
    }
    if (!output) {
        throw Error(TAJIMARI_MSG("failed to write file: " + path));
    }
}

void make_executable(const std::string& path) {
#ifdef _WIN32
    (void)path;
#else
    if (::chmod(path.c_str(), 0755) != 0) {
        throw Error(TAJIMARI_MSG("cannot mark executable: " + path));
    }
#endif
}

std::string make_temp_directory() {
    const std::filesystem::path base = std::filesystem::temp_directory_path();
    for (int attempt = 0; attempt < 32; ++attempt) {
        const std::filesystem::path candidate =
            base / ("rt-" + hex_u64(random_u64()) + "-" + hex_u64(random_u64()));
        std::error_code error;
        if (std::filesystem::create_directory(candidate, error)) {
            return candidate.string();
        }
    }
    throw Error("failed to create a unique temporary directory");
}

LoadedImage load_image(const std::string& path, uint64_t target_image_base) {
#ifdef _WIN32
    // Manual PE64 mapper for Windows Target VM executables: maps headers and
    // sections into VirtualAlloc memory, applies IMAGE_DIRECTORY_ENTRY_BASERELOC
    // fixups, resolves IMAGE_DIRECTORY_ENTRY_IMPORT via LoadLibraryA /
    // GetProcAddress, and applies per-section page protections without relying
    // on LoadLibraryW executing scrubbed CRT entrypoints.
    try {
        const std::vector<uint8_t> raw = read_file(path);
        if (raw.size() >= 0x100 && raw[0] == 'M' && raw[1] == 'Z') {
            const uint32_t nt_off = read_u32(raw, 0x3C, "PE e_lfanew");
            if (nt_off + 0x108 <= raw.size() &&
                read_u32(raw, nt_off, "PE sig") == 0x00004550U &&
                read_u16(raw, nt_off + 24, "PE opt magic") == 0x20BU) {
                const uint16_t chars = read_u16(raw, nt_off + 22, "PE chars");
                const bool is_dll = (chars & 0x2000U) != 0;
                if (!is_dll) {
                    const uint16_t num_secs = read_u16(raw, nt_off + 6, "PE secs");
                    const uint16_t opt_sz = read_u16(raw, nt_off + 20, "PE opt sz");
                    const uint64_t img_base = read_u64(raw, nt_off + 24 + 24, "PE base");
                    const uint32_t img_size = read_u32(raw, nt_off + 24 + 56, "PE img sz");
                    const uint32_t hdr_size = read_u32(raw, nt_off + 24 + 60, "PE hdr sz");
                    void* base = VirtualAlloc(nullptr, img_size,
                                              MEM_RESERVE | MEM_COMMIT,
                                              PAGE_READWRITE);
                    if (base != nullptr) {
                        auto* dst = static_cast<uint8_t*>(base);
                        std::memcpy(dst, raw.data(),
                                    std::min<size_t>(hdr_size, raw.size()));
                        const size_t sec_table = nt_off + 24 + opt_sz;
                        for (uint16_t s = 0; s < num_secs; ++s) {
                            const size_t sh = sec_table + static_cast<size_t>(s) * 40;
                            if (sh + 40 > raw.size()) break;
                            const uint32_t va = read_u32(raw, sh + 12, "sec va");
                            const uint32_t raw_sz = read_u32(raw, sh + 16, "sec rsz");
                            const uint32_t raw_off = read_u32(raw, sh + 20, "sec roff");
                            if (raw_sz > 0 && raw_off + raw_sz <= raw.size() &&
                                va + raw_sz <= img_size) {
                                std::memcpy(dst + va, raw.data() + raw_off, raw_sz);
                            }
                        }
                        const uint64_t host_base = reinterpret_cast<uint64_t>(base);
                        // Apply base relocations (DIR64 / HIGHLOW).
                        const uint32_t num_dirs =
                            read_u32(raw, nt_off + 24 + 108, "PE dirs");
                        if (num_dirs > 5) {
                            const uint32_t rel_rva = read_u32(raw, nt_off + 24 + 152, "rel rva");
                            const uint32_t rel_sz = read_u32(raw, nt_off + 24 + 156, "rel sz");
                            const int64_t delta =
                                static_cast<int64_t>(host_base) - static_cast<int64_t>(img_base);
                            if (rel_rva != 0 && rel_sz != 0 && delta != 0 &&
                                rel_rva + rel_sz <= img_size) {
                                size_t cur = rel_rva;
                                const size_t rel_end = rel_rva + rel_sz;
                                while (cur + 8 <= rel_end) {
                                    const uint32_t page = read_u32(std::span(dst, img_size), cur);
                                    const uint32_t bsz = read_u32(std::span(dst, img_size), cur + 4);
                                    if (bsz < 8 || cur + bsz > rel_end) break;
                                    for (size_t i = 0; i < (bsz - 8) / 2; ++i) {
                                        const uint16_t e = read_u16(std::span(dst, img_size), cur + 8 + i * 2);
                                        const uint16_t ty = e >> 12;
                                        const uint32_t off = page + (e & 0xFFFU);
                                        if (ty == 10U && off + 8 <= img_size) {
                                            uint64_t v = 0;
                                            std::memcpy(&v, dst + off, 8);
                                            v = static_cast<uint64_t>(static_cast<int64_t>(v) + delta);
                                            std::memcpy(dst + off, &v, 8);
                                        }
                                    }
                                    cur += bsz;
                                }
                            }
                        }
                        // Bind PE imports (DataDirectory[1]).
                        if (num_dirs > 1) {
                            const uint32_t imp_rva = read_u32(raw, nt_off + 24 + 120, "imp rva");
                            if (imp_rva != 0 && imp_rva + 20 <= img_size) {
                                for (size_t d = imp_rva; d + 20 <= img_size; d += 20) {
                                    const uint32_t orig_ft = read_u32(std::span(dst, img_size), d);
                                    const uint32_t name_rva = read_u32(std::span(dst, img_size), d + 12);
                                    const uint32_t ft = read_u32(std::span(dst, img_size), d + 16);
                                    if (name_rva == 0 || ft == 0) break;
                                    HMODULE dll = LoadLibraryA(reinterpret_cast<const char*>(dst + name_rva));
                                    if (dll == nullptr) continue;
                                    size_t src_t = (orig_ft != 0 ? orig_ft : ft);
                                    size_t dst_t = ft;
                                    while (src_t + 8 <= img_size && dst_t + 8 <= img_size) {
                                        uint64_t thunk = 0;
                                        std::memcpy(&thunk, dst + src_t, 8);
                                        if (thunk == 0) break;
                                        FARPROC proc = nullptr;
                                        if ((thunk & (1ULL << 63)) != 0) {
                                            proc = GetProcAddress(dll, MAKEINTRESOURCEA(thunk & 0xFFFFU));
                                        } else if (thunk + 2 < img_size) {
                                            proc = GetProcAddress(
                                                dll, reinterpret_cast<const char*>(dst + thunk + 2));
                                        }
                                        uint64_t fn_addr = reinterpret_cast<uint64_t>(proc);
                                        std::memcpy(dst + dst_t, &fn_addr, 8);
                                        src_t += 8;
                                        dst_t += 8;
                                    }
                                }
                            }
                        }
                        // Apply final section protections.
                        for (uint16_t s = 0; s < num_secs; ++s) {
                            const size_t sh = sec_table + static_cast<size_t>(s) * 40;
                            if (sh + 40 > raw.size()) break;
                            const uint32_t vsz = read_u32(raw, sh + 8, "sec vsz");
                            const uint32_t va = read_u32(raw, sh + 12, "sec va");
                            const uint32_t sf = read_u32(raw, sh + 36, "sec flags");
                            if (vsz == 0 || va + vsz > img_size) continue;
                            const bool x = (sf & 0x20000000U) != 0;
                            const bool r = (sf & 0x40000000U) != 0;
                            const bool w = (sf & 0x80000000U) != 0;
                            DWORD prot = PAGE_READONLY;
                            if (x && w) prot = PAGE_EXECUTE_READWRITE;
                            else if (x) prot = PAGE_EXECUTE_READ;
                            else if (w) prot = PAGE_READWRITE;
                            else if (!r) prot = PAGE_NOACCESS;
                            DWORD prev = 0;
                            VirtualProtect(dst + va, vsz, prot, &prev);
                        }
                        FlushInstructionCache(GetCurrentProcess(), base, img_size);
                        return LoadedImage{base, host_base, true};
                    }
                }
            }
        }
    } catch (...) {
    }
    (void)target_image_base;
    HMODULE module = LoadLibraryW(to_wide(path).c_str());
    if (module == nullptr) {
        throw Error(TAJIMARI_MSG("failed to load target image (Windows error " +
                    std::to_string(GetLastError()) + ")"));
    }
    return LoadedImage{reinterpret_cast<void*>(module),
                       reinterpret_cast<uint64_t>(module), false};
#else
    const std::string wanted = canonical_path(path);
#if defined(__linux__)
    clear_elf_pie_flag(path);
#endif
    void* handle = ::dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
#ifdef TAJIMARI_STUB_BUILD
        throw Error("");
#else
        const char* message = ::dlerror();
        throw Error(std::string("failed to load target image: ") +
                    (message ? message : "dlopen error"));
#endif
    }

    uint64_t host_base = 0;
#if defined(__APPLE__)
    if (void* header_symbol = ::dlsym(handle, "__mh_execute_header")) {
        host_base = reinterpret_cast<uint64_t>(header_symbol);
    } else {
        // Fallback: identify the loaded Mach-O image by name.
        for (uint32_t i = 0; i < _dyld_image_count(); ++i) {
            const char* image_name = _dyld_get_image_name(i);
            if (image_name == nullptr) {
                continue;
            }
            if (canonical_path(image_name, true) == wanted ||
                std::string(image_name) == path) {
                if (const struct mach_header* header = _dyld_get_image_header(i)) {
                    host_base = reinterpret_cast<uint64_t>(header);
                }
                break;
            }
        }
    }
    if (host_base == 0) {
        host_base = target_image_base;
    }
#else
    struct link_map* lm = nullptr;
    if (::dlinfo(handle, RTLD_DI_LINKMAP, &lm) == 0 && lm != nullptr) {
        host_base = target_image_base + static_cast<uint64_t>(lm->l_addr);
    } else {
        struct SearchContext {
            const std::string& wanted;
            uint64_t bias = 0;
            bool found = false;
        };
        SearchContext context{wanted, 0, false};
        ::dl_iterate_phdr([](struct dl_phdr_info* info, size_t, void* data) -> int {
            auto* search = static_cast<SearchContext*>(data);
            if (info->dlpi_name == nullptr || info->dlpi_name[0] == '\0') {
                return 0;
            }
            if (canonical_path(info->dlpi_name, true) == search->wanted) {
                search->bias = static_cast<uint64_t>(info->dlpi_addr);
                search->found = true;
                return 1;
            }
            return 0;
        }, &context);
        host_base = context.found ? target_image_base + context.bias : target_image_base;
    }
#endif
    return LoadedImage{handle, host_base};
#endif
}

LoadedImage load_image_from_memory(std::span<const uint8_t> image_bytes,
                                   uint64_t target_image_base) {
#if defined(__linux__)
    if (image_bytes.empty()) return {};
#if defined(SYS_memfd_create)
    const int fd = static_cast<int>(::syscall(SYS_memfd_create, "", 1U /*MFD_CLOEXEC*/));
    if (fd < 0) return {};
    std::vector<uint8_t> mutable_bytes(image_bytes.begin(), image_bytes.end());
    // Clear DF_1_PIE in memory before writing to memfd so glibc dlopen accepts PIE.
    if (mutable_bytes.size() >= 64 && mutable_bytes[0] == 0x7F &&
        mutable_bytes[1] == 'E' && mutable_bytes[2] == 'L' &&
        mutable_bytes[3] == 'F' && mutable_bytes[4] == 2 &&
        mutable_bytes[5] == 1) {
        const uint64_t phoff = read_u64(mutable_bytes, 32, "e_phoff");
        const uint16_t phentsize = read_u16(mutable_bytes, 54, "e_phentsize");
        const uint16_t phnum = read_u16(mutable_bytes, 56, "e_phnum");
        if (phentsize >= 56 &&
            phoff + static_cast<uint64_t>(phentsize) * phnum <= mutable_bytes.size()) {
            for (uint16_t i = 0; i < phnum; ++i) {
                const size_t at = static_cast<size_t>(phoff + i * phentsize);
                if (read_u32(mutable_bytes, at, "p_type") == 2U /*PT_DYNAMIC*/) {
                    const uint64_t doff = read_u64(mutable_bytes, at + 8, "p_offset");
                    const uint64_t dsz = read_u64(mutable_bytes, at + 32, "p_filesz");
                    if (doff + dsz <= mutable_bytes.size()) {
                        for (uint64_t p = 0; p + 16 <= dsz; p += 16) {
                            const uint64_t tag = read_u64(mutable_bytes, static_cast<size_t>(doff + p), "d_tag");
                            if (tag == 0) break;
                            if (tag == 0x6ffffffbULL /*DT_FLAGS_1*/) {
                                uint64_t val = read_u64(mutable_bytes, static_cast<size_t>(doff + p + 8), "d_val");
                                val &= ~0x08000000ULL;  // clear DF_1_PIE
                                std::memcpy(mutable_bytes.data() + doff + p + 8, &val, 8);
                            }
                        }
                    }
                    break;
                }
            }
        }
    }
    size_t written = 0;
    while (written < mutable_bytes.size()) {
        const ssize_t n = ::write(fd, mutable_bytes.data() + written,
                                  mutable_bytes.size() - written);
        if (n <= 0) {
            ::close(fd);
            return {};
        }
        written += static_cast<size_t>(n);
    }
    const std::string fd_path = "/proc/self/fd/" + std::to_string(fd);
    LoadedImage loaded{};
    try {
        loaded = load_image(fd_path, target_image_base);
    } catch (...) {
        loaded = {};
    }
    ::close(fd);
    return loaded;
#else
    (void)image_bytes;
    (void)target_image_base;
    return {};
#endif
#else
    (void)image_bytes;
    (void)target_image_base;
    return {};
#endif
}

void unload_image(LoadedImage& image) {
    if (image.handle == nullptr) {
        return;
    }
#ifdef _WIN32
    if (image.manually_mapped) {
        VirtualFree(image.handle, 0, MEM_RELEASE);
    } else {
        FreeLibrary(reinterpret_cast<HMODULE>(image.handle));
    }
#else
    ::dlclose(image.handle);
#endif
    image.handle = nullptr;
    image.host_base = 0;
}

int spawn_process(const std::string& executable_path,
                  const std::vector<std::string>& arguments) {
#ifdef _WIN32
    const std::wstring application = to_wide(executable_path);
    std::wstring command_line;
    for (const std::string& argument : arguments) {
        if (!command_line.empty()) {
            command_line.push_back(L' ');
        }
        command_line += quote_windows_argument(to_wide(argument));
    }
    if (command_line.empty()) {
        command_line = quote_windows_argument(application);
    }

    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};

    // Preserve the caller's standard streams (to files, pipes, or console)
    // for the child payload process.
    HANDLE std_input = GetStdHandle(STD_INPUT_HANDLE);
    HANDLE std_output = GetStdHandle(STD_OUTPUT_HANDLE);
    HANDLE std_error = GetStdHandle(STD_ERROR_HANDLE);
    BOOL inherit_handles = FALSE;
    if (std_input != nullptr && std_input != INVALID_HANDLE_VALUE &&
        std_output != nullptr && std_output != INVALID_HANDLE_VALUE &&
        std_error != nullptr && std_error != INVALID_HANDLE_VALUE) {
        if (SetHandleInformation(std_input, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) &&
            SetHandleInformation(std_output, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) &&
            SetHandleInformation(std_error, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT)) {
            startup.dwFlags = STARTF_USESTDHANDLES;
            startup.hStdInput = std_input;
            startup.hStdOutput = std_output;
            startup.hStdError = std_error;
            inherit_handles = TRUE;
        }
    }

    if (!CreateProcessW(application.c_str(), command_line.data(),
                        nullptr, nullptr, inherit_handles, 0, nullptr, nullptr,
                        &startup, &process)) {
        throw Error(TAJIMARI_MSG("failed to start payload executable (Windows error " +
                    std::to_string(GetLastError()) + ")"));
    }

    const DWORD wait_result = WaitForSingleObject(process.hProcess, INFINITE);
    DWORD exit_code = 0;
    if (wait_result == WAIT_OBJECT_0) {
        GetExitCodeProcess(process.hProcess, &exit_code);
    }
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
    if (wait_result != WAIT_OBJECT_0) {
        throw Error("failed waiting for payload executable");
    }
    return static_cast<int>(exit_code);
#else
    std::vector<char*> argv;
    argv.reserve(arguments.size() + 1);
    for (const std::string& argument : arguments) {
        argv.push_back(const_cast<char*>(argument.c_str()));
    }
    argv.push_back(nullptr);

    const int status = fork_exec_wait(executable_path.c_str(), argv.data(), false, "");
    if (WIFEXITED(status)) {
        return WEXITSTATUS(status);
    }
    if (WIFSIGNALED(status)) {
        return 128 + WTERMSIG(status);
    }
    if (WIFSTOPPED(status)) {
        return 128 + WSTOPSIG(status);
    }
    return 1;
#endif
}

void ad_hoc_sign(const std::string& path, const std::string& identifier) {
#if defined(__APPLE__)
    std::vector<char*> args = {
        const_cast<char*>("/usr/bin/codesign"),
        const_cast<char*>("--force"),
        const_cast<char*>("--sign"),
        const_cast<char*>("-"),
    };
    if (!identifier.empty()) {
        args.push_back(const_cast<char*>("--identifier"));
        args.push_back(const_cast<char*>(identifier.c_str()));
    }
    args.push_back(const_cast<char*>(path.c_str()));
    args.push_back(nullptr);
    const int status = fork_exec_wait(args[0], args.data(), true,
                                      TAJIMARI_MSG(" while signing payload"));
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        throw Error("failed to ad-hoc sign temporary payload");
    }
#else
    (void)path;
    (void)identifier;
#endif
}

void* allocate_executable_code(size_t size) {
#ifdef _WIN32
    return VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
#elif defined(__APPLE__) && (defined(__aarch64__) || defined(_M_ARM64))
    void* pointer = ::mmap(nullptr, size, PROT_READ | PROT_WRITE | PROT_EXEC,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_JIT, -1, 0);
    if (pointer == MAP_FAILED) {
        return nullptr;
    }
    pthread_jit_write_protect_np(0);
    return pointer;
#else
    void* pointer = ::mmap(nullptr, size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return pointer == MAP_FAILED ? nullptr : pointer;
#endif
}

void seal_executable_code(void* address, size_t size) {
    set_executable_code_writable(address, size, false);
}

void set_executable_code_writable(void* address, size_t size, bool writable) {
    if (address == nullptr) {
        return;
    }
#ifdef _WIN32
    DWORD previous = 0;
    VirtualProtect(address, size,
                   writable ? PAGE_READWRITE : PAGE_EXECUTE_READ, &previous);
    if (!writable) {
        FlushInstructionCache(GetCurrentProcess(), address, size);
    }
#elif defined(__APPLE__) && (defined(__aarch64__) || defined(_M_ARM64))
    pthread_jit_write_protect_np(writable ? 0 : 1);
    if (!writable) {
        sys_icache_invalidate(address, size);
    }
#else
    ::mprotect(address, size,
               writable ? (PROT_READ | PROT_WRITE) : (PROT_READ | PROT_EXEC));
    if (!writable) {
#if defined(__arm__) || defined(__aarch64__)
        __builtin___clear_cache(static_cast<char*>(address),
                                static_cast<char*>(address) + size);
#endif
    }
#endif
}

void free_executable_code(void* address, size_t size) {
    if (address == nullptr) {
        return;
    }
#ifdef _WIN32
    (void)size;
    VirtualFree(address, 0, MEM_RELEASE);
#else
    ::munmap(address, size);
#endif
}

bool query_memory_region(const void* address, MemoryRegionInfo* region) {
    if (region == nullptr) {
        return false;
    }
    *region = MemoryRegionInfo{};
#ifdef _WIN32
    MEMORY_BASIC_INFORMATION info{};
    if (VirtualQuery(address, &info, sizeof(info)) == 0 || info.State != MEM_COMMIT) {
        return false;
    }
    const DWORD protect = info.Protect & 0xFFU;
    if ((info.Protect & PAGE_GUARD) != 0 || protect == PAGE_NOACCESS) {
        return false;
    }
    region->base = reinterpret_cast<uint64_t>(info.BaseAddress);
    region->size = static_cast<uint64_t>(info.RegionSize);
    region->readable =
        protect == PAGE_READONLY || protect == PAGE_READWRITE ||
        protect == PAGE_WRITECOPY || protect == PAGE_EXECUTE_READ ||
        protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
    region->writable =
        protect == PAGE_READWRITE || protect == PAGE_WRITECOPY ||
        protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
    region->executable =
        protect == PAGE_EXECUTE || protect == PAGE_EXECUTE_READ ||
        protect == PAGE_EXECUTE_READWRITE || protect == PAGE_EXECUTE_WRITECOPY;
    return true;
#elif defined(__APPLE__)
    const uint64_t wanted = reinterpret_cast<uint64_t>(address);
    if (wanted == 0) {
        return false;
    }
    mach_vm_address_t region_address = static_cast<mach_vm_address_t>(wanted);
    mach_vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info{};
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;
    const kern_return_t result = mach_vm_region(
        mach_task_self(), &region_address, &region_size,
        VM_REGION_BASIC_INFO_64,
        reinterpret_cast<vm_region_info_t>(&info), &count, &object_name);
    if (object_name != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), object_name);
    }
    if (result != KERN_SUCCESS || region_size == 0) {
        return false;
    }
    const uint64_t base = static_cast<uint64_t>(region_address);
    const uint64_t size = static_cast<uint64_t>(region_size);
    if (wanted < base || wanted - base >= size) {
        return false;
    }
    region->base = base;
    region->size = size;
    region->readable = (info.protection & VM_PROT_READ) != 0;
    region->writable = (info.protection & VM_PROT_WRITE) != 0;
    region->executable = (info.protection & VM_PROT_EXECUTE) != 0;
    return true;
#elif defined(__linux__)
    const uint64_t wanted = reinterpret_cast<uint64_t>(address);
    if (wanted == 0) {
        return false;
    }
    std::ifstream maps("/proc/self/maps");
    std::string line;
    while (std::getline(maps, line)) {
        unsigned long long start = 0, end = 0;
        char perms[5] = {};
        if (std::sscanf(line.c_str(), "%llx-%llx %4s", &start, &end, perms) != 3) {
            continue;
        }
        if (wanted < static_cast<uint64_t>(start) || wanted >= static_cast<uint64_t>(end)) {
            continue;
        }
        region->base = static_cast<uint64_t>(start);
        region->size = static_cast<uint64_t>(end - start);
        region->readable = perms[0] == 'r';
        region->writable = perms[1] == 'w';
        region->executable = perms[2] == 'x';
        return true;
    }
    return false;
#else
    (void)address;
    return false;
#endif
}

uint64_t thread_local_base() {
#if defined(__linux__) && defined(__x86_64__)
    uint64_t base = 0;
    __asm__ __volatile__("movq %%fs:0, %0" : "=r"(base));
    return base;
#else
    return 0;
#endif
}

size_t safe_read_memory(const void* source, void* destination, size_t size) {
    if (source == nullptr || destination == nullptr || size == 0) {
        return 0;
    }
#ifdef _WIN32
    SIZE_T copied = 0;
    (void)ReadProcessMemory(GetCurrentProcess(), source, destination, size, &copied);
    return static_cast<size_t>(copied);
#elif defined(__APPLE__)
    mach_vm_size_t copied = 0;
    const kern_return_t result = mach_vm_read_overwrite(
        mach_task_self(),
        static_cast<mach_vm_address_t>(reinterpret_cast<uintptr_t>(source)),
        static_cast<mach_vm_size_t>(size),
        static_cast<mach_vm_address_t>(reinterpret_cast<uintptr_t>(destination)),
        &copied);
    return result == KERN_SUCCESS ? static_cast<size_t>(copied) : 0;
#elif defined(__linux__)
    struct iovec local{destination, size};
    struct iovec remote{const_cast<void*>(source), size};
    const ssize_t copied = ::process_vm_readv(::getpid(), &local, 1, &remote, 1, 0);
    return copied > 0 ? static_cast<size_t>(copied) : 0;
#else
    std::memcpy(destination, source, size);
    return size;
#endif
}

bool begin_memory_write(void* address, size_t size, MemoryWriteScope* scope) {
    if (address == nullptr || size == 0 || scope == nullptr) {
        return false;
    }
    *scope = MemoryWriteScope{};
    const uint64_t page_size = host_page_size();
    const uint64_t start = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(address));
    if (size > UINT64_MAX - start) {
        return false;
    }
    const uint64_t end = start + size;
    const uint64_t aligned_start = start & ~(page_size - 1U);
    if (end > UINT64_MAX - (page_size - 1U)) {
        return false;
    }
    const uint64_t aligned_end = (end + page_size - 1U) & ~(page_size - 1U);
    if (aligned_end <= aligned_start) {
        return false;
    }

    MemoryWriteState& state = memory_write_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    std::vector<uint64_t> leased_pages;

    for (uint64_t page = aligned_start; page < aligned_end; page += page_size) {
        if (auto existing = state.pages.find(page); existing != state.pages.end()) {
            ++existing->second.refcount;
            leased_pages.push_back(page);
            continue;
        }
        MemoryRegionInfo region;
        if (!query_memory_region(reinterpret_cast<const void*>(static_cast<uintptr_t>(page)), &region) ||
            !region.readable) {
            release_leased_pages_locked(state, leased_pages, page_size);
            return false;
        }
        if (region.writable) {
            continue;
        }
        uint64_t previous = 0;
#ifdef _WIN32
        const uint64_t desired = region.executable ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
        if (!set_page_protection(page, page_size, desired, &previous)) {
            release_leased_pages_locked(state, leased_pages, page_size);
            return false;
        }
#else
        previous = static_cast<uint64_t>((region.readable ? PROT_READ : 0) |
                                         (region.executable ? PROT_EXEC : 0));
        const uint64_t desired = static_cast<uint64_t>(
            PROT_READ | PROT_WRITE | (region.executable ? PROT_EXEC : 0));
        if (!set_page_protection(page, page_size, desired, nullptr)) {
            release_leased_pages_locked(state, leased_pages, page_size);
            return false;
        }
#endif
        state.pages.emplace(page, PageWriteLease{1, previous});
        leased_pages.push_back(page);
    }

    if (!leased_pages.empty()) {
        uint64_t scope_id = state.next_scope_id++;
        if (scope_id == 0) {
            scope_id = state.next_scope_id++;
        }
        state.scopes.emplace(scope_id, std::move(leased_pages));
        scope->address = reinterpret_cast<void*>(static_cast<uintptr_t>(aligned_start));
        scope->size = static_cast<size_t>(aligned_end - aligned_start);
        scope->previous_protection = scope_id;
    }
    return true;
}

void end_memory_write(const MemoryWriteScope& scope) {
    if (scope.address == nullptr || scope.size == 0 || scope.previous_protection == 0) {
        return;
    }
    const uint64_t page_size = host_page_size();
    MemoryWriteState& state = memory_write_state();
    std::lock_guard<std::mutex> lock(state.mutex);
    auto it = state.scopes.find(scope.previous_protection);
    if (it == state.scopes.end()) {
        return;
    }
    std::vector<uint64_t> pages = std::move(it->second);
    state.scopes.erase(it);
    release_leased_pages_locked(state, pages, page_size);
}

std::string hardware_identifier() {
    std::string raw;
#ifdef _WIN32
    char computer[MAX_COMPUTERNAME_LENGTH + 1] = {0};
    DWORD computer_size = sizeof(computer);
    if (GetComputerNameA(computer, &computer_size)) {
        raw += computer;
    }
    DWORD volume_serial = 0;
    if (GetVolumeInformationA("C:\\", nullptr, 0, &volume_serial, nullptr,
                              nullptr, nullptr, 0)) {
        char buffer[32] = {0};
        std::snprintf(buffer, sizeof(buffer), "-%08X", volume_serial);
        raw += buffer;
    }
#elif defined(__APPLE__)
    raw = sysctl_string("kern.uuid");
    if (raw.empty()) {
        raw = sysctl_string("hw.model");
    }
#else
    for (const char* path : {"/etc/machine-id", "/var/lib/dbus/machine-id",
                             "/sys/class/dmi/id/product_uuid"}) {
        raw = read_first_line(path);
        if (!raw.empty()) {
            break;
        }
    }
#endif
#if !defined(_WIN32)
    if (raw.empty()) {
        char hostname[256] = {0};
        if (::gethostname(hostname, sizeof(hostname) - 1) == 0) {
            raw = hostname;
        }
    }
#endif
    return raw.empty() ? std::string("unknown-host") : raw;
}

bool virtual_machine_present() {
#if defined(_WIN32)
    return cpuid_hypervisor_bit();
#elif defined(__APPLE__)
    int present = 0;
    size_t present_size = sizeof(present);
    if (::sysctlbyname("kern.hv_vmm_present", &present, &present_size, nullptr, 0) == 0) {
        return present != 0;
    }
    return cpuid_hypervisor_bit();
#elif defined(__linux__)
    if (cpuid_hypervisor_bit()) {
        return true;
    }
    if (std::ifstream("/sys/hypervisor/type").good()) {
        return true;
    }
    std::string name = read_first_line("/sys/class/dmi/id/product_name");
    if (!name.empty()) {
        for (char& ch : name) {
            if (ch >= 'A' && ch <= 'Z') {
                ch = static_cast<char>(ch - 'A' + 'a');
            }
        }
        static const char* const markers[] = {
            "qemu", "kvm", "vmware", "virtualbox", "xen", "hyper-v",
            "virtual machine", "bochs", "bhyve"};
        for (const char* marker : markers) {
            if (name.find(marker) != std::string::npos) {
                return true;
            }
        }
    }
    std::ifstream cpuinfo("/proc/cpuinfo");
    std::string line;
    while (std::getline(cpuinfo, line)) {
        if (line.find("hypervisor") != std::string::npos) {
            return true;
        }
    }
    return false;
#else
    return false;
#endif
}

bool debugger_present() {
#ifdef _WIN32
    if (IsDebuggerPresent()) {
        return true;
    }
    BOOL remote = FALSE;
    return CheckRemoteDebuggerPresent(GetCurrentProcess(), &remote) && remote;
#elif defined(__APPLE__)
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, ::getpid()};
    struct kinfo_proc info{};
    size_t size = sizeof(info);
    return ::sysctl(mib, 4, &info, &size, nullptr, 0) == 0 &&
           (info.kp_proc.p_flag & P_TRACED) != 0;
#elif defined(__linux__)
    std::ifstream status("/proc/self/status");
    std::string line;
    while (std::getline(status, line)) {
        if (line.rfind("TracerPid:", 0) != 0) {
            continue;
        }
        try {
            return std::stoi(line.substr(10)) != 0;
        } catch (...) {
            return false;
        }
    }
    return false;
#else
    return false;
#endif
}

}  // namespace tajimari::platform
