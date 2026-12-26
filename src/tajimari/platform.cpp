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
#elif defined(__APPLE__)
#include <dlfcn.h>
#include <fcntl.h>
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/proc.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/wait.h>
#include <unistd.h>
#else
#include <dlfcn.h>
#include <link.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace tajimari::platform {

namespace {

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
        auto u16_at = [&](size_t offset) -> uint16_t {
            return static_cast<uint16_t>(data[offset]) |
                   (static_cast<uint16_t>(data[offset + 1]) << 8);
        };
        auto u32_at = [&](size_t offset) -> uint32_t {
            return static_cast<uint32_t>(data[offset]) |
                   (static_cast<uint32_t>(data[offset + 1]) << 8) |
                   (static_cast<uint32_t>(data[offset + 2]) << 16) |
                   (static_cast<uint32_t>(data[offset + 3]) << 24);
        };
        auto u64_at = [&](size_t offset) -> uint64_t {
            uint64_t value = 0;
            for (int i = 0; i < 8; ++i) {
                value |= static_cast<uint64_t>(data[offset + i]) << (i * 8);
            }
            return value;
        };
        auto put_u64 = [&](size_t offset, uint64_t value) {
            for (int i = 0; i < 8; ++i) {
                data[offset + i] = static_cast<uint8_t>((value >> (i * 8)) & 0xFF);
            }
        };
        uint64_t phoff = u64_at(32);
        uint16_t phentsize = u16_at(54);
        uint16_t phnum = u16_at(56);
        if (phentsize < 56 || phoff > data.size()) {
            return;
        }
        for (uint16_t i = 0; i < phnum; ++i) {
            uint64_t ph = phoff + static_cast<uint64_t>(i) * phentsize;
            if (ph + 56 > data.size()) {
                return;
            }
            uint32_t ptype = u32_at(static_cast<size_t>(ph));
            if (ptype != 2) {  // PT_DYNAMIC
                continue;
            }
            uint64_t offset = u64_at(static_cast<size_t>(ph + 8));
            uint64_t filesz = u64_at(static_cast<size_t>(ph + 32));
            if (offset > data.size()) {
                return;
            }
            uint64_t end = offset + filesz;
            if (end > data.size()) {
                end = data.size();
            }
            for (uint64_t entry = offset; entry + 16 <= end; entry += 16) {
                int64_t tag = static_cast<int64_t>(u64_at(static_cast<size_t>(entry)));
                if (tag == 0) {
                    return;
                }
                if (tag == 0x6ffffffb) {  // DT_FLAGS_1
                    uint64_t value = u64_at(static_cast<size_t>(entry + 8));
                    uint64_t cleared = value & ~0x08000000ULL;  // DF_1_PIE
                    if (cleared != value) {
                        put_u64(static_cast<size_t>(entry + 8), cleared);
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

#ifdef _WIN32
std::wstring to_wide(const std::string& text) {
    int length = static_cast<int>(text.size());
    int needed = MultiByteToWideChar(CP_UTF8, 0, text.data(), length, nullptr, 0);
    std::wstring wide(static_cast<size_t>(needed), L'\0');
    if (needed > 0) {
        MultiByteToWideChar(CP_UTF8, 0, text.data(), length, wide.data(), needed);
    }
    return wide;
}

std::string from_wide(const std::wstring& wide) {
    int length = static_cast<int>(wide.size());
    int needed = WideCharToMultiByte(CP_UTF8, 0, wide.data(), length, nullptr, 0,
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
            result.append(backslashes * 2, L'\\');
            result.push_back(L'\\');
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
#endif

}  // namespace

std::string executable_path(const std::string& fallback) {
#ifdef _WIN32
    std::vector<wchar_t> buffer(1024);
    for (int attempt = 0; attempt < 16; ++attempt) {
        DWORD length = GetModuleFileNameW(nullptr, buffer.data(),
                                          static_cast<DWORD>(buffer.size()));
        if (length == 0) {
            break;
        }
        if (length < buffer.size()) {
            std::wstring wide(buffer.data(), length);
            return from_wide(wide);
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
    std::string path(buffer.data());
    std::error_code error;
    auto canonical = std::filesystem::canonical(path, error);
    if (!error) {
        return canonical.string();
    }
    return path;
#else
    std::vector<char> buffer(8192);
    for (;;) {
        ssize_t length = ::readlink("/proc/self/exe", buffer.data(), buffer.size());
        if (length < 0) {
            return fallback;
        }
        if (static_cast<size_t>(length) < buffer.size()) {
            std::string path(buffer.data(), static_cast<size_t>(length));
            std::error_code error;
            auto canonical = std::filesystem::canonical(path, error);
            return error ? path : canonical.string();
        }
        buffer.resize(buffer.size() * 2);
    }
#endif
}

std::vector<uint8_t> read_file(const std::string& path) {
    std::ifstream input(path, std::ios::binary);
    if (!input) {
        throw Error("cannot open file: " + path);
    }
    input.seekg(0, std::ios::end);
    std::streamoff length = input.tellg();
    if (length < 0) {
        throw Error("cannot determine file size: " + path);
    }
    input.seekg(0, std::ios::beg);

    std::vector<uint8_t> bytes(static_cast<size_t>(length));
    if (length > 0) {
        input.read(reinterpret_cast<char*>(bytes.data()), length);
        if (!input) {
            throw Error("failed to read file: " + path);
        }
    }
    return bytes;
}

void write_file(const std::string& path, std::span<const uint8_t> bytes) {
    std::ofstream output(path, std::ios::binary | std::ios::trunc);
    if (!output) {
        throw Error("cannot create file: " + path);
    }
    if (!bytes.empty()) {
        output.write(reinterpret_cast<const char*>(bytes.data()),
                     static_cast<std::streamsize>(bytes.size()));
    }
    if (!output) {
        throw Error("failed to write file: " + path);
    }
}

void make_executable(const std::string& path) {
#ifdef _WIN32
    (void)path;
#else
    if (::chmod(path.c_str(), 0755) != 0) {
        throw Error("cannot mark executable: " + path);
    }
#endif
}

std::string make_temp_directory() {
    const std::filesystem::path base = std::filesystem::temp_directory_path();
    for (int attempt = 0; attempt < 32; ++attempt) {
        std::string name = "tajimari-" + hex_u64(random_u64()) + "-" +
                           hex_u64(random_u64());
        std::filesystem::path candidate = base / name;
        std::error_code error;
        if (std::filesystem::create_directory(candidate, error)) {
            return candidate.string();
        }
    }
    throw Error("failed to create a unique temporary directory");
}

LoadedImage load_image(const std::string& path, uint64_t target_image_base) {
#ifdef _WIN32
    std::string canonical = path;
    std::wstring wide_path = to_wide(canonical);
    HMODULE module = LoadLibraryW(wide_path.c_str());
    if (module == nullptr) {
        throw Error("failed to load target image (Windows error " +
                    std::to_string(GetLastError()) + ")");
    }
    LoadedImage image;
    image.handle = reinterpret_cast<void*>(module);
    image.host_base = reinterpret_cast<uint64_t>(module);
    return image;
#else
    std::error_code canonical_error;
    auto canonical = std::filesystem::canonical(path, canonical_error);
    std::string wanted = canonical_error ? path : canonical.string();

#if defined(__linux__)
    clear_elf_pie_flag(path);
#endif
    void* handle = ::dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (handle == nullptr) {
        const char* message = ::dlerror();
        throw Error(std::string("failed to load target image: ") +
                    (message ? message : "dlopen error"));
    }

    uint64_t host_base = 0;
#if defined(__APPLE__)
    void* header_symbol = ::dlsym(handle, "__mh_execute_header");
    if (header_symbol != nullptr) {
        host_base = reinterpret_cast<uint64_t>(header_symbol);
    } else {
        // Fallback: identify the loaded Mach-O image by name.
        for (uint32_t i = 0; i < _dyld_image_count(); ++i) {
            const char* image_name = _dyld_get_image_name(i);
            if (image_name == nullptr) {
                continue;
            }
            std::error_code error;
            auto name_path = std::filesystem::weakly_canonical(image_name, error);
            if ((!error && name_path.string() == wanted) || std::string(image_name) == path) {
                const struct mach_header* header = _dyld_get_image_header(i);
                if (header != nullptr) {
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
    struct SearchContext {
        std::string wanted;
        uint64_t bias = 0;
        bool found = false;
    };
    SearchContext context{wanted, 0, false};
    ::dl_iterate_phdr([](struct dl_phdr_info* info, size_t, void* data) -> int {
        auto* search = static_cast<SearchContext*>(data);
        if (info->dlpi_name == nullptr || info->dlpi_name[0] == '\0') {
            return 0;
        }
        std::error_code error;
        auto name_path = std::filesystem::weakly_canonical(info->dlpi_name, error);
        std::string name = error ? std::string(info->dlpi_name) : name_path.string();
        if (name == search->wanted) {
            search->bias = static_cast<uint64_t>(info->dlpi_addr);
            search->found = true;
            return 1;
        }
        return 0;
    }, &context);

    if (context.found) {
        host_base = target_image_base + context.bias;
    } else {
        host_base = target_image_base;
    }
#endif
    return LoadedImage{handle, host_base};
#endif
}

void unload_image(LoadedImage& image) {
    if (image.handle == nullptr) {
        return;
    }
#ifdef _WIN32
    FreeLibrary(reinterpret_cast<HMODULE>(image.handle));
#else
    ::dlclose(image.handle);
#endif
    image.handle = nullptr;
    image.host_base = 0;
}

int spawn_process(const std::string& executable_path,
                  const std::vector<std::string>& arguments) {
#ifdef _WIN32
    std::wstring application = to_wide(executable_path);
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
        BOOL input_ok = SetHandleInformation(
            std_input, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        BOOL output_ok = SetHandleInformation(
            std_output, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        BOOL error_ok = SetHandleInformation(
            std_error, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        if (input_ok && output_ok && error_ok) {
            startup.dwFlags = STARTF_USESTDHANDLES;
            startup.hStdInput = std_input;
            startup.hStdOutput = std_output;
            startup.hStdError = std_error;
            inherit_handles = TRUE;
        }
    }

    BOOL created = CreateProcessW(
        application.c_str(),
        command_line.data(),
        nullptr, nullptr, inherit_handles, 0, nullptr, nullptr,
        &startup, &process);
    if (!created) {
        throw Error("failed to start payload executable (Windows error " +
                    std::to_string(GetLastError()) + ")");
    }

    DWORD wait_result = WaitForSingleObject(process.hProcess, INFINITE);
    if (wait_result != WAIT_OBJECT_0) {
        CloseHandle(process.hProcess);
        CloseHandle(process.hThread);
        throw Error("failed waiting for payload executable");
    }

    DWORD exit_code = 0;
    GetExitCodeProcess(process.hProcess, &exit_code);
    CloseHandle(process.hProcess);
    CloseHandle(process.hThread);
    return static_cast<int>(exit_code);
#else
    std::vector<char*> argv;
    argv.reserve(arguments.size() + 1);
    for (const std::string& argument : arguments) {
        argv.push_back(const_cast<char*>(argument.c_str()));
    }
    argv.push_back(nullptr);

    pid_t pid = ::fork();
    if (pid < 0) {
        throw Error("fork failed");
    }
    if (pid == 0) {
        ::execv(executable_path.c_str(), argv.data());
        _exit(127);
    }

    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            throw Error("waitpid failed");
        }
    }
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

void ad_hoc_sign(const std::string& path) {
#if defined(__APPLE__)
    pid_t pid = ::fork();
    if (pid < 0) {
        throw Error("fork failed while signing payload");
    }
    if (pid == 0) {
        int null_fd = ::open("/dev/null", O_WRONLY);
        if (null_fd >= 0) {
            ::dup2(null_fd, STDOUT_FILENO);
            ::dup2(null_fd, STDERR_FILENO);
            ::close(null_fd);
        }
        char* const args[] = {
            const_cast<char*>("/usr/bin/codesign"),
            const_cast<char*>("--force"),
            const_cast<char*>("--sign"),
            const_cast<char*>("-"),
            const_cast<char*>(path.c_str()),
            nullptr};
        ::execv(args[0], args);
        _exit(127);
    }
    int status = 0;
    while (::waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) {
            throw Error("waitpid failed while signing payload");
        }
    }
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        throw Error("failed to ad-hoc sign temporary payload");
    }
#else
    (void)path;
#endif
}

void* allocate_executable_code(size_t size) {
#ifdef _WIN32
    return VirtualAlloc(nullptr, size, MEM_RESERVE | MEM_COMMIT,
                        PAGE_READWRITE);
#elif defined(__APPLE__) && (defined(__aarch64__) || defined(_M_ARM64))
    void* pointer = ::mmap(nullptr, size, PROT_READ | PROT_WRITE | PROT_EXEC,
                           MAP_PRIVATE | MAP_ANONYMOUS | MAP_JIT, -1, 0);
    if (pointer == MAP_FAILED) {
        return nullptr;
    }
    pthread_jit_write_protect_np(0);
    return pointer;
#elif defined(__APPLE__)
    void* pointer = ::mmap(nullptr, size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return pointer == MAP_FAILED ? nullptr : pointer;
#else
    void* pointer = ::mmap(nullptr, size, PROT_READ | PROT_WRITE,
                           MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return pointer == MAP_FAILED ? nullptr : pointer;
#endif
}

void seal_executable_code(void* address, size_t size) {
    if (address == nullptr) {
        return;
    }
#ifdef _WIN32
    DWORD previous = 0;
    VirtualProtect(address, size, PAGE_EXECUTE_READ, &previous);
    FlushInstructionCache(GetCurrentProcess(), address, size);
#elif defined(__APPLE__) && (defined(__aarch64__) || defined(_M_ARM64))
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(address, size);
#elif defined(__APPLE__)
    ::mprotect(address, size, PROT_READ | PROT_EXEC);
#else
    ::mprotect(address, size, PROT_READ | PROT_EXEC);
#if defined(__arm__) || defined(__aarch64__)
    __builtin___clear_cache(static_cast<char*>(address),
                            static_cast<char*>(address) + size);
#endif
#endif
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
#elif defined(__APPLE__)
    ::mprotect(address, size, writable ? (PROT_READ | PROT_WRITE)
                                       : (PROT_READ | PROT_EXEC));
#else
    ::mprotect(address, size, writable ? (PROT_READ | PROT_WRITE)
                                       : (PROT_READ | PROT_EXEC));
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
    if (VirtualQuery(address, &info, sizeof(info)) == 0 ||
        info.State != MEM_COMMIT) {
        return false;
    }
    if ((info.Protect & PAGE_GUARD) != 0 ||
        (info.Protect & 0xFFU) == PAGE_NOACCESS) {
        return false;
    }
    DWORD protect = info.Protect & 0xFFU;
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
    uint64_t wanted = reinterpret_cast<uint64_t>(address);
    if (wanted == 0) {
        return false;
    }
    mach_vm_address_t region_address = static_cast<mach_vm_address_t>(wanted);
    mach_vm_size_t region_size = 0;
    vm_region_basic_info_data_64_t info{};
    mach_msg_type_number_t count = VM_REGION_BASIC_INFO_COUNT_64;
    mach_port_t object_name = MACH_PORT_NULL;
    kern_return_t result = mach_vm_region(
        mach_task_self(), &region_address, &region_size,
        VM_REGION_BASIC_INFO_64,
        reinterpret_cast<vm_region_info_t>(&info), &count, &object_name);
    if (object_name != MACH_PORT_NULL) {
        mach_port_deallocate(mach_task_self(), object_name);
    }
    if (result != KERN_SUCCESS || region_size == 0) {
        return false;
    }
    uint64_t base = static_cast<uint64_t>(region_address);
    uint64_t size = static_cast<uint64_t>(region_size);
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
    uint64_t wanted = reinterpret_cast<uint64_t>(address);
    if (wanted == 0) {
        return false;
    }
    std::ifstream maps("/proc/self/maps");
    if (!maps) {
        return false;
    }
    std::string line;
    while (std::getline(maps, line)) {
        unsigned long long start = 0;
        unsigned long long end = 0;
        char perms[5] = {};
        if (std::sscanf(line.c_str(), "%llx-%llx %4s", &start, &end, perms) != 3) {
            continue;
        }
        if (wanted < static_cast<uint64_t>(start) ||
            wanted >= static_cast<uint64_t>(end)) {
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
    if (!ReadProcessMemory(GetCurrentProcess(), source, destination, size,
                           &copied)) {
        return static_cast<size_t>(copied);
    }
    return static_cast<size_t>(copied);
#elif defined(__APPLE__)
    mach_vm_size_t copied = 0;
    kern_return_t result = mach_vm_read_overwrite(
        mach_task_self(),
        static_cast<mach_vm_address_t>(reinterpret_cast<uintptr_t>(source)),
        static_cast<mach_vm_size_t>(size),
        static_cast<mach_vm_address_t>(
            reinterpret_cast<uintptr_t>(destination)),
        &copied);
    return result == KERN_SUCCESS ? static_cast<size_t>(copied) : 0;
#elif defined(__linux__)
    struct iovec local {
        destination, size
    };
    struct iovec remote {
        const_cast<void*>(source), size
    };
    ssize_t copied =
        ::process_vm_readv(::getpid(), &local, 1, &remote, 1, 0);
    return copied > 0 ? static_cast<size_t>(copied) : 0;
#else
    std::memcpy(destination, source, size);
    return size;
#endif
}

namespace {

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
    return sys_info.dwPageSize > 0 ? static_cast<uint64_t>(sys_info.dwPageSize)
                                   : 4096ULL;
#else
    long value = ::sysconf(_SC_PAGESIZE);
    return value > 0 ? static_cast<uint64_t>(value) : 4096ULL;
#endif
}

bool set_page_protection(uint64_t page_address, uint64_t page_size,
                         uint64_t protection, uint64_t* previous_out) {
#ifdef _WIN32
    DWORD previous = 0;
    if (!VirtualProtect(
            reinterpret_cast<void*>(static_cast<uintptr_t>(page_address)),
            static_cast<SIZE_T>(page_size), static_cast<DWORD>(protection),
            &previous)) {
        return false;
    }
    if (previous_out != nullptr) {
        *previous_out = static_cast<uint64_t>(previous);
    }
    return true;
#else
    (void)previous_out;
    return ::mprotect(
               reinterpret_cast<void*>(static_cast<uintptr_t>(page_address)),
               static_cast<size_t>(page_size),
               static_cast<int>(protection)) == 0;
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
        uint64_t previous = pit->second.previous_protection;
        state.pages.erase(pit);
        (void)set_page_protection(*it, page_size, previous, nullptr);
    }
}

}  // namespace

bool begin_memory_write(void* address, size_t size, MemoryWriteScope* scope) {
    if (address == nullptr || size == 0 || scope == nullptr) {
        return false;
    }
    *scope = MemoryWriteScope{};
    const uint64_t page_size = host_page_size();
    const uint64_t start =
        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(address));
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
        auto existing = state.pages.find(page);
        if (existing != state.pages.end()) {
            ++existing->second.refcount;
            leased_pages.push_back(page);
            continue;
        }
        MemoryRegionInfo region;
        if (!query_memory_region(
                reinterpret_cast<const void*>(static_cast<uintptr_t>(page)),
                &region) ||
            !region.readable) {
            release_leased_pages_locked(state, leased_pages, page_size);
            return false;
        }
        if (region.writable) {
            continue;
        }
        uint64_t previous = 0;
#ifdef _WIN32
        uint64_t desired =
            region.executable ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE;
        if (!set_page_protection(page, page_size, desired, &previous)) {
            release_leased_pages_locked(state, leased_pages, page_size);
            return false;
        }
#else
        previous = static_cast<uint64_t>(
            (region.readable ? PROT_READ : 0) |
            (region.executable ? PROT_EXEC : 0));
        uint64_t desired = static_cast<uint64_t>(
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
        scope->address =
            reinterpret_cast<void*>(static_cast<uintptr_t>(aligned_start));
        scope->size = static_cast<size_t>(aligned_end - aligned_start);
        scope->previous_protection = scope_id;
    }
    return true;
}

void end_memory_write(const MemoryWriteScope& scope) {
    if (scope.address == nullptr || scope.size == 0 ||
        scope.previous_protection == 0) {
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
    char uuid[64] = {0};
    size_t uuid_size = sizeof(uuid) - 1;
    if (::sysctlbyname("kern.uuid", uuid, &uuid_size, nullptr, 0) == 0 &&
        uuid_size > 0) {
        uuid[std::min<size_t>(uuid_size, sizeof(uuid) - 1)] = 0;
        raw = uuid;
    }
    if (raw.empty()) {
        char model[128] = {0};
        size_t model_size = sizeof(model) - 1;
        if (::sysctlbyname("hw.model", model, &model_size, nullptr, 0) == 0) {
            raw = model;
        }
    }
#else
    const char* candidates[] = {"/etc/machine-id", "/var/lib/dbus/machine-id",
                                "/sys/class/dmi/id/product_uuid"};
    for (const char* path : candidates) {
        std::ifstream file(path);
        if (!file.good()) {
            continue;
        }
        std::string line;
        std::getline(file, line);
        while (!line.empty() &&
               (line.back() == '\r' || line.back() == '\n' || line.back() == ' ')) {
            line.pop_back();
        }
        if (!line.empty()) {
            raw = line;
            break;
        }
    }
#endif
    if (raw.empty()) {
#ifdef _WIN32
        char hostname[MAX_COMPUTERNAME_LENGTH + 1] = {0};
        DWORD hostname_size = static_cast<DWORD>(sizeof(hostname));
        if (GetComputerNameA(hostname, &hostname_size) && hostname_size > 0) {
            hostname[sizeof(hostname) - 1] = '\0';
            raw.assign(hostname,
                       std::min<size_t>(hostname_size, sizeof(hostname) - 1));
        }
#else
        char hostname[256] = {0};
        if (::gethostname(hostname, sizeof(hostname) - 1) == 0) {
            raw = hostname;
        }
#endif
    }
    if (raw.empty()) {
        raw = "tajimari-unknown-host";
    }
    return raw;
}

bool virtual_machine_present() {
#if defined(_WIN32)
#if defined(_M_X64) || defined(_M_IX86)
    int registers[4] = {0, 0, 0, 0};
    __cpuid(registers, 1);
    return (registers[2] & (1 << 31)) != 0;
#else
    return false;
#endif
#elif defined(__APPLE__)
    int present = 0;
    size_t present_size = sizeof(present);
    if (::sysctlbyname("kern.hv_vmm_present", &present, &present_size,
                       nullptr, 0) == 0) {
        return present != 0;
    }
#if defined(__x86_64__) || defined(__i386__)
    unsigned int eax = 1;
    unsigned int ebx = 0;
    unsigned int ecx = 0;
    unsigned int edx = 0;
    __asm__ __volatile__("cpuid"
                         : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         :
                         : "memory");
    return (ecx & (1U << 31)) != 0;
#else
    return false;
#endif
#elif defined(__linux__)
#if defined(__x86_64__) || defined(__i386__)
    unsigned int eax = 1;
    unsigned int ebx = 0;
    unsigned int ecx = 0;
    unsigned int edx = 0;
    __asm__ __volatile__("cpuid"
                         : "+a"(eax), "=b"(ebx), "=c"(ecx), "=d"(edx)
                         :
                         : "memory");
    if ((ecx & (1U << 31)) != 0) {
        return true;
    }
#endif
    {
        std::ifstream hypervisor("/sys/hypervisor/type");
        if (hypervisor.good()) {
            return true;
        }
    }
    {
        std::ifstream product("/sys/class/dmi/id/product_name");
        std::string name;
        if (product && std::getline(product, name)) {
            for (char& character : name) {
                if (character >= 'A' && character <= 'Z') {
                    character = static_cast<char>(character - 'A' + 'a');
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
    }
    {
        std::ifstream cpuinfo("/proc/cpuinfo");
        std::string line;
        while (std::getline(cpuinfo, line)) {
            if (line.find("hypervisor") != std::string::npos) {
                return true;
            }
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
    HANDLE process = GetCurrentProcess();
    BOOL remote = FALSE;
    if (CheckRemoteDebuggerPresent(process, &remote) && remote) {
        return true;
    }
    return false;
#elif defined(__APPLE__)
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, ::getpid()};
    struct kinfo_proc info;
    std::memset(&info, 0, sizeof(info));
    size_t size = sizeof(info);
    if (::sysctl(mib, 4, &info, &size, nullptr, 0) == 0 &&
        (info.kp_proc.p_flag & P_TRACED) != 0) {
        return true;
    }
    return false;
#elif defined(__linux__)
    std::ifstream status("/proc/self/status");
    if (!status) {
        return false;
    }
    std::string line;
    while (std::getline(status, line)) {
        if (line.rfind("TracerPid:", 0) != 0) {
            continue;
        }
        std::string value = line.substr(10);
        while (!value.empty() && value.front() == ' ') {
            value.erase(value.begin());
        }
        try {
            return std::stoi(value) != 0;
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
