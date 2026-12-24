#include "tajimari/platform.hpp"

#include <cerrno>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

#include "tajimari/base.hpp"

#ifdef _WIN32
#include <windows.h>
#elif defined(__APPLE__)
#include <dlfcn.h>
#include <mach-o/dyld.h>
#include <sys/stat.h>
#include <unistd.h>
#else
#include <dlfcn.h>
#include <link.h>
#include <sys/stat.h>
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
