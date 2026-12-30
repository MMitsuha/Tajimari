// End-to-end tests: drive the built tajimari CLI and protected sample
// executables through real process launches and verify observable behavior.

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <iostream>
#include <optional>
#include <span>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "tajimari/archive.hpp"
#include "tajimari/base.hpp"
#include "tajimari/binary.hpp"
#include "tajimari/license.hpp"
#include "tajimari/platform.hpp"
#include "tajimari/project.hpp"
#include "tajimari/runtime_config.hpp"
#include "tajimari/symbols.hpp"
#include "tajimari/targetvm.hpp"
#include "tajimari/vm.hpp"

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

namespace {

using tajimari::Error;

void check(bool condition, const std::string& message) {
    if (!condition) {
        throw Error("e2e assertion failed: " + message);
    }
}

bool contains(const std::string& text, const std::string& needle) {
    return text.find(needle) != std::string::npos;
}

size_t count_occurrences(const std::string& text, const std::string& needle) {
    size_t count = 0;
    for (size_t pos = 0; (pos = text.find(needle, pos)) != std::string::npos; ++pos) {
        ++count;
    }
    return count;
}

std::string replace_all(std::string text, const std::string& from,
                        const std::string& to) {
    if (from.empty()) return text;
    for (size_t pos = 0; (pos = text.find(from, pos)) != std::string::npos; pos += to.size()) {
        text.replace(pos, from.size(), to);
    }
    return text;
}

std::string normalize_newlines(std::string text) {
    std::string result;
    result.reserve(text.size());
    for (size_t i = 0; i < text.size(); ++i) {
        if (text[i] == '\r' && i + 1 < text.size() && text[i + 1] == '\n') {
            continue;
        }
        result.push_back(text[i]);
    }
    return result;
}

std::string trim_newlines(std::string text) {
    text = normalize_newlines(std::move(text));
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) {
        text.pop_back();
    }
    return text;
}

std::string read_text_file(const std::string& path) {
    std::vector<uint8_t> bytes = tajimari::platform::read_file(path);
    return normalize_newlines(std::string(bytes.begin(), bytes.end()));
}

std::pair<std::string, std::string> parse_keygen_output(const std::string& raw) {
    std::string text = normalize_newlines(raw);
    std::string private_key;
    std::string public_key;
    for (size_t start = 0; start < text.size();) {
        size_t end = text.find('\n', start);
        if (end == std::string::npos) end = text.size();
        std::string line = text.substr(start, end - start);
        if (line.rfind("private ", 0) == 0) private_key = line.substr(8);
        if (line.rfind("public ", 0) == 0) public_key = line.substr(7);
        start = end + 1;
    }
    return {private_key, public_key};
}

bool is_hex64(const std::string& value) {
    if (value.size() != 64) return false;
    for (char c : value) {
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F'))) {
            return false;
        }
    }
    return true;
}

struct RunResult {
    int exit_code = 0;
    std::string out;
    std::string err;
};

#ifdef _WIN32
std::wstring to_wide(const std::string& text) {
    if (text.empty()) return {};
    int needed = MultiByteToWideChar(CP_UTF8, 0, text.data(),
                                     static_cast<int>(text.size()), nullptr, 0);
    std::wstring wide(static_cast<size_t>(needed) + 1, L'\0');
    if (needed > 0) {
        MultiByteToWideChar(CP_UTF8, 0, text.data(),
                            static_cast<int>(text.size()), wide.data(), needed);
    }
    wide.resize(static_cast<size_t>(needed));
    return wide;
}

std::wstring quote_windows_argument(const std::wstring& argument) {
    std::wstring result(1, L'"');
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
#endif

std::filesystem::path utf8_fs_path(const std::string& text) {
    return std::filesystem::path(std::u8string_view(
        reinterpret_cast<const char8_t*>(text.data()), text.size()));
}

std::string fs_path_to_utf8(const std::filesystem::path& path) {
    const auto u8 = path.u8string();
    return std::string(reinterpret_cast<const char*>(u8.data()), u8.size());
}

class TestContext {
public:
    TestContext(std::string temp_dir, std::string self_dir, std::string exe_suffix)
        : temp_dir_(std::move(temp_dir)),
          self_dir_(std::move(self_dir)),
          exe_suffix_(std::move(exe_suffix)) {}

    ~TestContext() {
        std::error_code error;
        std::filesystem::remove_all(utf8_fs_path(temp_dir_), error);
    }

    const std::string& temp_dir() const { return temp_dir_; }
    const std::string& exe_suffix() const { return exe_suffix_; }

    std::string scratch(const std::string& name) const {
        return fs_path_to_utf8(utf8_fs_path(temp_dir_) / utf8_fs_path(name));
    }

    std::string scratch_exe(const std::string& stem) const {
        return scratch(stem + exe_suffix_);
    }

    std::string write_text(const std::string& name, const std::string& content) const {
        std::string path = scratch(name);
        tajimari::platform::write_file(
            path, std::vector<uint8_t>(content.begin(), content.end()));
        return path;
    }

    std::string write_exe(const std::string& stem,
                          const std::vector<uint8_t>& bytes) const {
        std::string path = scratch_exe(stem);
        tajimari::platform::write_file(path, bytes);
        tajimari::platform::make_executable(path);
        return path;
    }

    std::string binary(const std::string& name) const {
        std::filesystem::path path =
            std::filesystem::path(self_dir_) / (name + exe_suffix_);
        if (!std::filesystem::exists(path)) {
            throw Error("required built binary is missing: " + path.string());
        }
        return path.string();
    }

    std::string built_file(const std::string& filename) const {
        std::filesystem::path path = std::filesystem::path(self_dir_) / filename;
        if (!std::filesystem::exists(path)) {
            throw Error("required built artifact is missing: " + path.string());
        }
        return path.string();
    }

    std::string callback_library() const {
#ifdef _WIN32
        const char* candidates[] = {"tajimari_callback_native.dll",
                                    "libtajimari_callback_native.dll"};
#elif defined(__APPLE__)
        const char* candidates[] = {"libtajimari_callback_native.dylib",
                                    "tajimari_callback_native.dylib"};
#else
        const char* candidates[] = {"libtajimari_callback_native.so",
                                    "tajimari_callback_native.so"};
#endif
        for (const char* candidate : candidates) {
            std::filesystem::path path = std::filesystem::path(self_dir_) / candidate;
            if (std::filesystem::exists(path)) return path.string();
        }
        throw Error("required native callback library is missing from " + self_dir_);
    }

    RunResult run(
        const std::string& executable,
        const std::vector<std::string>& arguments,
        const std::string& stdin_data = {},
        const std::vector<std::pair<std::string, std::string>>& env = {}) {
        size_t serial = serial_++;
        std::string input_path = scratch("stdin_" + std::to_string(serial) + ".bin");
        std::string output_path = scratch("stdout_" + std::to_string(serial) + ".txt");
        std::string error_path = scratch("stderr_" + std::to_string(serial) + ".txt");
        tajimari::platform::write_file(
            input_path, std::vector<uint8_t>(stdin_data.begin(), stdin_data.end()));

        RunResult result;
#ifdef _WIN32
        struct EnvGuard {
            struct Saved {
                std::wstring key;
                bool had_value = false;
                std::wstring old_value;
            };
            std::vector<Saved> saved;
            explicit EnvGuard(
                const std::vector<std::pair<std::string, std::string>>& overrides) {
                for (const auto& [k, v] : overrides) {
                    Saved item;
                    item.key = to_wide(k);
                    DWORD needed = GetEnvironmentVariableW(item.key.c_str(), nullptr, 0);
                    if (needed > 0) {
                        item.had_value = true;
                        item.old_value.resize(needed);
                        DWORD written = GetEnvironmentVariableW(
                            item.key.c_str(), item.old_value.data(), needed);
                        item.old_value.resize(written);
                    }
                    saved.push_back(std::move(item));
                    std::wstring value = to_wide(v);
                    SetEnvironmentVariableW(
                        saved.back().key.c_str(), v.empty() ? L"" : value.c_str());
                }
            }
            ~EnvGuard() {
                for (auto it = saved.rbegin(); it != saved.rend(); ++it) {
                    SetEnvironmentVariableW(
                        it->key.c_str(), it->had_value ? it->old_value.c_str() : nullptr);
                }
            }
        } env_guard(env);

        SECURITY_ATTRIBUTES attributes{sizeof(SECURITY_ATTRIBUTES), nullptr, TRUE};
        std::wstring wide_input = to_wide(input_path);
        std::wstring wide_output = to_wide(output_path);
        std::wstring wide_error = to_wide(error_path);
        HANDLE input_handle = CreateFileW(
            wide_input.c_str(), GENERIC_READ, FILE_SHARE_READ, &attributes,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        HANDLE output_handle = CreateFileW(
            wide_output.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attributes, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        HANDLE error_handle = CreateFileW(
            wide_error.c_str(), GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attributes, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (input_handle == INVALID_HANDLE_VALUE ||
            output_handle == INVALID_HANDLE_VALUE ||
            error_handle == INVALID_HANDLE_VALUE) {
            if (input_handle != INVALID_HANDLE_VALUE) CloseHandle(input_handle);
            if (output_handle != INVALID_HANDLE_VALUE) CloseHandle(output_handle);
            if (error_handle != INVALID_HANDLE_VALUE) CloseHandle(error_handle);
            throw Error("failed to create redirected stdio files");
        }

        std::wstring command_line = quote_windows_argument(to_wide(executable));
        for (const std::string& argument : arguments) {
            command_line.push_back(L' ');
            command_line += quote_windows_argument(to_wide(argument));
        }
        std::wstring application = to_wide(executable);

        STARTUPINFOW startup{};
        startup.cb = sizeof(startup);
        startup.dwFlags = STARTF_USESTDHANDLES;
        startup.hStdInput = input_handle;
        startup.hStdOutput = output_handle;
        startup.hStdError = error_handle;
        PROCESS_INFORMATION process{};

        BOOL created = CreateProcessW(
            application.c_str(), command_line.data(), nullptr, nullptr, TRUE,
            0, nullptr, nullptr, &startup, &process);
        CloseHandle(input_handle);
        CloseHandle(output_handle);
        CloseHandle(error_handle);
        if (!created) {
            throw Error("failed to launch process (Windows error " +
                        std::to_string(GetLastError()) + "): " + executable);
        }
        if (WaitForSingleObject(process.hProcess, INFINITE) != WAIT_OBJECT_0) {
            CloseHandle(process.hProcess);
            CloseHandle(process.hThread);
            throw Error("failed waiting for process: " + executable);
        }
        DWORD exit_code = 0;
        GetExitCodeProcess(process.hProcess, &exit_code);
        CloseHandle(process.hProcess);
        CloseHandle(process.hThread);
        result.exit_code = static_cast<int>(exit_code);
#else
        std::vector<char*> argv;
        argv.reserve(arguments.size() + 2);
        argv.push_back(const_cast<char*>(executable.c_str()));
        for (const std::string& argument : arguments) {
            argv.push_back(const_cast<char*>(argument.c_str()));
        }
        argv.push_back(nullptr);

        int input_fd = ::open(input_path.c_str(), O_RDONLY);
        int output_fd = ::open(output_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        int error_fd = ::open(error_path.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (input_fd < 0 || output_fd < 0 || error_fd < 0) {
            if (input_fd >= 0) ::close(input_fd);
            if (output_fd >= 0) ::close(output_fd);
            if (error_fd >= 0) ::close(error_fd);
            throw Error("failed to create redirected stdio files");
        }
        pid_t pid = ::fork();
        if (pid < 0) {
            ::close(input_fd);
            ::close(output_fd);
            ::close(error_fd);
            throw Error("fork failed");
        }
        if (pid == 0) {
            for (const auto& [k, v] : env) {
                (void)::setenv(k.c_str(), v.c_str(), 1);
            }
            (void)::dup2(input_fd, STDIN_FILENO);
            (void)::dup2(output_fd, STDOUT_FILENO);
            (void)::dup2(error_fd, STDERR_FILENO);
            ::close(input_fd);
            ::close(output_fd);
            ::close(error_fd);
            ::execv(executable.c_str(), argv.data());
            ::_exit(127);
        }
        ::close(input_fd);
        ::close(output_fd);
        ::close(error_fd);
        int status = 0;
        while (::waitpid(pid, &status, 0) < 0) {
            if (errno != EINTR) throw Error("waitpid failed");
        }
        if (WIFEXITED(status)) {
            result.exit_code = WEXITSTATUS(status);
        } else if (WIFSIGNALED(status)) {
            result.exit_code = 128 + WTERMSIG(status);
        } else {
            result.exit_code = 1;
        }
#endif
        result.out = read_text_file(output_path);
        result.err = read_text_file(error_path);
        std::error_code error;
        std::filesystem::remove(utf8_fs_path(input_path), error);
        std::filesystem::remove(utf8_fs_path(output_path), error);
        std::filesystem::remove(utf8_fs_path(error_path), error);
        return result;
    }

private:
    std::string temp_dir_;
    std::string self_dir_;
    std::string exe_suffix_;
    size_t serial_ = 0;
};

void expect_result(const RunResult& result, int exit_code,
                   const std::string& expected_out, const std::string& expected_err,
                   const std::string& label) {
    if (result.exit_code != exit_code) {
        throw Error(label + ": expected exit " + std::to_string(exit_code) +
                    ", got " + std::to_string(result.exit_code) +
                    " (stdout: " + result.out + " stderr: " + result.err + ")");
    }
    if (result.out != expected_out) {
        throw Error(label + ": unexpected stdout\n--- expected ---\n" +
                    expected_out + "--- actual ---\n" + result.out + "---");
    }
    if (result.err != expected_err) {
        throw Error(label + ": unexpected stderr\n--- expected ---\n" +
                    expected_err + "--- actual ---\n" + result.err + "---");
    }
}

void expect_cli_fail(TestContext& context, const std::vector<std::string>& args,
                     const std::string& label, bool check_error_prefix = true) {
    RunResult r = context.run(context.binary("tajimari"), args);
    check(r.exit_code != 0, label + " should fail");
    if (check_error_prefix) {
        check(contains(r.err, "Tajimari error"),
              label + " should report Tajimari error (stderr: " + r.err + ")");
    }
}

RunResult pack_executable(TestContext& context, const std::string& input,
                          const std::string& output,
                          const std::vector<std::string>& extra_args = {},
                          const std::string& output_flag = "-o") {
    std::vector<std::string> args = {"pack", input};
    if (!output.empty()) {
        args.push_back(output_flag);
        args.push_back(output);
    }
    args.insert(args.end(), extra_args.begin(), extra_args.end());
    return context.run(context.binary("tajimari"), args);
}

void check_target_vm_translated(const RunResult& pack, const std::string& label) {
#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
    check(contains(pack.out, "target-virtualization"),
          "pack virtualizes target user code for " + label +
              " (output: " + pack.out + " stderr: " + pack.err + ")");
    check(!contains(pack.err, "translation unavailable"),
          "pack has no translator fallback warning for " + label +
              " (stderr: " + pack.err + ")");
#else
    (void)pack;
    (void)label;
#endif
}

// Shared expected outputs reused across sample, hardened, and stripped suites.
const char* kFib10Out = "fib(10) = 55\nfib_iterative(10) = 55\n";
const char* kGlobalOrderOut = "init 42\nmain 7\nfini 7\n";
const char* kComplexOut = "result 2600 856462 10 hello-2582:2:100\n";
const char* kStressOut =
    "stress 40 155 867 0 "
    "w0,w10,w13,w15,w17,w20,w22,w25,w27,w3,w30,w32,w34,w37,w39,"
    "w42,w44,w47,w49,w5,w51,w54,w56,w59,w61,w64,w66,w68,w71,w73,"
    "w76,w78,w8,w81,w83,w85,w88,w90,w93,w95 1.6469\n";
const char* kAtomicSimdOut =
    "atomic_simd 267473272 14690178869636340641 308 739.2500 630.5552 "
    "16970606239824979542 60216\n";
const char* kCallbackFpOut =
    "465678 77655 75000 50000 3001\n"
#if defined(_WIN32)
    "stack 55 55 55\nwide 3240\nthread 42\ndeferred callback\n";
#else
    "stack 55 55 55\nwide 3240\nthread 42\nsignal 42\n"
    "deferred callback\n";
#endif

struct SampleCase {
    std::vector<std::string> args;
    bool has_stdin = false;
    std::string stdin_data;
    int exit_code = 0;
    std::string expected_out;
    std::string expected_err;
};

struct SampleSpec {
    std::string name;
    std::vector<SampleCase> cases;
};

std::vector<SampleSpec> sample_specs() {
    return {
        {"sample", {
            {{"hello", "vm-world"}, false, "", 0,
             "Tajimari sample payload: hello from the protected executable!\n"
             "argv[0] = {PROGRAM}\narg[1] = hello\narg[2] = vm-world\n", ""},
            {{}, false, "", 0,
             "Tajimari sample payload: hello from the protected executable!\n"
             "argv[0] = {PROGRAM}\n", ""},
        }},
        {"fibonacci", {
            {{"10"}, false, "", 0, kFib10Out, ""},
            {{"0"}, false, "", 0, "fib(0) = 0\nfib_iterative(0) = 0\n", ""},
            {{"20"}, false, "", 0, "fib(20) = 6765\nfib_iterative(20) = 6765\n", ""},
            {{"abc"}, false, "", 0, kFib10Out, ""},
            {{"-1"}, false, "", 2, "", "fibonacci: n must be non-negative\n"},
        }},
        {"checksum", {
            {{"hello", "world"}, false, "", 0, "fnv1a64=7401c5c6850a2279\n", ""},
            {{"hello"}, false, "", 0, "fnv1a64=a430d84680aabd0b\n", ""},
            {{}, true, "Tajimari\n", 0, "fnv1a64=e4dd8a128af9f882\n", ""},
            {{}, true, "", 0, "fnv1a64=cbf29ce484222325\n", ""},
        }},
        {"sort", {
            {{"5", "-2", "9", "0", "5", "1"}, false, "", 0, "-2,0,1,5,5,9\n", ""},
            {{}, false, "", 0, "\n", ""},
            {{"-9", "-1", "12", "3"}, false, "", 0, "-9,-1,3,12\n", ""},
            {{"3", "x"}, false, "", 2, "", "sort: invalid integer: x\n"},
        }},
        {"primes", {
            {{"100"}, false, "", 0, "primes<=100: 25\n", ""},
            {{"10000"}, false, "", 0, "primes<=10000: 1229\n", ""},
            {{"1"}, false, "", 0, "primes<=1: 0\n", ""},
            {{"-5"}, false, "", 0, "primes<=100: 25\n", ""},
            {{"abc"}, false, "", 0, "primes<=100: 25\n", ""},
        }},
        {"exit_status", {
            {{"42"}, false, "", 42, "returning 42\n", ""},
            {{"0"}, false, "", 0, "returning 0\n", ""},
            {{"abc"}, false, "", 64, "", "exit_status: invalid code: abc\n"},
            {{}, false, "", 64, "", "usage: exit_status <code>\n"},
        }},
        {"callback", {
            {{}, false, "", 0, "6 14 22 30 38 46 54 62\n", ""},
        }},
        {"callback_fp", {
            {{"{CALLBACK_LIB}"}, false, "", 0, kCallbackFpOut, ""},
        }},
        {"global_order", {
            {{}, false, "", 0, kGlobalOrderOut, ""},
        }},
        {"complex", {
            {{}, false, "", 0, kComplexOut, ""},
        }},
        {"stress", {
            {{}, false, "", 0, kStressOut, ""},
        }},
        {"atomic_simd", {
            {{}, false, "", 0, kAtomicSimdOut, ""},
        }},
    };
}

void test_cli_usage(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");

    RunResult help = context.run(tajimari, {"--help"});
    check(help.exit_code == 0 && contains(help.out, "Usage:") &&
              contains(help.out, "tajimari pack"),
          "tajimari --help prints usage and pack command");

    RunResult no_args = context.run(tajimari, {});
    check(no_args.exit_code == 0 && contains(no_args.out, "Usage:"),
          "no-arg invocation prints usage");

    expect_cli_fail(context, {"bogus-command"}, "unknown command");
    expect_cli_fail(context, {"inspect"}, "inspect without file");
    expect_cli_fail(context, {"inspect", "a", "b"}, "inspect with extra args", false);
    expect_cli_fail(context, {"vm"}, "vm without subcommand", false);
    expect_cli_fail(context, {"vm", "explode"}, "unknown vm subcommand", false);
}

void test_pack_errors(TestContext& context) {
    std::string text_path =
        context.write_text("not_an_executable.txt", "Tajimari e2e non-executable payload\n");
    expect_cli_fail(context, {"pack"}, "pack without input");
    expect_cli_fail(context, {"pack", context.scratch("does-not-exist")}, "pack missing file");
    expect_cli_fail(context, {"pack", text_path}, "pack non-executable");
    expect_cli_fail(context, {"pack", context.binary("tajimari_sample"), "--not-a-real-option"},
                    "pack unknown option");
}

void test_vm_tools(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    auto assemble = [&](const std::string& script, const std::string& blob,
                        const std::string& seed, const std::string& label) {
        RunResult r = context.run(tajimari, {"vm", "assemble", script, "--seed", seed, "-o", blob});
        check(r.exit_code == 0, "vm assemble " + label + " exits 0");
        return r;
    };

    std::string arithmetic_script = context.write_text(
        "arithmetic.vmasm",
        "mov r0, 5\nmov r1, 7\nadd r0, r1\nmul r0, 2\nret r0\n");
    std::string blob_a = context.scratch("arithmetic_a.tvm");
    std::string blob_b = context.scratch("arithmetic_b.tvm");
    std::string blob_c = context.scratch("arithmetic_c.tvm");

    RunResult asm_a = assemble(arithmetic_script, blob_a, "17", "a");
    check(contains(asm_a.out, "VM blob written to") && contains(asm_a.out, "instructions"),
          "vm assemble prints output path and stats");
    assemble(arithmetic_script, blob_b, "17", "b");
    auto bytes_a = tajimari::platform::read_file(blob_a);
    check(!bytes_a.empty() && bytes_a == tajimari::platform::read_file(blob_b),
          "seeded vm assemble is deterministic");

    assemble(arithmetic_script, blob_c, "18", "c");
    check(bytes_a != tajimari::platform::read_file(blob_c),
          "different seeds produce different handler encoding");

    RunResult dis = context.run(tajimari, {"vm", "disassemble", blob_a});
    check(dis.exit_code == 0 && contains(dis.out, "VM program:") &&
              contains(dis.out, "Mul") && contains(dis.out, "Ret"),
          "vm disassemble prints header, Mul, and Ret");

    RunResult run_arith = context.run(tajimari, {"vm", "run", blob_a});
    check(run_arith.exit_code == 0 && contains(run_arith.out, "VM result: 24"),
          "vm run arithmetic result is 24");

    std::string add_blob = context.scratch("add.tvm");
    assemble(context.write_text("add.vmasm", "add r0, r1\nret r0\n"), add_blob, "3", "add");
    RunResult run_regs = context.run(
        tajimari, {"vm", "run", add_blob, "--reg", "r0=10", "--reg", "r1=32"});
    check(run_regs.exit_code == 0 && contains(run_regs.out, "VM result: 42"),
          "vm run register overrides produce 42");

    std::string loop_blob = context.scratch("loop.tvm");
    assemble(context.write_text("loop.vmasm", "loop:\njmp loop\n"), loop_blob, "5", "loop");
    expect_cli_fail(context, {"vm", "run", loop_blob, "--limit", "100"},
                    "vm run step budget");

    std::string guard_script = context.write_text(
        "guard.vmasm",
        "mov r2, 0xcbf29ce484222325\nmov r3, 0\nmov r7, 0x100000001b3\n"
        "loop:\ncmp r3, r1\nje done\nload8 r4, r0, r3\nxor r2, r4\nmul r2, r7\n"
        "add r3, 1\njmp loop\n"
        "done:\ncmp r2, r5\nje ok\nmov r6, 1\nret r6\n"
        "ok:\nmov r6, 0\nret r6\n");
    std::string guard_blob = context.scratch("guard.tvm");
    assemble(guard_script, guard_blob, "23", "guard");

    std::vector<uint8_t> payload = {0, 1, 2, 3, 255, 42, 7};
    std::string data_path = context.scratch("payload.bin");
    tajimari::platform::write_file(data_path, payload);
    uint64_t expected_hash = tajimari::fnv1a64(payload);

    RunResult guard_ok = context.run(
        tajimari, {"vm", "run", guard_blob, "--data", data_path,
                   "--reg", "r5=0x" + tajimari::hex_u64(expected_hash),
                   "--limit", "1000000"});
    check(guard_ok.exit_code == 0 && contains(guard_ok.out, "VM result: 0"),
          "guard returns 0 for intact payload");

    RunResult guard_bad = context.run(
        tajimari, {"vm", "run", guard_blob, "--data", data_path,
                   "--reg", "r5=0x" + tajimari::hex_u64(expected_hash ^ 1ULL),
                   "--limit", "1000000"});
    check(guard_bad.exit_code == 0 && contains(guard_bad.out, "VM result: 1"),
          "guard returns 1 for wrong hash");

    expect_cli_fail(context, {"vm", "run", add_blob, "--reg", "r99=1"},
                    "vm run out-of-range register");
    expect_cli_fail(context, {"vm", "assemble", context.scratch("missing.vmasm")},
                    "vm assemble missing script", false);
    expect_cli_fail(context, {"vm", "disassemble", context.write_text("bad.tvm", "not a vm blob")},
                    "vm disassemble bad blob");
}

void test_pack_and_run_samples(TestContext& context) {
    const std::string callback_library = context.callback_library();
    auto expand_args = [&](std::vector<std::string> args) {
        for (std::string& arg : args) {
            arg = replace_all(std::move(arg), "{CALLBACK_LIB}", callback_library);
        }
        return args;
    };

    for (const SampleSpec& spec : sample_specs()) {
        std::string native_path = context.binary("tajimari_" + spec.name);
        std::string protected_path = context.scratch_exe(spec.name + "_protected");

        auto run_cases = [&](const std::string& bin_path, const std::string& kind) {
            for (size_t i = 0; i < spec.cases.size(); ++i) {
                const SampleCase& sc = spec.cases[i];
                RunResult res = context.run(
                    bin_path, expand_args(sc.args), sc.has_stdin ? sc.stdin_data : "");
                expect_result(res, sc.exit_code,
                              replace_all(sc.expected_out, "{PROGRAM}", bin_path),
                              replace_all(sc.expected_err, "{PROGRAM}", bin_path),
                              spec.name + " " + kind + " case " + std::to_string(i));
            }
        };

        run_cases(native_path, "native");

        RunResult pack = pack_executable(context, native_path, protected_path, {"--seed", "2024"});
        if (pack.exit_code != 0) {
            throw Error("pack " + spec.name + " failed: " + pack.err);
        }
        check(contains(pack.out, "Packed:"), "pack reports output for " + spec.name);
        check_target_vm_translated(pack, spec.name);
        check(contains(pack.out, "virtualized-guard"), "VM guard is enabled for " + spec.name);

        run_cases(protected_path, "protected");
    }
}

void test_pack_modes_and_inspect(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_fibonacci");

    struct ModeCase {
        std::string name;
        std::vector<std::string> extra_flags;
        std::vector<std::string> required_out;
        std::vector<std::string> forbidden_out;
    };

#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
    const std::vector<ModeCase> mode_cases = {
        {"no-target-vm", {"--no-target-vm"},
         {"virtualized-guard"}, {"target-virtualization", "code-scrubbed"}},
        {"no-compress", {"--no-compress"},
         {"virtualized-guard", "target-virtualization", "code-scrubbed"}, {"compressed"}},
        {"no-vm", {"--no-vm"},
         {"compressed", "target-virtualization", "code-scrubbed"}, {"virtualized-guard"}},
        {"plain", {"--no-vm", "--no-target-vm"},
         {"compressed"}, {"virtualized-guard", "target-virtualization", "code-scrubbed"}},
        {"anti-debug", {"--anti-debug"},
         {"anti-debug", "virtualized-guard", "target-virtualization", "code-scrubbed"}, {}},
        {"memory-protection", {"--memory-protection"},
         {"memory-protected", "virtualized-guard", "target-virtualization", "code-scrubbed"}, {}},
        {"import-protection", {"--import-protection"},
         {"import-protected", "virtualized-guard", "target-virtualization", "code-scrubbed"}, {}},
        {"string-protection", {"--string-protection"},
         {"string-protected", "virtualized-guard", "target-virtualization", "code-scrubbed"}, {}},
    };
#else
    const std::vector<ModeCase> mode_cases = {
        {"no-compress", {"--no-compress"}, {"virtualized-guard"}, {"compressed"}},
        {"no-vm", {"--no-vm"}, {"compressed"}, {"virtualized-guard"}},
        {"plain", {"--no-vm"}, {"compressed"}, {"virtualized-guard"}},
        {"anti-debug", {"--anti-debug"}, {"anti-debug", "compressed", "virtualized-guard"}, {}},
        {"memory-protection", {"--memory-protection"},
         {"memory-protected", "compressed", "virtualized-guard"}, {}},
        {"string-protection", {"--string-protection"},
         {"string-protected", "compressed", "virtualized-guard"}, {}},
    };
#endif

    for (const ModeCase& mode : mode_cases) {
        std::string out_path = context.scratch_exe("mode_" + mode.name);
        std::vector<std::string> flags = {"--seed", "99"};
        flags.insert(flags.end(), mode.extra_flags.begin(), mode.extra_flags.end());
        RunResult pack = pack_executable(context, sample, out_path, flags);
        if (pack.exit_code != 0) {
            throw Error("pack mode " + mode.name + " failed: " + pack.err);
        }

        RunResult inspect = context.run(tajimari, {"inspect", out_path});
        check(inspect.exit_code == 0 &&
                  contains(inspect.out, "Tajimari archive footer") &&
                  contains(inspect.out, "Protected payload") &&
                  contains(inspect.out, "format       :"),
              "inspect prints archive metadata for " + mode.name);
        for (const std::string& req : mode.required_out) {
            check(contains(inspect.out, req),
                  "mode " + mode.name + " flags include " + req + " (inspect: " + inspect.out + ")");
        }
        for (const std::string& forbid : mode.forbidden_out) {
            check(!contains(inspect.out, forbid),
                  "mode " + mode.name + " flags omit " + forbid);
        }
        expect_result(context.run(out_path, {"10"}), 0, kFib10Out, "",
                      "mode " + mode.name + " run");
    }

    // Virtual-machine detection flag.
    {
        std::string anti_vm_path = context.scratch_exe("mode_anti_vm");
        check(pack_executable(context, sample, anti_vm_path, {"--seed", "99", "--anti-vm"}).exit_code == 0,
              "pack anti-vm exits 0");
        RunResult inspect = context.run(tajimari, {"inspect", anti_vm_path});
        check(inspect.exit_code == 0 && contains(inspect.out, "anti-vm"), "inspect anti-vm flag");
        RunResult run = context.run(anti_vm_path, {"10"});
        if (tajimari::platform::virtual_machine_present()) {
            expect_result(run, 1, "", "unsupported environment\n",
                          "anti-vm mode under hypervisor");
        } else {
            expect_result(run, 0, kFib10Out, "", "anti-vm mode on host");
        }
    }

    // Inspect original unprotected sample.
    RunResult inspect_native = context.run(tajimari, {"inspect", sample});
    check(inspect_native.exit_code == 0 &&
              contains(inspect_native.out, "Executable") &&
              contains(inspect_native.out, "entry point") &&
              contains(inspect_native.out, "sections") &&
              !contains(inspect_native.out, "Tajimari archive footer"),
          "inspect native executable prints headers without archive footer");

    // Explicit shell image (--shell tajimari) vs default lightweight tajimari_stub.
    std::string shell_output = context.scratch_exe("shell_image");
    check(pack_executable(context, sample, shell_output, {"--seed", "11", "--shell", tajimari}).exit_code == 0,
          "pack with --shell exits 0");
    expect_result(context.run(shell_output, {"10"}), 0, kFib10Out, "", "--shell protected run");

    std::string stub_output = context.scratch_exe("stub_default");
    check(pack_executable(context, sample, stub_output, {"--seed", "11"}).exit_code == 0,
          "default pack with tajimari_stub exits 0");
    expect_result(context.run(stub_output, {"10"}), 0, kFib10Out, "", "default stub run");
    {
        auto stub_bytes = tajimari::platform::read_file(stub_output);
        auto full_bytes = tajimari::platform::read_file(shell_output);
        check(stub_bytes.size() < full_bytes.size(),
              "default tajimari_stub output is smaller than full tajimari CLI shell");
        std::string stub_raw(stub_bytes.begin(), stub_bytes.end());
        std::string stub_lower = stub_raw;
        std::transform(stub_lower.begin(), stub_lower.end(), stub_lower.begin(),
                       [](unsigned char c) {
                           return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a')
                                                         : static_cast<char>(c);
                       });
        // Check against shell + footer regions (excluding only the target's
        // filename identifier that macOS codesign may store when input is named
        // tajimari_*). Re-pack with a neutral input filename to audit strictly.
        std::string neutral_in =
            context.write_exe("app_target", tajimari::platform::read_file(sample));
        std::string neutral_out = context.scratch_exe("app_target_out");
        check(pack_executable(context, neutral_in, neutral_out, {"--seed", "11"}).exit_code == 0,
              "neutral-named pack exits 0");
        auto neutral_bytes = tajimari::platform::read_file(neutral_out);
        std::string neutral_raw(neutral_bytes.begin(), neutral_bytes.end());
        std::string neutral_lower = neutral_raw;
        std::transform(neutral_lower.begin(), neutral_lower.end(), neutral_lower.begin(),
                       [](unsigned char c) {
                           return (c >= 'A' && c <= 'Z') ? static_cast<char>(c - 'A' + 'a')
                                                         : static_cast<char>(c);
                       });
        const char* leaked = nullptr;
        size_t leak_pos = std::string::npos;
        auto probe_leak = [&](const std::string& hay, const char* needle) {
            if (leaked != nullptr) return;
            size_t pos = hay.find(needle);
            if (pos != std::string::npos) {
                leaked = needle;
                leak_pos = pos;
            }
        };
        probe_leak(neutral_lower, "tajimari");
        probe_leak(neutral_raw, "TJMR");
        probe_leak(neutral_raw, "TJHWID");
        probe_leak(neutral_raw, "PushImm");
        probe_leak(neutral_raw, "expand 32-byte k");
        probe_leak(neutral_raw, "HostNativeBridge");
        probe_leak(neutral_raw, "NativeHandlerTable");
        std::string leak_ctx;
        if (leaked != nullptr && leak_pos != std::string::npos) {
            size_t lo = leak_pos > 16 ? leak_pos - 16 : 0;
            size_t hi = std::min(neutral_raw.size(), leak_pos + 32);
            for (size_t k = lo; k < hi; ++k) {
                unsigned char ch = static_cast<unsigned char>(neutral_raw[k]);
                leak_ctx.push_back((ch >= 32 && ch < 127) ? static_cast<char>(ch) : '.');
            }
        }
        check(leaked == nullptr,
              std::string("default tajimari_stub output hides tool brand, magic, RTTI, and VM mnemonics (leaked: ") +
                  (leaked ? leaked : "") + " @" + std::to_string(leak_pos) + " [" + leak_ctx + "])");
    }

    // Seed determinism.
    auto pack_seed = [&](const std::string& stem, const std::string& seed) {
        std::string out = context.scratch_exe(stem);
        check(pack_executable(context, sample, out, {"--seed", seed}).exit_code == 0,
              "seeded pack exits 0");
        return tajimari::platform::read_file(out);
    };
    auto seed_a = pack_seed("seed_a", "555");
    check(seed_a == pack_seed("seed_b", "555"), "same seed produces identical protected file");
    check(seed_a != pack_seed("seed_c", "556"), "different seed changes protected file");

    // Default output name derives from input file stem.
    std::string input_copy = context.write_exe("named_input", tajimari::platform::read_file(sample));
    check(pack_executable(context, input_copy, "").exit_code == 0, "pack without -o exits 0");
    std::string expected_default = context.scratch_exe("named_input_protected");
    check(std::filesystem::exists(expected_default), "default output file exists");
    expect_result(context.run(expected_default, {"10"}), 0, kFib10Out, "", "default output run");

    // Tampering with encrypted payload or footer hash is rejected at startup.
    std::string base_path = context.scratch_exe("tampered_payload");
    check(pack_executable(context, sample, base_path, {"--seed", "31337"}).exit_code == 0,
          "pack for tamper test exits 0");
    auto packed_bytes = tajimari::platform::read_file(base_path);
    auto footer = tajimari::pack::parse_footer(packed_bytes);
    check(footer.has_value(), "packed file parses footer");

    auto tampered = packed_bytes;
    tampered[static_cast<size_t>(footer->payload_offset)] ^= 0x5A;
    RunResult tampered_run = context.run(context.write_exe("tampered_run", tampered), {"10"});
    check(tampered_run.exit_code != 0 && contains(tampered_run.err, "runtime error") &&
              !contains(tampered_run.err, "Tajimari"),
          "tampered payload reports neutral runtime error");

    auto bad_hash = packed_bytes;
    bad_hash[bad_hash.size() - tajimari::pack::FOOTER_SIZE + 64] ^= 1;
    RunResult bad_hash_run = context.run(context.write_exe("tampered_hash", bad_hash), {"10"});
    check(bad_hash_run.exit_code != 0 && contains(bad_hash_run.err, "runtime error") &&
              !contains(bad_hash_run.err, "Tajimari"),
          "corrupted footer hash reports neutral runtime error");
}

void test_sdk_licensing_and_virtual_files(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_sdk_sample");
    const std::string secret =
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    RunResult hwid = context.run(tajimari, {"license", "hwid"});
    check(hwid.exit_code == 0 && !trim_newlines(hwid.out).empty(),
          "license hwid prints a hardware identifier");

    RunResult generate = context.run(
        tajimari, {"license", "generate", "--secret", secret, "--user",
                   "alice", "--email", "a@example.com", "--data", "0102"});
    check(generate.exit_code == 0, "license generate exits 0");
    std::string serial = trim_newlines(generate.out);
    check(serial.rfind("TJ1.", 0) == 0, "license generate prints a serial");

    std::string greeting_path = context.write_text("greeting.txt", "virtual-content\n");
    std::string protected_path = context.scratch_exe("sdk_protected");
    RunResult pack = pack_executable(
        context, sample, protected_path,
        {"--seed", "7", "--license-secret", secret, "--virtual-file",
         "greeting.txt=" + greeting_path});
    if (pack.exit_code != 0) throw Error("pack SDK sample failed: " + pack.err);
    check_target_vm_translated(pack, "sdk_sample");
    check(contains(pack.out, "licensing") && contains(pack.out, "virtual-files"),
          "SDK pack enables licensing and virtual files");

    RunResult inspect = context.run(tajimari, {"inspect", protected_path});
    check(inspect.exit_code == 0 && contains(inspect.out, "licensing") &&
              contains(inspect.out, "virtual-files"),
          "SDK inspect reports licensing and virtual files");

    auto protected_bytes = tajimari::platform::read_file(protected_path);
    std::string protected_text(protected_bytes.begin(), protected_bytes.end());
    check(!contains(protected_text, "tajimari-sdk-secret") &&
              !contains(protected_text, "wide-secret") &&
              !contains(protected_text, "virtual-content"),
          "protected executable hides plaintext literals and virtual file contents");

    RunResult run = context.run(protected_path, {serial});
    if (run.exit_code != 0) {
        throw Error("protected SDK sample failed: exit=" + std::to_string(run.exit_code) +
                    " stderr=" + run.err);
    }
#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
    expect_result(run, 0,
                  "protected 1\nsecret tajimari-sdk-secret\nwide wide-secret\n"
                  "hwid 1 1\nserial 0 1\nuser alice a@example.com\ndata 0102\n"
                  "vfiles 1\nvfile greeting.txt 16 7669727475616c2d636f6e74656e740a\n"
                  "offline 1\n",
                  "", "protected SDK sample with serial");
#else
    check(contains(run.out, "secret tajimari-sdk-secret") &&
              contains(run.out, "wide wide-secret"),
          "SDK sample decrypts compile-time literals in fallback mode");
#endif

    RunResult bad = context.run(protected_path, {"NOT-A-VALID-SERIAL"});
    check(bad.exit_code == 0 && contains(bad.out, "serial 2 1") &&
              !contains(bad.out, "user alice"),
          "invalid serial reports TAJIMARI_SERIAL_INVALID");
    RunResult no_serial = context.run(protected_path, {});
    check(no_serial.exit_code == 0 && contains(no_serial.out, "serial 2 1"),
          "missing serial reports TAJIMARI_SERIAL_INVALID");

    // Ed25519 public-key licensing path.
    RunResult keygen = context.run(
        tajimari, {"license", "keygen", "--seed",
                   "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"});
    check(keygen.exit_code == 0, "license keygen exits 0");
    auto [private_key, public_key] = parse_keygen_output(keygen.out);
    check(private_key.size() == 64 &&
              public_key == "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
          "license keygen derives expected Ed25519 key pair");

    RunResult ed_gen = context.run(
        tajimari, {"license", "generate", "--private-key", private_key,
                   "--user", "bob", "--email", "b@example.com", "--data", "beef"});
    check(ed_gen.exit_code == 0, "Ed25519 license generate exits 0");
    std::string ed_serial = trim_newlines(ed_gen.out);
    check(ed_serial.rfind("TJE1.", 0) == 0, "Ed25519 license generate prints TJE1 serial");

    std::string ed_path = context.scratch_exe("sdk_protected_ed25519");
    RunResult ed_pack = pack_executable(
        context, sample, ed_path,
        {"--seed", "8", "--license-public-key", public_key, "--virtual-file",
         "greeting.txt=" + greeting_path});
    if (ed_pack.exit_code != 0) throw Error("pack Ed25519 SDK sample failed: " + ed_pack.err);
    check_target_vm_translated(ed_pack, "sdk_sample Ed25519");

    RunResult ed_run = context.run(ed_path, {ed_serial});
    if (ed_run.exit_code != 0) {
        throw Error("protected Ed25519 SDK sample failed: exit=" +
                    std::to_string(ed_run.exit_code) + " stderr=" + ed_run.err);
    }
#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
    expect_result(ed_run, 0,
                  "protected 1\nsecret tajimari-sdk-secret\nwide wide-secret\n"
                  "hwid 1 1\nserial 0 1\nuser bob b@example.com\ndata beef\n"
                  "vfiles 1\nvfile greeting.txt 16 7669727475616c2d636f6e74656e740a\n"
                  "offline 1\n",
                  "", "protected SDK sample with Ed25519 serial");
#else
    check(contains(ed_run.out, "secret tajimari-sdk-secret"),
          "Ed25519 SDK sample runs in fallback mode");
#endif
    RunResult ed_bad = context.run(ed_path, {"TJE1.invalid.invalid"});
    check(ed_bad.exit_code == 0 && contains(ed_bad.out, "serial 2 1"),
          "invalid Ed25519 serial reports TAJIMARI_SERIAL_INVALID");
}

void test_payload_string_protection(TestContext& context) {
    std::string protected_path = context.scratch_exe("string_protected");
    RunResult pack = pack_executable(
        context, context.binary("tajimari_fibonacci"), protected_path,
        {"--seed", "5", "--string-protection"});
    check(pack.exit_code == 0 && contains(pack.out, "string-protected"),
          "pack enables string protection");

    auto unpacked = tajimari::pack::unpack(tajimari::platform::read_file(protected_path));
    check(!contains(std::string(unpacked.payload.begin(), unpacked.payload.end()),
                    "fib_iterative("),
          "stored payload does not contain plaintext string literals");

    auto extracted = tajimari::runtime::extract_config(unpacked.payload);
    check(!extracted.config.string_ranges.empty(),
          "string protection stores protected ranges in runtime config");
    tajimari::runtime::apply_payload_protection(extracted.payload, extracted.config);
    check(contains(std::string(extracted.payload.begin(), extracted.payload.end()),
                   "fib_iterative("),
          "runtime config restores protected string literals");
}

void test_crafted_bundle_rejection(TestContext& context) {
#if !defined(__APPLE__) && !defined(__linux__) && !defined(_WIN32)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");
    auto shell = tajimari::platform::read_file(tajimari);
    auto target = tajimari::platform::read_file(context.binary("tajimari_fibonacci"));
    auto info = tajimari::binary::parse_binary(target);
    uint64_t target_entry =
        (info.format == tajimari::binary::Format::PE && info.entry_point != 0)
            ? info.entry_point
            : (info.main_entry_point != 0 ? info.main_entry_point
                                          : info.entry_point);

    auto make_minimal_program = [](uint16_t register_count) {
        tajimari::vm::Program program;
        program.register_count = register_count;
        tajimari::vm::HandlerDescriptor handler;
        handler.encoded_id = 0;
        handler.kind = tajimari::vm::Kind::Nop;
        program.handlers.push_back(handler);
        tajimari::vm::Instruction inst;
        inst.kind = tajimari::vm::Kind::Nop;
        program.instructions.push_back(inst);
        return program;
    };

    auto pack_crafted = [&](const std::string& stem, uint64_t seed,
                            std::vector<uint8_t> blob) {
        tajimari::pack::PackOptions opts;
        opts.compress = true;
        opts.virtualize = true;
        opts.seed = seed;
        opts.target_vm_blob = std::move(blob);
        return context.write_exe(stem, tajimari::pack::create_pack(shell, target, opts));
    };

    // 1. Below-bound register count (ARM64 needs >=37, x86-64 needs >=20).
    {
        uint16_t small_regs =
            info.architecture == tajimari::binary::Architecture::ARM_64 ? 33 : 17;
        std::string out = pack_crafted(
            "crafted_bundle_regs", 123,
            tajimari::targetvm::serialize_bundle(
                make_minimal_program(small_regs), {{target_entry - info.image_base, 0}}));
        RunResult r = context.run(out, {"10"});
        check(r.exit_code == 1 && contains(r.err, "scratch registers"),
              "crafted small-register bundle reports missing scratch registers: " + r.err);
    }

    // 2. Valid register count, but bundle does not map target entry point.
    {
        uint64_t bogus_offset = (target_entry - info.image_base) ^ 0x400ULL;
        if (info.main_entry_point >= info.image_base &&
            bogus_offset == info.main_entry_point - info.image_base) {
            bogus_offset ^= 0x800ULL;
        }
        std::string out = pack_crafted(
            "crafted_bundle_entry", 124,
            tajimari::targetvm::serialize_bundle(
                make_minimal_program(64), {{bogus_offset, 0}}));
        RunResult r = context.run(out, {"10"});
        check(r.exit_code == 1 && contains(r.err, "no entry"),
              "crafted missing-entry bundle reports missing entry: " + r.err);
    }

    // 3. Corrupted target VM bundle magic rejected at launch and inspect.
    {
        const std::string bad_text = "NOT_A_VALID_TARGET_VM_BUNDLE";
        std::string out = pack_crafted(
            "crafted_bundle_magic", 125,
            std::vector<uint8_t>(bad_text.begin(), bad_text.end()));
        RunResult r = context.run(out, {"10"});
        check(r.exit_code != 0 && contains(r.err, "Tajimari error"),
              "malformed target VM bundle fails cleanly");
        expect_cli_fail(context, {"inspect", out}, "inspect malformed target VM bundle");
    }
#endif
}

void test_cli_and_license_errors(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_sample");
    const std::string valid_hex64 =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const std::string bad_hex64(64, 'z');

    for (const char* flag : {"--help", "-h"}) {
        RunResult r = context.run(tajimari, {"pack", flag});
        check(r.exit_code == 0 && contains(r.out, "Usage:"),
              std::string("pack ") + flag + " prints usage");
    }

    std::string empty_file = context.write_text("empty_shell.bin", "");
    std::string vf_file = context.write_text("dup_vf.txt", "dup");
    std::string ok_script = context.write_text("vm_err_ok.vmasm", "mov r0, 1\nret r0\n");
    std::string ok_blob = context.scratch("vm_err_ok.tvm");
    check(context.run(tajimari, {"vm", "assemble", ok_script, "-o", ok_blob}).exit_code == 0,
          "assemble helper script exits 0");
    std::string bad_syntax = context.write_text("vm_bad_syntax.vmasm", "bogus_op r0, 1\n");
    std::string bad_label = context.write_text("vm_bad_label.vmasm", "jmp nowhere\n");

    const std::vector<std::pair<std::vector<std::string>, std::string>> bad_invocations = {
        // pack option validation
        {{"pack", sample, "-o"}, "pack missing -o value"},
        {{"pack", sample, "--output"}, "pack missing --output value"},
        {{"pack", sample, "--shell"}, "pack missing --shell value"},
        {{"pack", sample, "--shell", context.scratch("no_shell")}, "pack missing --shell file"},
        {{"pack", sample, "--shell", empty_file}, "pack empty --shell file"},
        {{"pack", sample, "--seed"}, "pack missing --seed value"},
        {{"pack", sample, "--seed", "not_a_num"}, "pack invalid --seed"},
        {{"pack", sample, "--license-secret"}, "pack missing --license-secret value"},
        {{"pack", sample, "--license-secret", "abcd"}, "pack short --license-secret"},
        {{"pack", sample, "--license-secret", bad_hex64}, "pack non-hex --license-secret"},
        {{"pack", sample, "--license-public-key"}, "pack missing --license-public-key value"},
        {{"pack", sample, "--license-public-key", "abcd"}, "pack short --license-public-key"},
        {{"pack", sample, "--license-public-key", bad_hex64}, "pack non-hex --license-public-key"},
        {{"pack", sample, "--virtual-file"}, "pack missing --virtual-file value"},
        {{"pack", sample, "--virtual-file", "no_equals"}, "pack --virtual-file without equals"},
        {{"pack", sample, "--virtual-file", "=" + vf_file}, "pack --virtual-file empty name"},
        {{"pack", sample, "--virtual-file", "a="}, "pack --virtual-file empty path"},
        {{"pack", sample, "--virtual-file", "a=" + context.scratch("missing_vf")},
         "pack --virtual-file missing file"},
        {{"pack", sample, "--virtual-file", "same=" + vf_file, "--virtual-file", "same=" + vf_file},
         "pack duplicate --virtual-file name"},
        {{"pack", sample, sample}, "pack extra input argument"},
        // license CLI validation
        {{"license"}, "license missing subcommand"},
        {{"license", "bogus"}, "license unknown subcommand"},
        {{"license", "hwid", "extra"}, "license hwid extra arg"},
        {{"license", "keygen", "--seed"}, "keygen missing --seed value"},
        {{"license", "keygen", "--seed", "deadbeef"}, "keygen short --seed"},
        {{"license", "keygen", "--unknown"}, "keygen unknown option"},
        {{"license", "generate"}, "generate without key"},
        {{"license", "generate", "--secret", valid_hex64, "--private-key", valid_hex64},
         "generate with both --secret and --private-key"},
        {{"license", "generate", "--secret", "abcd"}, "generate short --secret"},
        {{"license", "generate", "--private-key", "abcd"}, "generate short --private-key"},
        {{"license", "generate", "--secret", valid_hex64, "--expire", "20261301"},
         "generate invalid month in --expire"},
        {{"license", "generate", "--secret", valid_hex64, "--expire", "20260132"},
         "generate invalid day in --expire"},
        {{"license", "generate", "--secret", valid_hex64, "--expire", "202601"},
         "generate short --expire"},
        {{"license", "generate", "--secret", valid_hex64, "--max-build", "abcd1234"},
         "generate non-numeric --max-build"},
        {{"license", "generate", "--secret", valid_hex64, "--data", "abc"},
         "generate odd-length --data hex"},
        {{"license", "generate", "--secret", valid_hex64, "--data", "zzzz"},
         "generate non-hex --data"},
        {{"license", "generate", "--secret", valid_hex64, "--running-time", "abc"},
         "generate invalid --running-time"},
        {{"license", "generate", "--secret", valid_hex64, "--user"},
         "generate missing --user value"},
        {{"license", "generate", "--secret", valid_hex64, "--bogus", "x"},
         "generate unknown option"},
        // vm CLI validation
        {{"vm", "assemble"}, "vm assemble missing script"},
        {{"vm", "assemble", ok_script, "-o"}, "vm assemble missing -o value"},
        {{"vm", "assemble", ok_script, "--seed"}, "vm assemble missing --seed value"},
        {{"vm", "assemble", ok_script, "--bogus"}, "vm assemble unknown option"},
        {{"vm", "assemble", bad_syntax}, "vm assemble bad opcode"},
        {{"vm", "assemble", bad_label}, "vm assemble unknown label"},
        {{"vm", "disassemble"}, "vm disassemble missing blob"},
        {{"vm", "disassemble", ok_blob, ok_blob}, "vm disassemble extra argument"},
        {{"vm", "run"}, "vm run missing blob"},
        {{"vm", "run", ok_blob, "--limit", "0"}, "vm run rejects --limit 0"},
        {{"vm", "run", ok_blob, "--limit", "abc"}, "vm run rejects invalid --limit"},
        {{"vm", "run", ok_blob, "--reg", "badfmt"}, "vm run rejects malformed --reg"},
        {{"vm", "run", ok_blob, "--reg", "r=1"}, "vm run rejects empty register index"},
        {{"vm", "run", ok_blob, "--reg", "rx=1"}, "vm run rejects non-numeric register index"},
        {{"vm", "run", ok_blob, "--reg", "r256=1"}, "vm run rejects register index > 255"},
        {{"vm", "run", ok_blob, "--data", context.scratch("no_data")},
         "vm run rejects missing --data file"},
        {{"vm", "run", ok_blob, "--bogus"}, "vm run rejects unknown option"},
    };
    for (const auto& [args, label] : bad_invocations) {
        expect_cli_fail(context, args, label);
    }

#if defined(__APPLE__) || defined(_WIN32)
    expect_cli_fail(context, {"pack", context.callback_library()},
                    "pack rejects shared library");
#endif

    // Unseeded license keygen produces distinct valid 64-hex key pairs.
    RunResult kg1 = context.run(tajimari, {"license", "keygen"});
    RunResult kg2 = context.run(tajimari, {"license", "keygen"});
    check(kg1.exit_code == 0 && kg2.exit_code == 0, "unseeded license keygen exits 0");
    auto [priv1, pub1] = parse_keygen_output(kg1.out);
    auto [priv2, pub2] = parse_keygen_output(kg2.out);
    check(is_hex64(priv1) && is_hex64(pub1) && is_hex64(priv2) && is_hex64(pub2) &&
              priv1 != priv2 && pub1 != pub2,
          "two unseeded license keygen calls generate distinct valid key pairs");
}

void test_vm_tools_extended(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");

    // Default output naming for .vmasm and extensionless scripts.
    std::string auto_vmasm = context.write_text("auto_out.vmasm", "mov r0, 77\nret r0\n");
    check(context.run(tajimari, {"vm", "assemble", auto_vmasm, "--seed", "11"}).exit_code == 0,
          "vm assemble default .tvm output exits 0");
    std::string auto_tvm = context.scratch("auto_out.tvm");
    check(std::filesystem::exists(auto_tvm), "default .tvm file created");
    RunResult auto_run = context.run(tajimari, {"vm", "run", auto_tvm});
    check(auto_run.exit_code == 0 && contains(auto_run.out, "VM result: 77"),
          "default .tvm executes to 77");

    std::string raw_script = context.write_text("noext_script", "mov r0, 88\nret r0\n");
    check(context.run(tajimari, {"vm", "assemble", raw_script, "--seed", "12"}).exit_code == 0,
          "vm assemble extensionless script exits 0");
    check(std::filesystem::exists(context.scratch("noext_script.tvm")),
          "extensionless .tvm file created");

    // Comprehensive ALU, signed/unsigned branching, push/pop, call/ret.
    std::string alu_script = context.write_text(
        "alu_branch_call.vmasm",
        "mov r0, 100\nsub r0, 36\ndiv r0, 4\nshl r0, 2\nshr r0, 1\n"
        "or r0, 5\nand r0, 0x3f\nxor r0, 3\npush r0\ncall add_ten\n"
        "pop r1\nadd r0, r1\n"
        "mov r2, 0xffffffffffffffff\nmov r3, 1\ncmp r2, r3\njgt unsigned_gt_ok\n"
        "mov r0, 999\nret r0\n"
        "unsigned_gt_ok:\ncmp r2, r3\njslt signed_lt_ok\nmov r0, 998\nret r0\n"
        "signed_lt_ok:\nmov r4, 0xfffffffffffffff0\nsar r4, 2\nadd r4, 10\n"
        "add r0, r4\nret r0\n"
        "add_ten:\nadd r0, 10\nret\n");
    std::string alu_blob = context.scratch("alu_branch_call.tvm");
    check(context.run(tajimari, {"vm", "assemble", alu_script, "--seed", "33", "-o", alu_blob})
              .exit_code == 0,
          "vm assemble ALU/branch/call exits 0");
    RunResult alu_dis = context.run(tajimari, {"vm", "disassemble", alu_blob});
    check(alu_dis.exit_code == 0 && contains(alu_dis.out, "Call ->") &&
              contains(alu_dis.out, "JSlt ->") && contains(alu_dis.out, "Jgt ->"),
          "disassemble displays Call, JSlt, Jgt");
    RunResult alu_run = context.run(tajimari, {"vm", "run", alu_blob});
    check(alu_run.exit_code == 0 && contains(alu_run.out, "VM result: 92"),
          "ALU/branch/call program evaluates to 92 (got: " + alu_run.out + ")");

    // Read/write memory window roundtrip across store8/16/32/64 & load8/16/32/64.
    std::string mem_script = context.write_text(
        "mem_rw.vmasm",
        "mov r2, 0\nmov r3, 0x1122334455667788\nstore64 r0, r3, r2\n"
        "mov r4, 8\nmov r5, 0xaabbccdd\nstore32 r0, r5, r4\n"
        "mov r6, 12\nmov r7, 0xbeef\nstore16 r0, r7, r6\n"
        "mov r8, 14\nmov r9, 0x5a\nstore8 r0, r9, r8\n"
        "load64 r10, r0, r2\nload32 r11, r0, r4\nload16 r12, r0, r6\nload8 r13, r0, r8\n"
        "xor r10, r11\nxor r10, r12\nxor r10, r13\nret r10\n");
    std::string mem_blob = context.scratch("mem_rw.tvm");
    check(context.run(tajimari, {"vm", "assemble", mem_script, "--seed", "44", "-o", mem_blob})
              .exit_code == 0,
          "vm assemble memory rw exits 0");
    std::string data_buf = context.scratch("mem_buf.bin");
    tajimari::platform::write_file(data_buf, std::vector<uint8_t>(32, 0));
    uint64_t expected_mem = 0x1122334455667788ULL ^ 0xaabbccddULL ^ 0xbeefULL ^ 0x5aULL;
    RunResult mem_run = context.run(tajimari, {"vm", "run", mem_blob, "--data", data_buf});
    check(mem_run.exit_code == 0 &&
              contains(mem_run.out, "0x" + tajimari::hex_u64(expected_mem)),
          "memory rw roundtrip matches expected xor (got: " + mem_run.out + ")");

    // Out-of-bounds read against --data window fails cleanly.
    std::string oob_script = context.write_text("mem_oob.vmasm", "mov r2, 64\nload8 r3, r0, r2\nret r3\n");
    std::string oob_blob = context.scratch("mem_oob.tvm");
    check(context.run(tajimari, {"vm", "assemble", oob_script, "--seed", "45", "-o", oob_blob})
              .exit_code == 0,
          "vm assemble oob exits 0");
    expect_cli_fail(context, {"vm", "run", oob_blob, "--data", data_buf},
                    "out-of-bounds memory read");
}

void test_tampering_and_integrity(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_fibonacci");
    std::string packed_path = context.scratch_exe("integrity_base");
    check(pack_executable(context, sample, packed_path, {"--seed", "4242"}).exit_code == 0,
          "pack base binary for tamper suite");
    auto packed = tajimari::platform::read_file(packed_path);
    auto footer_opt = tajimari::pack::parse_footer(packed);
    check(footer_opt.has_value(), "base binary has valid footer");
    const auto footer = footer_opt.value();
    const size_t footer_base = packed.size() - tajimari::pack::FOOTER_SIZE;

    auto expect_tamper_rejected = [&](const std::string& stem, auto mutate,
                                      const std::string& needle,
                                      bool check_launch, const std::string& label) {
        auto mutated = packed;
        mutate(mutated);
        std::string path = context.write_exe(stem, mutated);
        if (check_launch) {
            RunResult run = context.run(path, {"10"});
            check(run.exit_code != 0 && contains(run.err, "runtime error") &&
                      !contains(run.err, "Tajimari"),
                  label + " fails launch cleanly without tool brand: " + run.err);
        }
        RunResult inspect = context.run(tajimari, {"inspect", path});
        check(inspect.exit_code != 0 && contains(inspect.err, needle),
              label + " fails inspect: " + inspect.err);
    };

    // 1. Shell prefix tampering breaks shell-digest key-mask unwrapping.
    check(footer.payload_offset > 64, "shell prefix has bytes to mutate");
    expect_tamper_rejected(
        "tamper_shell_prefix",
        [&](auto& b) { b[static_cast<size_t>(footer.payload_offset - 1)] ^= 0x01; },
        "Tajimari error", false, "shell prefix tampering");

    // 2-6. VM guard, target VM, footer key, footer nonce, unknown flag bit.
    if (footer.vm_size > 0) {
        expect_tamper_rejected(
            "tamper_vm_guard",
            [&](auto& b) { b[static_cast<size_t>(footer.vm_offset + footer.vm_size / 2)] ^= 0x3C; },
            "Tajimari error", true, "tampered VM guard blob");
    }
    if (footer.target_vm_size > 0) {
        expect_tamper_rejected(
            "tamper_target_vm",
            [&](auto& b) {
                b[static_cast<size_t>(footer.target_vm_offset + footer.target_vm_size / 2)] ^= 0xA5;
            },
            "Tajimari error", true, "tampered target VM blob");
    }
    expect_tamper_rejected("tamper_footer_key",
                           [&](auto& b) { b[footer_base + 72] ^= 0x80; },
                           "Tajimari error", true, "tampered footer wrapped key");
    expect_tamper_rejected("tamper_footer_nonce",
                           [&](auto& b) { b[footer_base + 104] ^= 0x04; },
                           "Tajimari error", true, "tampered footer nonce");
    expect_tamper_rejected("tamper_footer_flags",
                           [&](auto& b) { b[footer_base + 7] |= 0x80; },
                           "unknown flags", true, "unknown footer flag bit");

    // 7. Trailing bytes invalidate footer detection (treated as plain executable).
    {
        auto mutated = packed;
        const char trailer[] = "EXTRA";
        mutated.insert(mutated.end(), trailer, trailer + 5);
        RunResult inspect =
            context.run(tajimari, {"inspect", context.write_exe("tamper_trailing_bytes", mutated)});
        check(inspect.exit_code == 0 && !contains(inspect.out, "Tajimari archive footer"),
              "trailing bytes after footer are not recognized as archive");
    }

    // 8. Tampering in --no-vm and --no-compress modes is still rejected.
    for (const std::string& flag : {"--no-vm", "--no-compress"}) {
        std::string mode_path = context.scratch_exe("tamper_mode_" + flag.substr(2));
        check(pack_executable(context, sample, mode_path, {"--seed", "4243", flag}).exit_code == 0,
              "pack tamper variant " + flag);
        auto bytes = tajimari::platform::read_file(mode_path);
        auto f = tajimari::pack::parse_footer(bytes);
        check(f.has_value(), "variant footer parses");
        bytes[static_cast<size_t>(f->payload_offset + f->payload_size / 2)] ^= 0x11;
        RunResult run =
            context.run(context.write_exe("tamper_mutated_" + flag.substr(2), bytes), {"10"});
        check(run.exit_code != 0 && contains(run.err, "runtime error") &&
                  !contains(run.err, "Tajimari"),
              "tampered payload rejected in " + flag + " mode");
    }

#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
    // 9. Verify code scrubbing overwrites user code in default mode while
    //    --no-target-vm preserves it verbatim.
    {
        auto original = tajimari::platform::read_file(sample);
        auto info = tajimari::binary::parse_binary(original);
        const tajimari::binary::Section* text_section = nullptr;
        for (const auto& section : info.sections) {
            if (section.executable && section.file_size >= 64 &&
                (section.name == ".text" || section.name == "__text")) {
                text_section = &section;
                break;
            }
        }
        check(text_section != nullptr, "sample executable has .text/__text");

        auto scrubbed = tajimari::pack::unpack(packed);
        size_t off = static_cast<size_t>(text_section->file_offset);
        size_t len = static_cast<size_t>(text_section->file_size);
        check(off + len <= original.size() && off + len <= scrubbed.payload.size(),
              "text section within unpacked payload bounds");
        check(!std::equal(original.begin() + static_cast<std::ptrdiff_t>(off),
                          original.begin() + static_cast<std::ptrdiff_t>(off + len),
                          scrubbed.payload.begin() + static_cast<std::ptrdiff_t>(off)),
              "default target-VM pack scrubs original user code bytes");

        std::string plain_path = context.scratch_exe("no_scrub_check");
        check(pack_executable(context, sample, plain_path, {"--seed", "4242", "--no-target-vm"})
                  .exit_code == 0,
              "pack --no-target-vm succeeds");
        auto unscrubbed = tajimari::pack::unpack(tajimari::platform::read_file(plain_path));
        check(std::equal(original.begin() + static_cast<std::ptrdiff_t>(off),
                         original.begin() + static_cast<std::ptrdiff_t>(off + len),
                         unscrubbed.payload.begin() + static_cast<std::ptrdiff_t>(off)),
              "--no-target-vm preserves original user code bytes");
    }
#endif
}

void test_combined_protection_modes(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");

    struct TargetRun {
        std::string binary_name;
        std::vector<std::string> args;
        std::string expected_out;
    };

    const std::vector<TargetRun> targets = {
        {"tajimari_complex", {}, kComplexOut},
        {"tajimari_stress", {}, kStressOut},
        {"tajimari_atomic_simd", {}, kAtomicSimdOut},
        {"tajimari_global_order", {}, kGlobalOrderOut},
        {"tajimari_callback_fp", {context.callback_library()}, kCallbackFpOut},
    };

    for (size_t i = 0; i < targets.size(); ++i) {
        const TargetRun& item = targets[i];
        std::string out_path = context.scratch_exe("hardened_" + item.binary_name);
        // Exercise --output long option alongside the full hardening flag stack.
        RunResult pack = pack_executable(
            context, context.binary(item.binary_name), out_path,
            {"--seed", std::to_string(700 + i), "--anti-debug",
             "--memory-protection", "--import-protection",
             "--string-protection", "--resource-protection"},
            "--output");
        if (pack.exit_code != 0) {
            throw Error("hardened pack failed for " + item.binary_name + ": " + pack.err);
        }
        RunResult inspect = context.run(tajimari, {"inspect", out_path});
        check(inspect.exit_code == 0 &&
                  contains(inspect.out, "anti-debug") &&
                  contains(inspect.out, "memory-protected") &&
                  contains(inspect.out, "import-protected") &&
                  contains(inspect.out, "string-protected") &&
                  contains(inspect.out, "virtualized-guard"),
              "inspect hardened " + item.binary_name +
                  " lists all enabled hardening flags (got: " + inspect.out + ")");
#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
        check(contains(inspect.out, "target-virtualization") &&
                  contains(inspect.out, "code-scrubbed"),
              "inspect hardened " + item.binary_name +
                  " enables target-vm and code scrubbing");
        check(!contains(pack.err, "translation unavailable"),
              "hardened " + item.binary_name + " has no translator fallback");
#endif
        expect_result(context.run(out_path, item.args), 0, item.expected_out, "",
                      "hardened " + item.binary_name);
    }

    // --no-compress combined with hardening flags.
    std::string nocomp_path = context.scratch_exe("hardened_nocompress");
    check(pack_executable(context, context.binary("tajimari_complex"), nocomp_path,
                          {"--seed", "777", "--no-compress", "--memory-protection",
                           "--import-protection", "--string-protection"})
              .exit_code == 0,
          "pack hardened --no-compress exits 0");
    RunResult nocomp_inspect = context.run(tajimari, {"inspect", nocomp_path});
    check(nocomp_inspect.exit_code == 0 &&
              !contains(nocomp_inspect.out, "compressed") &&
              contains(nocomp_inspect.out, "memory-protected") &&
              contains(nocomp_inspect.out, "string-protected"),
          "inspect hardened --no-compress flags");
    expect_result(context.run(nocomp_path, {}), 0, kComplexOut, "",
                  "hardened --no-compress run");
}

void test_sdk_comprehensive_licensing_and_vfiles(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_sdk_full");

    // 1. Unprotected native run verifies safe local SDK fallbacks.
    {
        RunResult native = context.run(sample, {});
        check(native.exit_code == 0, "unprotected sdk_full exits 0");
        check(contains(native.out, "protected=0 crc=0 dbg=0/0 vm=0\n"),
              "unprotected sdk_full reports unprotected status: " + native.out);
        check(contains(native.out,
                       "strings=tajimari-full-secret-alpha|"
                       "tajimari-full-secret-beta|tajimari-wide-omega\n"),
              "unprotected sdk_full decrypts compile-time literals locally");
        check(contains(native.out, "free=1,1,0,1,1,0\n"),
              "unprotected sdk_full FreeString semantics match");
        check(contains(native.out,
                       "hwid needed=21 small=21:taji full=21:tajimari-unprotected\n"),
              "unprotected sdk_full returns fallback HWID: " + native.out);
        check(contains(native.out, "bad_data_rc=0,0\n"),
              "unprotected sdk_full rejects invalid GetSerialNumberData args");
        check(contains(native.out, "serial set=2 get=2 ok=1 state=2 "),
              "unprotected sdk_full reports TAJIMARI_SERIAL_INVALID");
        check(contains(native.out, "vfiles count=0 guards=1,1,0,0\n"),
              "unprotected sdk_full reports 0 virtual files and safe guards");
        check(contains(native.out, "activation=10,10,10,10,10,0,10,10,0,10\n"),
              "unprotected sdk_full reports TAJIMARI_ACTIVATION_NOT_AVAILABLE");
    }

    // 2. Obtain host HWID and generate HMAC + two Ed25519 key pairs.
    RunResult hwid_res = context.run(tajimari, {"license", "hwid"});
    check(hwid_res.exit_code == 0, "license hwid exits 0");
    const std::string host_hwid = trim_newlines(hwid_res.out);
    check(is_hex64(host_hwid), "host HWID is 64 hex chars");

    const std::string hmac_secret =
        "102030405060708090a0b0c0d0e0f001102030405060708090a0b0c0d0e0f001";
    RunResult kg1 = context.run(tajimari, {"license", "keygen", "--seed", std::string(64, '1')});
    RunResult kg2 = context.run(tajimari, {"license", "keygen", "--seed", std::string(64, '2')});
    check(kg1.exit_code == 0 && kg2.exit_code == 0, "seeded keygens exit 0");
    auto [ed_priv1, ed_pub1] = parse_keygen_output(kg1.out);
    auto [ed_priv2, ed_pub2] = parse_keygen_output(kg2.out);
    check(is_hex64(ed_priv1) && is_hex64(ed_pub1) && is_hex64(ed_priv2) &&
              is_hex64(ed_pub2) && ed_pub1 != ed_pub2,
          "two distinct seeded Ed25519 keypairs derived");

    auto gen_serial = [&](const std::vector<std::string>& extra) {
        std::vector<std::string> args = {"license", "generate"};
        args.insert(args.end(), extra.begin(), extra.end());
        RunResult r = context.run(tajimari, args);
        if (r.exit_code != 0) throw Error("license generate failed: " + r.err);
        return trim_newlines(r.out);
    };
    auto tamper_tail = [](std::string s) {
        // Mutate the penultimate base64url char (always carries real payload/sig bits,
        // never trailing padding bits).
        const size_t idx = s.size() >= 2 ? s.size() - 2 : s.size() - 1;
        s[idx] = (s[idx] == 'A') ? 'B' : 'A';
        return s;
    };

    const std::string wrong_hwid(64, '0');
    std::string hmac_valid = gen_serial(
        {"--secret", hmac_secret, "--user", "Alice", "--email", "alice@tajimari.dev",
         "--expire", "20991231", "--max-build", "20991231", "--hwid", host_hwid,
         "--running-time", "60", "--data", "deadbeef00ff"});
    std::string hmac_expired = gen_serial(
        {"--secret", hmac_secret, "--user", "Alice", "--expire", "20200101"});
    std::string hmac_maxbuild = gen_serial(
        {"--secret", hmac_secret, "--user", "Alice", "--max-build", "20200101"});
    std::string hmac_bad_hwid = gen_serial(
        {"--secret", hmac_secret, "--user", "Alice", "--hwid", wrong_hwid});
    std::string hmac_combo = gen_serial(
        {"--secret", hmac_secret, "--user", "Alice", "--expire", "20200101",
         "--max-build", "20200101", "--hwid", wrong_hwid});
    std::string hmac_tampered = tamper_tail(hmac_valid);

    std::string ed1_valid = gen_serial(
        {"--private-key", ed_priv1, "--user", "Bob", "--email", "bob@tajimari.dev",
         "--expire", "20990615", "--max-build", "20990615", "--hwid", host_hwid,
         "--running-time", "120", "--data", "cafe01"});
    std::string ed1_expired = gen_serial(
        {"--private-key", ed_priv1, "--user", "Bob", "--expire", "20200101"});
    std::string ed1_bad_hwid = gen_serial(
        {"--private-key", ed_priv1, "--user", "Bob", "--hwid", wrong_hwid});
    std::string ed1_combo = gen_serial(
        {"--private-key", ed_priv1, "--user", "Bob", "--expire", "20200101",
         "--max-build", "20200101", "--hwid", wrong_hwid});
    std::string ed2_wrong_key = gen_serial(
        {"--private-key", ed_priv2, "--user", "Eve", "--email", "e@x.dev"});
    std::string ed1_tampered = tamper_tail(ed1_valid);

    // 3. Create 3 virtual files: text, binary with NULs/high bytes, and 0-byte empty.
    std::string vf_text_path = context.write_text("vf_alpha.txt", "hello virtual world\n");
    std::string vf_bin_path = context.scratch("vf_binary.bin");
    tajimari::platform::write_file(
        vf_bin_path, std::vector<uint8_t>{0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x00, 0x42});
    std::string vf_empty_path = context.write_text("vf_empty.dat", "");

    // 4. Pack HMAC-only, Ed25519-only, and Dual-key + hardened + 3 virtual files.
    auto pack_sdk = [&](const std::string& out_name, const std::vector<std::string>& extra) {
        std::string out_path = context.scratch_exe(out_name);
        std::vector<std::string> flags = {"--seed", "808"};
        flags.insert(flags.end(), extra.begin(), extra.end());
        RunResult r = pack_executable(context, sample, out_path, flags);
        if (r.exit_code != 0) throw Error("pack " + out_name + " failed: " + r.err);
        check_target_vm_translated(r, out_name);
        return out_path;
    };

    std::string hmac_bin = pack_sdk("sdk_full_hmac", {"--license-secret", hmac_secret});
    std::string ed_bin = pack_sdk("sdk_full_ed25519", {"--license-public-key", ed_pub1});
    std::string dual_bin = pack_sdk(
        "sdk_full_dual",
        {"--license-secret", hmac_secret, "--license-public-key", ed_pub1,
         "--anti-debug", "--memory-protection", "--import-protection",
         "--string-protection",
         "--virtual-file", "alpha.txt=" + vf_text_path,
         "--virtual-file", "nested/binary.bin=" + vf_bin_path,
         "--virtual-file", "empty.dat=" + vf_empty_path});

    {
        auto bytes = tajimari::platform::read_file(dual_bin);
        std::string raw(bytes.begin(), bytes.end());
        check(!contains(raw, "tajimari-full-secret-alpha") &&
                  !contains(raw, "tajimari-full-secret-beta") &&
                  !contains(raw, "tajimari-wide-omega") &&
                  !contains(raw, "hello virtual world"),
              "dual protected binary hides all literals and virtual file data");
    }

#if defined(__APPLE__) || defined(__linux__) || defined(_WIN32)
    const int expected_vm = tajimari::platform::virtual_machine_present() ? 1 : 0;

    // 5. HMAC-only binary: validates TJ1 constraints and rejects TJE1.
    {
        RunResult r = context.run(
            hmac_bin, {hmac_valid, hmac_expired, hmac_maxbuild, hmac_bad_hwid,
                       hmac_combo, hmac_tampered, ed1_valid});
        check(r.exit_code == 0, "sdk_full_hmac run exits 0: " + r.err);
        check(contains(r.out, "protected=1 crc=1 dbg=0/0 vm=" +
                                  std::to_string(expected_vm) + "\n"),
              "sdk_full_hmac reports protected runtime flags: " + r.out);
        check(contains(r.out,
                       "strings=tajimari-full-secret-alpha|"
                       "tajimari-full-secret-beta|tajimari-wide-omega\n"),
              "sdk_full_hmac decrypts all compile-time strings");
        check(contains(r.out, "free=1,1,0,1,1,0\n"),
              "sdk_full_hmac FreeString semantics match");
        check(contains(r.out, "hwid needed=65 small=5:" + host_hwid.substr(0, 4) +
                                  " full=65:" + host_hwid + "\n"),
              "sdk_full_hmac HWID matches host HWID and truncates properly: " + r.out);
        check(contains(r.out, "bad_data_rc=0,0\n"),
              "sdk_full_hmac rejects invalid GetSerialNumberData args");
        check(contains(r.out,
                       "serial set=0 get=0 ok=1 state=0 exp=2099-12-31 "
                       "maxb=2099-12-31 rt=60 user=Alice email=alice@tajimari.dev "
                       "udata=deadbeef00ff\n"),
              "HMAC valid serial populates all metadata: " + r.out);
        check(contains(r.out, "serial set=8 get=8 ok=1 state=8 exp=2020-01-01 "),
              "HMAC expired serial returns TAJIMARI_SERIAL_EXPIRED (8): " + r.out);
        check(contains(r.out,
                       "serial set=64 get=64 ok=1 state=64 exp=0000-00-00 maxb=2020-01-01 "),
              "HMAC max-build expired returns TAJIMARI_SERIAL_BUILD_EXPIRED (64): " + r.out);
        check(contains(r.out, "serial set=32 get=32 ok=1 state=32 "),
              "HMAC wrong HWID returns TAJIMARI_SERIAL_HWID_MISMATCH (32): " + r.out);
        check(contains(r.out, "serial set=104 get=104 ok=1 state=104 "),
              "HMAC combined failure returns 8|32|64=104: " + r.out);
        check(count_occurrences(r.out, "serial set=2 get=2 ok=1 state=2 ") == 2,
              "HMAC-only binary rejected both tampered TJ1 and valid TJE1");
        check(contains(r.out, "activation=1,0,6,1,0,1,1,0,1,0\n"),
              "offline activation/deactivation roundtrip succeeds: " + r.out);
    }

    // 6. Ed25519-only binary: validates TJE1 constraints and rejects TJ1 & wrong keypair.
    {
        RunResult r = context.run(
            ed_bin, {ed1_valid, ed1_expired, ed1_bad_hwid, ed1_combo,
                     ed1_tampered, ed2_wrong_key, hmac_valid});
        check(r.exit_code == 0, "sdk_full_ed25519 run exits 0: " + r.err);
        check(contains(r.out,
                       "serial set=0 get=0 ok=1 state=0 exp=2099-06-15 "
                       "maxb=2099-06-15 rt=120 user=Bob email=bob@tajimari.dev "
                       "udata=cafe01\n"),
              "Ed25519 valid serial populates all metadata: " + r.out);
        check(contains(r.out, "serial set=8 get=8 ok=1 state=8 "),
              "Ed25519 expired serial returns TAJIMARI_SERIAL_EXPIRED (8)");
        check(contains(r.out, "serial set=32 get=32 ok=1 state=32 "),
              "Ed25519 bad HWID returns TAJIMARI_SERIAL_HWID_MISMATCH (32)");
        check(contains(r.out, "serial set=104 get=104 ok=1 state=104 "),
              "Ed25519 combined failure returns 104");
        check(count_occurrences(r.out, "serial set=2 get=2 ok=1 state=2 ") == 3,
              "Ed25519-only binary rejected tampered TJE1, wrong-keypair TJE1, and TJ1");
    }

    // 7. Dual-key + hardened + 3 virtual files binary.
    {
        RunResult r = context.run(
            dual_bin, {"NOT-VALID", hmac_valid, ed1_expired, ed1_valid, ed2_wrong_key});
        check(r.exit_code == 0, "sdk_full_dual run exits 0: " + r.err);
        check(contains(r.out,
                       "serial set=0 get=0 ok=1 state=0 exp=2099-12-31 "
                       "maxb=2099-12-31 rt=60 user=Alice email=alice@tajimari.dev "
                       "udata=deadbeef00ff\n"),
              "dual binary accepts TJ1 serial");
        check(contains(r.out,
                       "serial set=0 get=0 ok=1 state=0 exp=2099-06-15 "
                       "maxb=2099-06-15 rt=120 user=Bob email=bob@tajimari.dev "
                       "udata=cafe01\n"),
              "dual binary accepts TJE1 serial in the same process");
        check(contains(r.out, "serial set=8 get=8 ok=1 state=8 "),
              "dual binary reflects runtime switch to expired serial");
        check(contains(r.out, "vfiles count=3 guards=1,1,0,0\n"),
              "dual binary exposes 3 virtual files with intact guards");
        check(contains(r.out,
                       "vfile[0]=alpha.txt ok=1 size=20 "
                       "hex=68656c6c6f207669727475616c20776f726c640a\n"),
              "dual binary vfile[0] alpha.txt matches");
        check(contains(r.out, "vfile[1]=nested/binary.bin ok=1 size=8 hex=00017f80feff0042\n"),
              "dual binary vfile[1] binary content with NULs matches");
        check(contains(r.out, "vfile[2]=empty.dat ok=1 size=0 hex=\n"),
              "dual binary vfile[2] 0-byte empty file matches");
    }
#else
    RunResult win_run = context.run(dual_bin, {hmac_valid});
    check(win_run.exit_code == 0 &&
              contains(win_run.out,
                       "strings=tajimari-full-secret-alpha|"
                       "tajimari-full-secret-beta|tajimari-wide-omega\n"),
          "Windows fallback sdk_full decrypts compile-time literals");
#endif
}

void test_stripped_binary_packing(TestContext& context) {
#if !defined(__APPLE__) && !defined(__linux__) && !defined(_WIN32)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");
#if defined(__APPLE__) || defined(__linux__)
    std::string strip_bin;
    for (const char* candidate : {"/usr/bin/strip", "/bin/strip", "/usr/local/bin/strip"}) {
        if (std::filesystem::exists(candidate)) {
            strip_bin = candidate;
            break;
        }
    }
    check(!strip_bin.empty(), "strip utility is available on POSIX host");
#endif

    struct StrippedTarget {
        std::string name;
        std::vector<std::string> args;
        std::string expected_out;
    };

    const std::vector<StrippedTarget> targets = {
        {"tajimari_fibonacci", {"10"}, kFib10Out},
        {"tajimari_complex", {}, kComplexOut},
        {"tajimari_global_order", {}, kGlobalOrderOut},
    };

    for (size_t i = 0; i < targets.size(); ++i) {
        const StrippedTarget& item = targets[i];
        // On Windows, copying the PE executable alone into a fresh temp dir
        // without any sibling .pdb/.map exercises symbol-less PE64 packing.
        std::string stripped_path =
            context.write_exe("stripped_" + item.name,
                              tajimari::platform::read_file(context.binary(item.name)));
#if defined(__APPLE__) || defined(__linux__)
        RunResult strip_res = context.run(strip_bin, {stripped_path});
        if (strip_res.exit_code != 0) {
            throw Error("strip failed on " + item.name + ": " + strip_res.err);
        }
#endif
        expect_result(context.run(stripped_path, item.args), 0, item.expected_out, "",
                      "stripped native " + item.name);

        std::string packed_path = context.scratch_exe("stripped_packed_" + item.name);
        RunResult pack = pack_executable(
            context, stripped_path, packed_path, {"--seed", std::to_string(900 + i)});
        if (pack.exit_code != 0) {
            throw Error("pack stripped " + item.name + " failed: " + pack.err);
        }
        check(contains(pack.out, "target-virtualization") &&
                  contains(pack.out, "code-scrubbed") &&
                  !contains(pack.err, "translation unavailable"),
              "stripped " + item.name + " virtualized and scrubbed without fallback");

        RunResult inspect = context.run(tajimari, {"inspect", packed_path});
        check(inspect.exit_code == 0 &&
                  contains(inspect.out, "target-virtualization") &&
                  contains(inspect.out, "code-scrubbed"),
              "inspect stripped packed " + item.name);

        expect_result(context.run(packed_path, item.args), 0, item.expected_out, "",
                      "stripped protected " + item.name);
    }
#endif
}

void test_runtime_io_and_env_edge_cases(TestContext& context) {
    const std::string native_io = context.binary("tajimari_runtime_io");

    std::vector<std::string> extra_args = {"", "hello world", "a=b;c'd\"e"};
    for (int i = 0; i < 20; ++i) extra_args.push_back("arg_" + std::to_string(i));

    auto build_args = [&](const std::string& io_file) {
        std::vector<std::string> args = {io_file};
        args.insert(args.end(), extra_args.begin(), extra_args.end());
        return args;
    };

    const std::vector<std::pair<std::string, std::string>> env = {
        {"TAJIMARI_E2E_ENV", "tajimari-env-42"}};

    std::string native_file = context.scratch("runtime_io_native.bin");
    RunResult native = context.run(native_io, build_args(native_file), "", env);
    check(native.exit_code == 0, "native runtime_io exits 0 (stderr: " + native.err + ")");
    check(contains(native.out, "env=tajimari-env-42\n") &&
              contains(native.out, "io=36:tajimari:1\n") &&
              contains(native.out, "rec=161:159 expr=176:1 bsearch=2 ") &&
              contains(native.out, "math=75:11:15:-9876543210:123456789012:-19.50:ok\n") &&
              contains(native.out, "extra_argc=23 [0]=<> [1]=<hello world> [2]=<a=b;c'd\"e>"),
          "native runtime_io output matches: " + native.out);
    check(native.err == "runtime_io_stderr:ok:23\n",
          "native runtime_io emits expected stderr: " + native.err);
    auto expected_file_bytes = tajimari::platform::read_file(native_file);

    const std::vector<std::pair<std::string, std::vector<std::string>>> modes = {
        {"default", {}},
        {"hardened",
         {"--anti-debug", "--memory-protection", "--import-protection", "--string-protection"}},
    };
    for (size_t i = 0; i < modes.size(); ++i) {
        std::string packed_io = context.scratch_exe("runtime_io_" + modes[i].first);
        std::vector<std::string> flags = {"--seed", std::to_string(1000 + i)};
        flags.insert(flags.end(), modes[i].second.begin(), modes[i].second.end());
        RunResult pack = pack_executable(context, native_io, packed_io, flags);
        if (pack.exit_code != 0) {
            throw Error("pack runtime_io (" + modes[i].first + ") failed: " + pack.err);
        }
        check_target_vm_translated(pack, "runtime_io (" + modes[i].first + ")");

        std::string io_file = context.scratch("runtime_io_out_" + modes[i].first + ".bin");
        expect_result(context.run(packed_io, build_args(io_file), "", env),
                      0, native.out, native.err,
                      "protected runtime_io (" + modes[i].first + ")");
        check(tajimari::platform::read_file(io_file) == expected_file_bytes,
              "protected runtime_io wrote identical binary file bytes");

        if (i == 0) {
            RunResult usage = context.run(packed_io, {});
            check(usage.exit_code == 2 && contains(usage.err, "usage: runtime_io"),
                  "protected runtime_io missing args returns exit 2");
            RunResult unset_run =
                context.run(packed_io, {context.scratch("runtime_io_unset.bin")});
            check(unset_run.exit_code == 0 && contains(unset_run.out, "env=(unset)\n"),
                  "protected runtime_io sees unset env variable");
        }
    }

    // Large 24 KiB printable ASCII stdin on protected checksum.
    {
        std::string large_input(24576, '\0');
        uint32_t state = 0x12345678U;
        for (char& ch : large_input) {
            state = state * 1664525U + 1013904223U;
            ch = static_cast<char>(0x20U + ((state >> 24) % 95U));
        }
        uint64_t expected_hash = tajimari::fnv1a64(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(large_input.data()), large_input.size()));
        std::string packed_checksum = context.scratch_exe("checksum_large");
        check(pack_executable(context, context.binary("tajimari_checksum"),
                              packed_checksum, {"--seed", "1050"})
                  .exit_code == 0,
              "pack checksum for large stdin test");
        expect_result(context.run(packed_checksum, {}, large_input), 0,
                      "fnv1a64=" + tajimari::hex_u64(expected_hash) + "\n", "",
                      "protected checksum 24 KiB stdin");
    }

    // Edge exit codes (0, 1, 125, 255) on protected tajimari_exit_status.
    {
        std::string packed_exit = context.scratch_exe("exit_status_edges");
        check(pack_executable(context, context.binary("tajimari_exit_status"),
                              packed_exit, {"--seed", "1051"})
                  .exit_code == 0,
              "pack exit_status for edge code test");
        for (int code : {0, 1, 125, 255}) {
            std::string arg = std::to_string(code);
            expect_result(context.run(packed_exit, {arg}), code,
                          "returning " + arg + "\n", "", "protected exit_status " + arg);
        }
    }
}

void test_concurrency_and_nested_callbacks(TestContext& context) {
    const std::string native_bin = context.binary("tajimari_concurrency_callbacks");
    const std::string callback_lib = context.callback_library();
    const std::string expected_out =
        "nested 95 37.00\nconcurrent 12 1014\nqueue 16300100\n"
        "atexit second\natexit first\n";

    expect_result(context.run(native_bin, {callback_lib}), 0, expected_out, "",
                  "native concurrency_callbacks");

    const std::vector<std::pair<std::string, std::vector<std::string>>> modes = {
        {"default", {}},
        {"hardened", {"--memory-protection", "--import-protection", "--string-protection"}},
    };
    for (size_t i = 0; i < modes.size(); ++i) {
        std::string packed_bin = context.scratch_exe("concurrency_" + modes[i].first);
        std::vector<std::string> flags = {"--seed", std::to_string(1100 + i)};
        flags.insert(flags.end(), modes[i].second.begin(), modes[i].second.end());
        RunResult pack = pack_executable(context, native_bin, packed_bin, flags);
        if (pack.exit_code != 0) {
            throw Error("pack concurrency_callbacks (" + modes[i].first + ") failed: " + pack.err);
        }
        check_target_vm_translated(pack, "concurrency_callbacks (" + modes[i].first + ")");
        expect_result(context.run(packed_bin, {callback_lib}), 0, expected_out, "",
                      "protected concurrency_callbacks (" + modes[i].first + ")");
    }
}

void test_selective_function_virtualization(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_fibonacci");

    // CLI error handling for --virtualize-function works on all platforms.
    expect_cli_fail(context, {"pack", sample, "--virtualize-function"},
                    "--virtualize-function missing argument");
    expect_cli_fail(context, {"pack", sample, "--virtualize-function", "main", "--no-target-vm"},
                    "--virtualize-function with --no-target-vm");
    expect_cli_fail(context,
                    {"pack", sample, "--virtualize-function", "nonexistent_function_xyz_404"},
                    "--virtualize-function unknown symbol");

#if !defined(__APPLE__) && !defined(__linux__) && !defined(_WIN32)
    return;
#else
    auto original = tajimari::platform::read_file(sample);
    auto info = tajimari::binary::parse_binary(original);
    if (const std::string sym = tajimari::symbols::auto_discover_symbols(sample);
        !sym.empty()) {
        tajimari::symbols::merge_external_symbols(
            info, tajimari::symbols::load_external_symbols(sym, info));
    }
    auto functions = tajimari::targetvm::discover_functions(original, info);
    check(functions.size() >= 2,
          "fibonacci sample exposes at least 2 functions for selective virtualization");

    const tajimari::targetvm::FunctionInfo* entry_fn = nullptr;
    std::vector<const tajimari::targetvm::FunctionInfo*> hookable_non_entry;
    auto is_crt_helper = [&](const tajimari::targetvm::FunctionInfo& fn) {
        const std::string& name = fn.name;
        if (name == "_start" || name == "deregister_tm_clones" ||
            name == "register_tm_clones" || name == "__do_global_dtors_aux" ||
            name == "frame_dummy" || name == "_init" || name == "_fini") {
            return true;
        }
        if (info.format == tajimari::binary::Format::PE) {
            if (info.entry_point != 0 && fn.address == info.entry_point) {
                return true;
            }
            if (name == "mainCRTStartup" || name == "__chkstk" ||
                name.rfind("__scrt_", 0) == 0 ||
                name.rfind("__security_", 0) == 0 ||
                name.rfind("__report_", 0) == 0 ||
                name.rfind("_RTC_", 0) == 0 ||
                name.rfind("_guard_", 0) == 0 ||
                name.rfind("__acrt_", 0) == 0 ||
                name.rfind("__vcrt_", 0) == 0 ||
                name.rfind("__GSHandlerCheck", 0) == 0 ||
                name.rfind("__CxxFrameHandler", 0) == 0) {
                return true;
            }
        }
        return false;
    };
    for (const auto& fn : functions) {
        if (fn.is_entry && fn.can_hook_native) {
            entry_fn = &fn;
        } else if (fn.is_entry && entry_fn == nullptr) {
            entry_fn = &fn;
        } else if (fn.can_hook_native && !fn.is_initializer && !is_crt_helper(fn)) {
            hookable_non_entry.push_back(&fn);
        }
    }
    check(entry_fn != nullptr, "fibonacci sample has an entry function");
    check(!hookable_non_entry.empty(),
          "fibonacci sample has hookable non-entry functions");

    // On PE64 Release (no PDB), prefer a clean hookable function for test 1 if
    // mainCRTStartup is too small, and keep test 2 focused on user/helper funcs.
    const tajimari::targetvm::FunctionInfo* primary_sel = entry_fn;
    if (info.format == tajimari::binary::Format::PE && !primary_sel->can_hook_native) {
        primary_sel = hookable_non_entry[0];
    }
    std::vector<const tajimari::targetvm::FunctionInfo*> non_entry_sel;
    for (const auto* fn : hookable_non_entry) {
        if (fn->address == primary_sel->address) continue;
        non_entry_sel.push_back(fn);
#ifdef _WIN32
        if (non_entry_sel.size() >= 4) break;
#endif
    }
    check(!non_entry_sel.empty(), "fibonacci sample has distinct non-entry callees");

    auto file_range_for = [&](const tajimari::targetvm::FunctionInfo& fn) -> std::pair<size_t, size_t> {
        for (const auto& sec : info.sections) {
            if (fn.address >= sec.address && fn.address < sec.address + sec.file_size) {
                size_t off = static_cast<size_t>(sec.file_offset + (fn.address - sec.address));
                size_t avail = static_cast<size_t>(sec.file_size - (fn.address - sec.address));
                return {off, std::min<size_t>(static_cast<size_t>(fn.size), avail)};
            }
        }
        throw Error("could not map function to file range");
    };

    const auto [entry_off, entry_len] = file_range_for(*primary_sel);
    const auto [callee_off, callee_len] = file_range_for(*non_entry_sel[0]);
    const std::string primary_spec =
        (primary_sel->name == "main" || primary_sel->name == "_main")
            ? "main"
            : ("0x" + tajimari::hex_u64(primary_sel->address));

    // 1. Virtualize ONLY main/primary (virtualized entry calling unselected native helpers).
    {
        std::string out_path = context.scratch_exe("selective_main_only");
        RunResult pack = pack_executable(
            context, sample, out_path,
            {"--seed", "1201", "--virtualize-function", primary_spec});
        if (pack.exit_code != 0) {
            throw Error("selective main-only pack failed: " + pack.err);
        }
        check(contains(pack.out, "1 selected virtualized functions") &&
                  contains(pack.out, "target-virtualization") &&
                  contains(pack.out, "code-scrubbed"),
              "selective main-only pack summary matches: " + pack.out);

        auto unpacked = tajimari::pack::unpack(tajimari::platform::read_file(out_path));
        auto bundle = tajimari::targetvm::parse_bundle(unpacked.target_vm_blob);
        check(bundle.selective && bundle.entries.size() == 1 &&
                  bundle.entries[0].image_offset == primary_sel->image_offset &&
                  bundle.entries[0].byte_size == primary_sel->size,
              "main-only bundle is TJMB v3 with 1 entry");

        // Selected function bytes scrubbed; unselected helper bytes preserved verbatim.
        check(!std::equal(original.begin() + static_cast<std::ptrdiff_t>(entry_off),
                          original.begin() + static_cast<std::ptrdiff_t>(entry_off + entry_len),
                          unpacked.payload.begin() + static_cast<std::ptrdiff_t>(entry_off)),
              "selected main bytes are scrubbed");
        check(std::equal(original.begin() + static_cast<std::ptrdiff_t>(callee_off),
                         original.begin() + static_cast<std::ptrdiff_t>(callee_off + callee_len),
                         unpacked.payload.begin() + static_cast<std::ptrdiff_t>(callee_off)),
              "unselected helper bytes remain intact native code");

        expect_result(context.run(out_path, {"10"}), 0, kFib10Out, "",
                      "selective main-only fib(10)");
        expect_result(context.run(out_path, {"20"}), 0,
                      "fib(20) = 6765\nfib_iterative(20) = 6765\n", "",
                      "selective main-only fib(20)");

        RunResult inspect = context.run(tajimari, {"inspect", out_path});
        check(inspect.exit_code == 0 && contains(inspect.out, "selective v3, 1 virtualized"),
              "inspect reports selective v3 bundle: " + inspect.out);
    }

    // 2. Virtualize ONLY hookable non-entry functions (leaving main 100% NATIVE!).
    // Native main jumps into pre-signed native->VM trampolines for every virtualized callee.
    {
        std::string out_path = context.scratch_exe("selective_native_main");
        std::vector<std::string> flags = {"--seed", "1202"};
        for (const auto* fn : non_entry_sel) {
            flags.push_back("--virtualize-function");
            flags.push_back("0x" + tajimari::hex_u64(fn->address));
        }
        RunResult pack = pack_executable(context, sample, out_path, flags);
        if (pack.exit_code != 0) {
            throw Error("selective native-main pack failed: " + pack.err);
        }
        check(contains(pack.out, std::to_string(non_entry_sel.size()) +
                                     " selected virtualized functions"),
              "selective native-main pack count matches: " + pack.out);

        auto unpacked = tajimari::pack::unpack(tajimari::platform::read_file(out_path));
        auto bundle = tajimari::targetvm::parse_bundle(unpacked.target_vm_blob);
        check(bundle.selective && bundle.entries.size() == non_entry_sel.size(),
              "native-main bundle has exact selected non-entry count");

        // Unselected primary remains intact native code; selected callee is scrubbed.
        check(std::equal(original.begin() + static_cast<std::ptrdiff_t>(entry_off),
                         original.begin() + static_cast<std::ptrdiff_t>(entry_off + entry_len),
                         unpacked.payload.begin() + static_cast<std::ptrdiff_t>(entry_off)),
              "unselected main remains intact native code");
        check(!std::equal(original.begin() + static_cast<std::ptrdiff_t>(callee_off),
                          original.begin() + static_cast<std::ptrdiff_t>(callee_off + callee_len),
                          unpacked.payload.begin() + static_cast<std::ptrdiff_t>(callee_off)),
              "selected non-entry callee bytes are scrubbed");

        expect_result(context.run(out_path, {"10"}), 0, kFib10Out, "",
                      "selective native-main fib(10)");
        expect_result(context.run(out_path, {"20"}), 0,
                      "fib(20) = 6765\nfib_iterative(20) = 6765\n", "",
                      "selective native-main fib(20)");
        expect_result(context.run(out_path, {"-1"}), 2, "",
                      "fibonacci: n must be non-negative\n",
                      "selective native-main error path");
    }

    // 3. Selective virtualization combined with hardening flags.
    {
        std::string out_path = context.scratch_exe("selective_hardened");
        RunResult pack = pack_executable(
            context, sample, out_path,
            {"--seed", "1203",
             "--virtualize-function", "0x" + tajimari::hex_u64(primary_sel->address),
             "--virtualize-function", "0x" + tajimari::hex_u64(non_entry_sel[0]->address),
             "--memory-protection", "--string-protection"});
        if (pack.exit_code != 0) {
            throw Error("selective hardened pack failed: " + pack.err);
        }
        auto unpacked = tajimari::pack::unpack(tajimari::platform::read_file(out_path));
        auto bundle = tajimari::targetvm::parse_bundle(unpacked.target_vm_blob);
        check(bundle.selective && bundle.entries.size() == 2,
              "selective hardened bundle has 2 selected functions");
        expect_result(context.run(out_path, {"10"}), 0, kFib10Out, "",
                      "selective hardened fib(10)");
    }
#endif
}

void test_mutation_ultra_and_multivm(TestContext& context) {
#if !defined(__APPLE__) && !defined(__linux__) && !defined(_WIN32)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_fibonacci");
    const std::string kFib20Out = "fib(20) = 6765\nfib_iterative(20) = 6765\n";

    auto original = tajimari::platform::read_file(sample);
    auto info = tajimari::binary::parse_binary(original);
    if (const std::string sym = tajimari::symbols::auto_discover_symbols(sample);
        !sym.empty()) {
        tajimari::symbols::merge_external_symbols(
            info, tajimari::symbols::load_external_symbols(sym, info));
    }
    auto funcs = tajimari::targetvm::discover_functions(original, info);
    bool has_main_sym = false;
    const tajimari::targetvm::FunctionInfo* mutate_fn = nullptr;
    const tajimari::targetvm::FunctionInfo* helper_fn = nullptr;
    for (const auto& fn : funcs) {
        if ((fn.name == "main" || fn.name == "_main") && fn.can_hook_native) {
            has_main_sym = true;
            mutate_fn = &fn;
            continue;
        }
        if (!fn.is_entry && fn.can_hook_native && !fn.is_initializer && fn.size >= 32) {
            if (helper_fn == nullptr) {
                helper_fn = &fn;
            } else if (mutate_fn == nullptr) {
                mutate_fn = &fn;
            }
        }
    }
    check(helper_fn != nullptr && mutate_fn != nullptr,
          "fibonacci exposes hookable functions for mutation and ultra modes");
    const std::string mutate_spec =
        has_main_sym ? "main" : ("0x" + tajimari::hex_u64(mutate_fn->address));

    // 1. Mutation-only on main (or primary hookable function on symbol-less Release PE).
    {
        std::string out_path = context.scratch_exe("m1_mutate_main");
        RunResult pack = pack_executable(
            context, sample, out_path, {"--seed", "1301", "--mutate-function", mutate_spec});
        if (pack.exit_code != 0) throw Error("mutate-only pack failed: " + pack.err);
        check(contains(pack.out, "1 mutated"), "mutate-only summary reports 1 mutated: " + pack.out);
        expect_result(context.run(out_path, {"20"}), 0, kFib20Out, "", "mutate-only fib(20)");
    }

    // 2. Full Ultra + Multi-VM (--ultra --vm-count 3).
    {
        std::string out_path = context.scratch_exe("m1_ultra_multivm");
        RunResult pack = pack_executable(
            context, sample, out_path, {"--seed", "1302", "--ultra", "--vm-count", "3"});
        if (pack.exit_code != 0) throw Error("ultra multi-vm pack failed: " + pack.err);
        check(contains(pack.out, "VMs"), "multi-vm pack summary reports VMs: " + pack.out);
        RunResult insp = context.run(tajimari, {"inspect", out_path});
        check(insp.exit_code == 0 && contains(insp.out, "v4"),
              "inspect reports TJMB v4 for multi-VM ultra binary");
        expect_result(context.run(out_path, {"20"}), 0, kFib20Out, "", "ultra multi-vm fib(20)");
    }

    // 3. Mixed-Mode (Mutated primary + Ultra helper + Multi-VM + Memory Protection).
    {
        std::string out_path = context.scratch_exe("m1_mixed_mode");
        RunResult pack = pack_executable(
            context, sample, out_path,
            {"--seed", "1303",
             "--mutate-function", mutate_spec,
             "--ultra-function", "0x" + tajimari::hex_u64(helper_fn->address),
             "--vm-count", "2",
             "--memory-protection"});
        if (pack.exit_code != 0) throw Error("mixed-mode pack failed: " + pack.err);
        check(contains(pack.out, "1 mutated"), "mixed-mode reports mutated function: " + pack.out);
        expect_result(context.run(out_path, {"20"}), 0, kFib20Out, "", "mixed-mode fib(20)");
    }
#endif
}

void test_lock_to_key_revocation_and_crc(TestContext& context) {
#if !defined(__APPLE__) && !defined(__linux__) && !defined(_WIN32)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_lock_to_key");

    // 1. Capture expected native secret computation result.
    RunResult native_res = context.run(sample, {"--no-serial"});
    check(native_res.exit_code == 0 && contains(native_res.out, "unexpected="),
          "native lock_to_key computes baseline: " + native_res.out);
    const size_t eq_pos = native_res.out.find("unexpected=");
    const size_t nl_pos = native_res.out.find('\n', eq_pos);
    const std::string expected_val =
        native_res.out.substr(eq_pos + 11, nl_pos - (eq_pos + 11));

    // 2. Generate Ed25519 keypair + lock-key.
    RunResult kg = context.run(
        tajimari, {"license", "keygen", "--seed",
                   "11223344556677889900aabbccddeeff11223344556677889900aabbccddeeff"});
    check(kg.exit_code == 0, "license keygen succeeds");
    std::string priv_key, pub_key, lock_key;
    {
        std::string txt = normalize_newlines(kg.out);
        for (size_t s = 0; s < txt.size();) {
            size_t e = txt.find('\n', s);
            if (e == std::string::npos) e = txt.size();
            std::string line = txt.substr(s, e - s);
            if (line.rfind("private ", 0) == 0) priv_key = line.substr(8);
            else if (line.rfind("public ", 0) == 0) pub_key = line.substr(7);
            else if (line.rfind("lock-key ", 0) == 0) lock_key = line.substr(9);
            s = e + 1;
        }
    }
    check(is_hex64(priv_key) && is_hex64(pub_key) && is_hex64(lock_key),
          "license keygen prints private, public, and lock-key");

    RunResult gen_ok = context.run(
        tajimari, {"license", "generate", "--private-key", priv_key, "--user", "ValidUser"});
    RunResult gen_rev = context.run(
        tajimari, {"license", "generate", "--private-key", priv_key, "--user", "RevokedUser"});
    check(gen_ok.exit_code == 0 && gen_rev.exit_code == 0, "serial generation succeeds");
    const std::string valid_serial = trim_newlines(gen_ok.out);
    const std::string revoked_serial = trim_newlines(gen_rev.out);

    // 3. Discover locked_secret_compute (by symbol name or sole hookable non-entry function).
    std::string lock_target_spec = "locked_secret_compute";
    {
        auto raw_bin = tajimari::platform::read_file(sample);
        auto binfo = tajimari::binary::parse_binary(raw_bin);
        auto funcs = tajimari::targetvm::discover_functions(raw_bin, binfo);
        bool has_named = false;
        uint64_t fallback_va = 0;
        for (const auto& fn : funcs) {
            if (fn.name == "locked_secret_compute" || fn.name == "_locked_secret_compute") {
                has_named = true;
                break;
            }
            if (!fn.is_entry && fn.address != binfo.entry_point &&
                fn.can_hook_native && !fn.is_initializer &&
                fn.name != "_start" && fn.name != "deregister_tm_clones" &&
                fn.name != "register_tm_clones" && fn.name != "__do_global_dtors_aux" &&
                fn.name != "frame_dummy" && fn.name != "_init" && fn.name != "_fini" &&
                fallback_va == 0) {
                fallback_va = fn.address;
            }
        }
        if (!has_named && fallback_va != 0) {
            lock_target_spec = "0x" + tajimari::hex_u64(fallback_va);
        }
    }

    // 4. Pack with Ed25519 public key + Lock-to-Key on locked_secret_compute + revocation.
    const std::string out_path = context.scratch_exe("lock_to_key_protected");
    RunResult pack = pack_executable(
        context, sample, out_path,
        {"--seed", "1401",
         "--license-public-key", pub_key,
         "--lock-key", lock_key,
         "--lock-function", lock_target_spec,
         "--revoke-serial", revoked_serial,
         "--memory-protection"});
    if (pack.exit_code != 0) throw Error("lock-to-key pack failed: " + pack.err);
    check(contains(pack.out, "1 locked"), "pack reports 1 locked function: " + pack.out);

    // Verify private key and lock_key never appear in the protected file.
    const auto prot_bytes = tajimari::platform::read_file(out_path);
    std::vector<uint8_t> raw_lock_key;
    check(tajimari::license::hex_decode(lock_key, raw_lock_key) && raw_lock_key.size() == 32,
          "decode lock_key");
    check(std::search(prot_bytes.begin(), prot_bytes.end(),
                      raw_lock_key.begin(), raw_lock_key.end()) == prot_bytes.end(),
          "lock_key is absent from protected binary");

    // 4a. Without a serial: calling locked_secret_compute hard-exits non-zero.
    RunResult no_ser = context.run(out_path, {"--no-serial"});
    check(no_ser.exit_code != 0 && !contains(no_ser.out, "unexpected="),
          "locked function blocked without valid serial");

    // 4b. With revoked serial: returns serial_state=4 (TAJIMARI_SERIAL_REVOKED) and exits 2.
    RunResult rev_run = context.run(out_path, {revoked_serial});
    check(rev_run.exit_code == 2 && contains(rev_run.out, "serial_state=4"),
          "revoked serial rejected with TAJIMARI_SERIAL_REVOKED: " + rev_run.out);

    // 4c. With valid serial: unlocks locked_secret_compute & returns exact value + CRC=1.
    RunResult ok_run = context.run(out_path, {valid_serial});
    check(ok_run.exit_code == 0 &&
              contains(ok_run.out, "crc_before=1") &&
              contains(ok_run.out, "serial_state=0") &&
              contains(ok_run.out, "secret_result=" + expected_val),
          "valid Ed25519 serial unlocks Lock-to-Key function: " + ok_run.out);

    // 5. Real-time TajimariIsValidImageCRC() detects live disk tampering (1 -> 0).
    const std::string crc_copy = context.scratch_exe("lock_to_key_crc_tamper");
    std::filesystem::copy_file(utf8_fs_path(out_path), utf8_fs_path(crc_copy),
                               std::filesystem::copy_options::overwrite_existing);
    RunResult crc_run = context.run(crc_copy, {"ignored", "--tamper-file", crc_copy});
    check(crc_run.exit_code == 0 &&
              contains(crc_run.out, "crc_before=1") &&
              contains(crc_run.out, "crc_after=0"),
          "TajimariIsValidImageCRC detects live disk tamper (1 -> 0): " + crc_run.out);
#ifdef _WIN32
    // Verify the Windows rename-aside .orig backup stays strictly inside
    // TestContext's temp directory and clean it up explicitly.
    const std::string orig_backup = crc_copy + ".orig";
    check(orig_backup.rfind(context.temp_dir(), 0) == 0,
          "lock_to_key tamper .orig backup stays inside temp directory");
    std::error_code rm_ec;
    std::filesystem::remove(utf8_fs_path(orig_backup), rm_ec);
    check(!std::filesystem::exists(utf8_fs_path(sample + ".orig")),
          "no stray .orig file created next to source lock_to_key binary");
#endif
#endif
}

void test_symbols_project_watermark_and_inplace(TestContext& context) {
#if !defined(__APPLE__) && !defined(__linux__) && !defined(_WIN32)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");
    const std::string fib_bin = context.binary("tajimari_fibonacci");
    const std::string kFib20Out = "fib(20) = 6765\nfib_iterative(20) = 6765\n";

    // 1. External .map symbol loading + .tjproj project packing + watermark scan.
    {
        auto orig = tajimari::platform::read_file(fib_bin);
        auto info = tajimari::binary::parse_binary(orig);
        auto funcs = tajimari::targetvm::discover_functions(orig, info);
        check(funcs.size() >= 2, "fibonacci has functions for external map");
        uint64_t helper_va = 0;
        for (const auto& fn : funcs) {
            if (!fn.is_entry && fn.can_hook_native && !fn.is_initializer && fn.size >= 32) {
                helper_va = fn.address;
                break;
            }
        }
        check(helper_va != 0, "found hookable helper VA");

        const std::string map_path = context.write_text(
            "custom_fib.map",
            "0x" + tajimari::hex_u64(helper_va) + " external_secret_helper\n");
        const std::string out_proj = context.scratch_exe("proj_wm_fib");

        tajimari::packager::PackRequest req;
        req.input_path = fib_bin;
        req.output_path = out_proj;
        req.symbols_path = map_path;
        req.seed = 1501;
        req.watermark = tajimari::project::parse_watermark_spec("Customer-ACME-2026");
        req.ultra_function_names.push_back("external_secret_helper");
        const std::string proj_path = context.scratch("fib.tjproj");
        tajimari::project::save_project(proj_path, req);

        RunResult pack = context.run(tajimari, {"pack", "--project", proj_path});
        if (pack.exit_code != 0) throw Error("project pack failed: " + pack.err);
        expect_result(context.run(out_proj, {"20"}), 0, kFib20Out, "",
                      "project-packed binary with external .map symbol runs");

        RunResult wm_ok = context.run(
            tajimari, {"watermark", "scan", out_proj, "--watermark", "Customer-ACME-2026"});
        check(wm_ok.exit_code == 0 && contains(wm_ok.out, "match: YES"),
              "watermark scan matches expected string: " + wm_ok.out);
        RunResult wm_bad = context.run(
            tajimari, {"watermark", "scan", out_proj, "--watermark", "Wrong-Customer"});
        check(wm_bad.exit_code == 1 && contains(wm_bad.out, "match: NO"),
              "watermark scan rejects mismatched string: " + wm_bad.out);
    }

    // 2. In-Place Section Injection on executables (Tier-1 + Tier-2) & shared library!
    {
        // 2a. Executable Tier-1 (tajimari_fibonacci) — zero shell, tiny size, embedded watermark.
        const std::string ip_fib = context.scratch_exe("inplace_fib");
        RunResult pack = context.run(
            tajimari, {"pack", fib_bin, "-o", ip_fib, "--in-place",
                       "--watermark", "InPlace-Fib-OK", "--seed", "1502"});
        if (pack.exit_code != 0) throw Error("in-place fib failed: " + pack.err);
        check(contains(pack.out, "In-place protected:"), "in-place reports injection: " + pack.out);
        expect_result(context.run(ip_fib, {"20"}), 0, kFib20Out, "", "in-place fib(20)");
        RunResult wm = context.run(
            tajimari, {"watermark", "scan", ip_fib, "--watermark", "InPlace-Fib-OK"});
        check(wm.exit_code == 0 && contains(wm.out, "match: YES"),
              "in-place executable watermark scanned: " + wm.out);

        // 2b. Executable Tier-2 (tajimari_stress — large mutated section requiring new segment).
        const std::string stress_bin = context.binary("tajimari_stress");
        const std::string ip_stress = context.scratch_exe("inplace_stress");
        RunResult spack = context.run(
            tajimari, {"pack", stress_bin, "-o", ip_stress, "--in-place",
                       "--watermark", "InPlace-Stress-T2", "--seed", "1503"});
        if (spack.exit_code != 0) throw Error("in-place stress failed: " + spack.err);
        expect_result(context.run(ip_stress, {}), 0, kStressOut, "", "in-place Tier-2 stress");
        RunResult swm = context.run(
            tajimari, {"watermark", "scan", ip_stress, "--watermark", "InPlace-Stress-T2"});
        check(swm.exit_code == 0 && contains(swm.out, "match: YES"),
              "in-place Tier-2 watermark scanned: " + swm.out);

        // 2c. Shared library (.dylib / .so / .dll) in-place injection loaded dynamically!
        const std::string orig_lib = context.callback_library();
        const std::string ext = std::filesystem::path(orig_lib).extension().string();
        const std::string ip_lib = context.scratch("libcallback_inplace" + ext);
        RunResult lpack = context.run(
            tajimari, {"pack", orig_lib, "-o", ip_lib, "--in-place", "--seed", "1504"});
        if (lpack.exit_code != 0) throw Error("in-place shared lib failed: " + lpack.err);
        const std::string expected_out =
            "nested 95 37.00\nconcurrent 12 1014\nqueue 16300100\n"
            "atexit second\natexit first\n";
        expect_result(context.run(context.binary("tajimari_concurrency_callbacks"), {ip_lib}),
                      0, expected_out, "",
                      "in-place mutated shared library loaded by concurrency_callbacks");

        // 2d. Explicit --in-place --mutate-function on exported symbol.
        const std::string lock_bin = context.binary("tajimari_lock_to_key");
        const std::string ip_explicit = context.scratch_exe("inplace_explicit_fn");
        RunResult epack = context.run(
            tajimari, {"pack", lock_bin, "-o", ip_explicit, "--in-place",
                       "--mutate-function", "locked_secret_compute", "--seed", "1505"});
        if (epack.exit_code != 0) {
            throw Error("in-place explicit mutate-function failed: " + epack.err);
        }
        check(contains(epack.out, "1 mutated"),
              "in-place explicit mutate-function reports 1 mutated: " + epack.out);
        RunResult native_lock = context.run(lock_bin, {"--no-serial"});
        RunResult ip_lock = context.run(ip_explicit, {"--no-serial"});
        check(native_lock.exit_code == 0 && ip_lock.exit_code == 0 &&
                  ip_lock.out == native_lock.out,
              "in-place explicit mutated function produces exact output");
    }
#endif
}

void test_windows_utf8_tjsdk_and_temp_hygiene(TestContext& context) {
#if !defined(_WIN32)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");

    // 1. Dedicated executable .tjsdk section presence on all Windows SDK binaries.
    for (const char* sdk_bin_name :
         {"tajimari_sdk_sample", "tajimari_sdk_full", "tajimari_lock_to_key"}) {
        const auto bytes = tajimari::platform::read_file(context.binary(sdk_bin_name));
        const auto info = tajimari::binary::parse_binary(bytes);
        bool has_tjsdk = false;
        for (const auto& sec : info.sections) {
            if (sec.name == ".tjsdk" && sec.executable && sec.size > 0) {
                has_tjsdk = true;
                break;
            }
        }
        check(has_tjsdk, std::string(sdk_bin_name) + " contains executable .tjsdk section");
    }

    // 2. UTF-8 / non-ASCII (Chinese) directory & filenames: pack, inspect, and run.
    {
        const std::string cn_dir = context.scratch("测试目录_Tajimari中文");
        std::filesystem::create_directories(utf8_fs_path(cn_dir));
        const std::string cn_in = cn_dir + "\\斐波那契_输入.exe";
        const std::string cn_out = cn_dir + "\\保护输出_文件.exe";
        tajimari::platform::write_file(
            cn_in, tajimari::platform::read_file(context.binary("tajimari_fibonacci")));

        RunResult pack = pack_executable(context, cn_in, cn_out, {"--seed", "1601"});
        if (pack.exit_code != 0) {
            throw Error("UTF-8 Chinese pack failed: " + pack.err);
        }
        check_target_vm_translated(pack, "UTF-8 Chinese path");

        RunResult inspect = context.run(tajimari, {"inspect", cn_out});
        check(inspect.exit_code == 0 &&
                  contains(inspect.out, "target-virtualization") &&
                  contains(inspect.out, "code-scrubbed"),
              "UTF-8 Chinese inspect reports target-virtualization + code-scrubbed");

        expect_result(context.run(cn_out, {"10"}), 0, kFib10Out, "",
                      "UTF-8 Chinese protected executable run");
    }

    // 3. Zero leaked %TEMP%/rt-* temp directories when running Target VM binaries.
    {
        auto count_rt_temp_dirs = []() -> size_t {
            std::error_code ec;
            const auto temp_root = std::filesystem::temp_directory_path(ec);
            if (ec) return 0;
            size_t count = 0;
            for (const auto& entry : std::filesystem::directory_iterator(temp_root, ec)) {
                if (ec) break;
                if (!entry.is_directory(ec)) continue;
                const auto name = fs_path_to_utf8(entry.path().filename());
                if (name.rfind("rt-", 0) == 0) {
                    ++count;
                }
            }
            return count;
        };

        const std::string vm_out = context.scratch_exe("temp_hygiene_complex");
        RunResult pack = pack_executable(
            context, context.binary("tajimari_complex"), vm_out, {"--seed", "1602"});
        check(pack.exit_code == 0, "pack complex for temp hygiene check");
        check_target_vm_translated(pack, "temp_hygiene_complex");

        const size_t before = count_rt_temp_dirs();
        expect_result(context.run(vm_out, {}), 0, kComplexOut, "",
                      "Target VM complex run for temp hygiene");
        const size_t after = count_rt_temp_dirs();
        check(after <= before,
              "Target VM execution leaked rt-* temp directory on Windows (before=" +
                  std::to_string(before) + " after=" + std::to_string(after) + ")");
    }
#endif
}

#ifdef _WIN32
size_t count_windows_rt_temp_dirs() {
    std::error_code ec;
    const auto temp_root = std::filesystem::temp_directory_path(ec);
    if (ec) return 0;
    size_t count = 0;
    for (const auto& entry : std::filesystem::directory_iterator(temp_root, ec)) {
        if (ec) break;
        if (!entry.is_directory(ec)) continue;
        const auto name = fs_path_to_utf8(entry.path().filename());
        if (name.rfind("rt-", 0) == 0) {
            ++count;
        }
    }
    return count;
}

void verify_pe64_inplace_structure(const std::vector<uint8_t>& image,
                                   const std::string& label,
                                   bool require_pdata = true) {
    check(image.size() >= 0x100 && image[0] == 'M' && image[1] == 'Z',
          label + ": valid MZ header");
    const uint32_t nt_off = tajimari::read_u32(image, 0x3C, "PE e_lfanew");
    check(nt_off + 0x108 <= image.size() &&
              tajimari::read_u32(image, nt_off, "PE sig") == 0x00004550U &&
              tajimari::read_u16(image, nt_off + 24, "PE opt magic") == 0x20BU,
          label + ": valid PE32+ signature");

    const uint16_t num_secs = tajimari::read_u16(image, nt_off + 6, "PE nsec");
    const uint16_t opt_sz = tajimari::read_u16(image, nt_off + 20, "PE opt sz");
    const size_t opt_off = static_cast<size_t>(nt_off) + 24U;
    const size_t sec_table = opt_off + opt_sz;
    check(sec_table + static_cast<size_t>(num_secs) * 40U <= image.size(),
          label + ": section headers within image bounds");

    // 1. IMAGE_DLLCHARACTERISTICS_GUARD_CF (0x4000) must be cleared.
    const uint16_t dll_chars = tajimari::read_u16(image, opt_off + 70, "PE dll chars");
    check((dll_chars & 0x4000U) == 0U,
          label + ": IMAGE_DLLCHARACTERISTICS_GUARD_CF cleared");

    // 2. Must contain executable RX `.tjm` section.
    bool has_tjm = false;
    uint32_t tjm_rva = 0;
    uint32_t tjm_vsz = 0;
    uint32_t tjm_rsz = 0;
    uint32_t tjm_roff = 0;
    for (uint16_t i = 0; i < num_secs; ++i) {
        const size_t sh = sec_table + static_cast<size_t>(i) * 40U;
        if (std::memcmp(image.data() + sh, ".tjm\0\0\0\0", 8) == 0) {
            has_tjm = true;
            tjm_vsz = tajimari::read_u32(image, sh + 8, "tjm vsz");
            tjm_rva = tajimari::read_u32(image, sh + 12, "tjm rva");
            tjm_rsz = tajimari::read_u32(image, sh + 16, "tjm rsz");
            tjm_roff = tajimari::read_u32(image, sh + 20, "tjm roff");
            const uint32_t chars = tajimari::read_u32(image, sh + 36, "tjm chars");
            check((chars & 0x60000020U) == 0x60000020U,
                  label + ": .tjm section has CNT_CODE|MEM_EXECUTE|MEM_READ");
            check(tjm_vsz > 0 && tjm_rsz > 0 &&
                      static_cast<size_t>(tjm_roff) + tjm_rsz <= image.size(),
                  label + ": .tjm section raw data within file bounds");
            break;
        }
    }
    check(has_tjm, label + ": contains injected .tjm section");

    // 3. Rebuilt DataDirectory[3] (.pdata) points into .tjm, is strictly sorted,
    //    and covers relocated .tjm functions.
    const uint32_t num_dirs = tajimari::read_u32(image, opt_off + 108, "PE dd cnt");
    if (require_pdata) {
        check(num_dirs > 3, label + ": PE has Exception Directory slot");
        const uint32_t pdata_rva = tajimari::read_u32(image, opt_off + 136, "pdata rva");
        const uint32_t pdata_sz = tajimari::read_u32(image, opt_off + 140, "pdata sz");
        check(pdata_rva >= tjm_rva &&
                  pdata_rva + pdata_sz <= tjm_rva + std::max(tjm_vsz, tjm_rsz) &&
                  pdata_sz >= 12U && (pdata_sz % 12U) == 0U,
              label + ": rebuilt .pdata lives inside .tjm and is 12-byte aligned");
        const size_t pdata_off = static_cast<size_t>(tjm_roff) + (pdata_rva - tjm_rva);
        check(pdata_off + pdata_sz <= image.size(), label + ": .pdata within file bounds");
        uint32_t prev_begin = 0;
        bool saw_tjm_entry = false;
        const size_t count = pdata_sz / 12U;
        for (size_t i = 0; i < count; ++i) {
            const uint32_t b = tajimari::read_u32(image, pdata_off + i * 12U + 0U, "rf b");
            const uint32_t e = tajimari::read_u32(image, pdata_off + i * 12U + 4U, "rf e");
            check(b < e && b >= prev_begin,
                  label + ": rebuilt .pdata entry " + std::to_string(i) + " sorted and valid");
            prev_begin = b;
            if (b >= tjm_rva && e <= tjm_rva + std::max(tjm_vsz, tjm_rsz)) {
                saw_tjm_entry = true;
            }
        }
        check(saw_tjm_entry, label + ": rebuilt .pdata contains relocated .tjm RUNTIME_FUNCTION");
    }
}
#endif

void test_windows_native_features(TestContext& context) {
#if !defined(_WIN32)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_win_features");

    // Baseline native execution: static TLS (7 threads + main intact), SRWLOCK,
    // __chkstk >20 KiB + /GS cookie, InitOnce + FLS callback + TlsAlloc +
    // VirtualAlloc/Protect, delay-load version.dll, CPUID/RDTSC, PDB/MAP fns.
    RunResult native = context.run(sample, {});
    check(native.exit_code == 0 &&
              contains(native.out, "win_features tls=7:1:") &&
              contains(native.out, " srw=1300 ") &&
              contains(native.out, " cb=119 delay=1 cpu=1 "),
          "native win_features baseline matches expected invariants: " + native.out +
              " stderr=" + native.err);

    // 1. Full Target VM (default).
    {
        const std::string out = context.scratch_exe("win_feat_vm");
        RunResult pack = pack_executable(context, sample, out, {"--seed", "2001"});
        if (pack.exit_code != 0) throw Error("pack win_features default failed: " + pack.err);
        check_target_vm_translated(pack, "win_features default");
        expect_result(context.run(out, {}), 0, native.out, "", "win_features Full Target VM");
    }

    // 2. Full Target VM Hardened (full flag stack including --resource-protection).
    {
        const std::string out = context.scratch_exe("win_feat_hardened");
        RunResult pack = pack_executable(
            context, sample, out,
            {"--seed", "2002", "--anti-debug", "--memory-protection",
             "--import-protection", "--string-protection", "--resource-protection"});
        if (pack.exit_code != 0) throw Error("pack win_features hardened failed: " + pack.err);
        check_target_vm_translated(pack, "win_features hardened");
        RunResult inspect = context.run(tajimari, {"inspect", out});
        check(inspect.exit_code == 0 &&
                  contains(inspect.out, "anti-debug") &&
                  contains(inspect.out, "memory-protected") &&
                  contains(inspect.out, "import-protected") &&
                  contains(inspect.out, "string-protected") &&
                  contains(inspect.out, "resource-protected") &&
                  contains(inspect.out, "target-virtualization") &&
                  contains(inspect.out, "code-scrubbed"),
              "inspect win_features hardened lists all flags: " + inspect.out);
        expect_result(context.run(out, {}), 0, native.out, "", "win_features Full Hardened");
    }

    // 3. Full Ultra + Multi-VM (--ultra --vm-count 3 --memory-protection).
    {
        const std::string out = context.scratch_exe("win_feat_ultra_multivm");
        RunResult pack = pack_executable(
            context, sample, out,
            {"--seed", "2003", "--ultra", "--vm-count", "3", "--memory-protection"});
        if (pack.exit_code != 0) throw Error("pack win_features ultra multi-VM failed: " + pack.err);
        check(contains(pack.out, "VMs"), "win_features ultra reports multi-VM: " + pack.out);
        expect_result(context.run(out, {}), 0, native.out, "", "win_features Ultra Multi-VM");
    }

    // 4. Selective VM: virtualize TLS worker helper + __chkstk probe while main
    //    and std::thread / CreateThread workers remain native (exercises .CRT$XLB
    //    native worker TLS callback in manually mapped PE64!).
    {
        const std::string out = context.scratch_exe("win_feat_selective_tls");
        RunResult pack = pack_executable(
            context, sample, out,
            {"--seed", "2004",
             "--virtualize-function", "win_tls_worker_helper",
             "--virtualize-function", "win_chkstk_probe",
             "--memory-protection"});
        if (pack.exit_code != 0) {
            throw Error("pack win_features selective TLS failed: " + pack.err);
        }
        check(contains(pack.out, "2 selected virtualized functions"),
              "win_features selective selected 2 functions: " + pack.out);
        expect_result(context.run(out, {}), 0, native.out, "",
                      "win_features Selective VM (.CRT$XLB worker TLS + __chkstk)");
    }

    // 5. Mixed Selective: Mutate __chkstk probe + Ultra internal PDB fn +
    //    Virtualize map-visible fn across 2 heterogeneous VMs.
    {
        const std::string out = context.scratch_exe("win_feat_mixed");
        RunResult pack = pack_executable(
            context, sample, out,
            {"--seed", "2005",
             "--mutate-function", "win_chkstk_probe",
             "--ultra-function", "win_internal_secret_fn",
             "--virtualize-function", "win_map_visible_fn",
             "--vm-count", "2", "--memory-protection"});
        if (pack.exit_code != 0) throw Error("pack win_features mixed failed: " + pack.err);
        check(contains(pack.out, "1 mutated"),
              "win_features mixed reports 1 mutated: " + pack.out);
        expect_result(context.run(out, {}), 0, native.out, "", "win_features Mixed Mode");
    }

    // 6. In-Place PE64 .tjm injection (zero shell, preserves .rsrc & delay-load).
    {
        const std::string out = context.scratch_exe("win_feat_inplace");
        RunResult pack = pack_executable(
            context, sample, out,
            {"--seed", "2006", "--in-place", "--watermark", "WinFeatures-InPlace-2026"});
        if (pack.exit_code != 0) throw Error("in-place win_features failed: " + pack.err);
        check(contains(pack.out, "In-place protected:"), "in-place win_features summary");
        verify_pe64_inplace_structure(tajimari::platform::read_file(out),
                                      "win_features --in-place");
        expect_result(context.run(out, {}), 0, native.out, "", "win_features --in-place run");
        expect_result(context.run(out, {"--check-rsrc"}), 0,
                      "rsrc=TAJIMARI-WIN32-RSRC-PAYLOAD-2026\n", "",
                      "win_features --in-place live Win32 FindResourceW");
        RunResult wm = context.run(
            tajimari, {"watermark", "scan", out, "--watermark", "WinFeatures-InPlace-2026"});
        check(wm.exit_code == 0 && contains(wm.out, "match: YES"),
              "win_features --in-place watermark matches: " + wm.out);
    }
#endif
}

void test_windows_resource_protection(TestContext& context) {
#if !defined(_WIN32)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_win_features");
    const std::string kRsrcMarker = "TAJIMARI-WIN32-RSRC-PAYLOAD-2026";

    // Verify native binary actually contains a PE .rsrc section and loads it live.
    {
        const auto native_bytes = tajimari::platform::read_file(sample);
        const auto info = tajimari::binary::parse_binary(native_bytes);
        bool has_rsrc = false;
        for (const auto& sec : info.sections) {
            if (sec.name == ".rsrc" && sec.file_size > 0) {
                has_rsrc = true;
                break;
            }
        }
        check(has_rsrc, "tajimari_win_features has non-empty PE .rsrc section");
        expect_result(context.run(sample, {"--check-rsrc"}), 0,
                      "rsrc=" + kRsrcMarker + "\n", "", "native --check-rsrc");
    }

    // 1. Target VM + --resource-protection: verifies encryption in packed file
    //    AND unpacked payload, runtime_config resource_ranges, and restoration.
    {
        const std::string out = context.scratch_exe("win_rsrc_vm");
        RunResult pack = pack_executable(
            context, sample, out, {"--seed", "2101", "--resource-protection"});
        if (pack.exit_code != 0) throw Error("pack --resource-protection failed: " + pack.err);
        check(contains(pack.out, "resource-protected"),
              "pack output reports resource-protected: " + pack.out);
        check_target_vm_translated(pack, "win_rsrc_vm");

        RunResult inspect = context.run(tajimari, {"inspect", out});
        check(inspect.exit_code == 0 && contains(inspect.out, "resource-protected"),
              "inspect reports resource-protected: " + inspect.out);

        const auto packed_bytes = tajimari::platform::read_file(out);
        check(!contains(std::string(packed_bytes.begin(), packed_bytes.end()), kRsrcMarker),
              "packed executable on disk does not expose plaintext .rsrc payload");

        auto unpacked = tajimari::pack::unpack(packed_bytes);
        check(!contains(std::string(unpacked.payload.begin(), unpacked.payload.end()),
                        kRsrcMarker),
              "unpacked payload hides encrypted .rsrc bytes before restoration");

        auto extracted = tajimari::runtime::extract_config(unpacked.payload);
        check(!extracted.config.resource_ranges.empty(),
              "TJRT config records non-empty PE .rsrc resource_ranges");
        tajimari::runtime::apply_payload_protection(extracted.payload, extracted.config);
        check(contains(std::string(extracted.payload.begin(), extracted.payload.end()),
                       kRsrcMarker),
              "apply_payload_protection restores original .rsrc payload bytes");

        RunResult run = context.run(out, {});
        check(run.exit_code == 0 && contains(run.out, "win_features tls=7:1:"),
              "Target VM --resource-protection binary executes cleanly: " + run.out);
    }

    // 2. --no-target-vm + --resource-protection + --string-protection: verifies
    //    live Windows FindResourceW/LoadResource/LockResource after runtime decrypt!
    {
        const std::string out = context.scratch_exe("win_rsrc_spawn");
        RunResult pack = pack_executable(
            context, sample, out,
            {"--seed", "2102", "--no-target-vm",
             "--resource-protection", "--string-protection"});
        if (pack.exit_code != 0) {
            throw Error("pack --no-target-vm --resource-protection failed: " + pack.err);
        }
        RunResult inspect = context.run(tajimari, {"inspect", out});
        check(inspect.exit_code == 0 &&
                  contains(inspect.out, "resource-protected") &&
                  contains(inspect.out, "string-protected") &&
                  !contains(inspect.out, "target-virtualization"),
              "inspect --no-target-vm --resource-protection flags: " + inspect.out);

        const auto packed_bytes = tajimari::platform::read_file(out);
        check(!contains(std::string(packed_bytes.begin(), packed_bytes.end()), kRsrcMarker),
              "--no-target-vm packed binary hides plaintext .rsrc payload on disk");

        expect_result(context.run(out, {"--check-rsrc"}), 0,
                      "rsrc=" + kRsrcMarker + "\n", "",
                      "--no-target-vm --resource-protection live FindResourceW");
    }
#endif
}

void test_windows_exceptions_seh_and_dll(TestContext& context) {
#if !defined(_WIN32)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");
    const std::string exe_bin = context.binary("tajimari_win_exceptions");
    const std::string dll_bin = context.built_file("tajimari_win_eh_dll.dll");

    // 1. Capture native baseline for standalone EXE and EXE + DLL (multi-threaded).
    RunResult native_exe = context.run(exe_bin, {});
    check(native_exe.exit_code == 0 &&
              contains(native_exe.out, "win_eh cxx=") &&
              contains(native_exe.out, " seh="),
          "native win_exceptions standalone passes: " + native_exe.out +
              " stderr=" + native_exe.err);

    RunResult native_dll = context.run(exe_bin, {"--dll", dll_bin});
    check(native_dll.exit_code == 0 &&
              contains(native_dll.out, " dll=286157:45829:105:107:"),
          "native win_exceptions --dll passes: " + native_dll.out +
              " stderr=" + native_dll.err);

    // 2. --in-place auto-all on EXE: relocates C++ EH (FH4/FH3) + Windows SEH
    //    (__try/__except/__finally) into .tjm with rebuilt .pdata & catch funclets.
    const std::string ip_exe = context.scratch_exe("win_eh_inplace_all");
    {
        RunResult pack = pack_executable(
            context, exe_bin, ip_exe,
            {"--seed", "2201", "--in-place", "--watermark", "WinEH-Exe-InPlace"});
        if (pack.exit_code != 0) throw Error("in-place win_exceptions failed: " + pack.err);
        verify_pe64_inplace_structure(tajimari::platform::read_file(ip_exe),
                                      "win_exceptions --in-place");
        expect_result(context.run(ip_exe, {}), 0, native_exe.out, "",
                      "win_exceptions --in-place C++ EH + SEH");
        RunResult wm = context.run(
            tajimari, {"watermark", "scan", ip_exe, "--watermark", "WinEH-Exe-InPlace"});
        check(wm.exit_code == 0 && contains(wm.out, "match: YES"),
              "win_exceptions --in-place watermark matches");
    }

    // 3. --in-place explicit --mutate-function on C++ EH, SEH, and helper functions.
    {
        const std::string ip_explicit = context.scratch_exe("win_eh_inplace_explicit");
        RunResult pack = pack_executable(
            context, exe_bin, ip_explicit,
            {"--seed", "2202", "--in-place",
             "--mutate-function", "win_run_cxx_eh_suite",
             "--mutate-function", "win_run_seh_suite",
             "--mutate-function", "win_eh_compute_helper"});
        if (pack.exit_code != 0) {
            throw Error("in-place explicit win_exceptions failed: " + pack.err);
        }
        check(contains(pack.out, "3 mutated"),
              "in-place explicit win_exceptions reports 3 mutated: " + pack.out);
        const auto orig_bytes = tajimari::platform::read_file(exe_bin);
        const auto ip_bytes = tajimari::platform::read_file(ip_explicit);
        verify_pe64_inplace_structure(ip_bytes, "win_exceptions --in-place explicit");

        // Verify original win_eh_compute_helper entry is patched with 0xE9 + 0xCC.
        auto info = tajimari::binary::parse_binary(orig_bytes);
        uint64_t helper_va = 0;
        uint64_t helper_sz = 0;
        for (const auto& fn : tajimari::targetvm::discover_functions(orig_bytes, info)) {
            if (fn.name == "win_eh_compute_helper" && fn.size > 5) {
                helper_va = fn.address;
                helper_sz = fn.size;
                break;
            }
        }
        check(helper_va != 0, "found win_eh_compute_helper VA");
        for (const auto& sec : info.sections) {
            if (sec.executable && helper_va >= sec.address &&
                helper_va + helper_sz <= sec.address + sec.file_size) {
                const size_t foff =
                    static_cast<size_t>(sec.file_offset + (helper_va - sec.address));
                check(ip_bytes[foff] == 0xE9U && ip_bytes[foff + 5] == 0xCCU,
                      "mutated PE64 function entry patched with JMP rel32 (0xE9) + INT3 (0xCC)");
                break;
            }
        }
        expect_result(context.run(ip_explicit, {}), 0, native_exe.out, "",
                      "win_exceptions --in-place explicit C++ EH + SEH");
    }

    // 4. Selective VM on EXE: manually mapped PE64 (RtlAddFunctionTable +
    //    mapped_pe_cxx_eh_veh) running C++ EH + SEH while calling virtualized
    //    win_eh_compute_helper inside try & catch blocks!
    const std::string sel_exe = context.scratch_exe("win_eh_selective_vm");
    {
        RunResult pack = pack_executable(
            context, exe_bin, sel_exe,
            {"--seed", "2203",
             "--virtualize-function", "win_eh_compute_helper",
             "--memory-protection", "--import-protection"});
        if (pack.exit_code != 0) {
            throw Error("selective VM win_exceptions failed: " + pack.err);
        }
        expect_result(context.run(sel_exe, {}), 0, native_exe.out, "",
                      "win_exceptions Selective VM (mapped PE64 VEH + RtlAddFunctionTable)");
    }

    // 5. Selective Mixed (Ultra helper + Multi-VM + Memory Protection) on EXE.
    {
        const std::string mix_exe = context.scratch_exe("win_eh_ultra_multivm");
        RunResult pack = pack_executable(
            context, exe_bin, mix_exe,
            {"--seed", "2204",
             "--ultra-function", "win_eh_compute_helper",
             "--vm-count", "2", "--memory-protection"});
        if (pack.exit_code != 0) {
            throw Error("ultra selective win_exceptions failed: " + pack.err);
        }
        expect_result(context.run(mix_exe, {}), 0, native_exe.out, "",
                      "win_exceptions Ultra Selective + Multi-VM");
    }

    // 6. --no-target-vm spawn path on EXE.
    {
        const std::string spawn_exe = context.scratch_exe("win_eh_spawn");
        RunResult pack = pack_executable(
            context, exe_bin, spawn_exe, {"--seed", "2205", "--no-target-vm"});
        if (pack.exit_code != 0) throw Error("spawn win_exceptions failed: " + pack.err);
        expect_result(context.run(spawn_exe, {}), 0, native_exe.out, "",
                      "win_exceptions --no-target-vm");
    }

    // 7. --in-place on Windows DLL (C++ EH + SEH + static TLS) + watermark +
    //    UTF-8 Chinese DLL filename, loaded from native, --in-place, AND
    //    Selective-VM executables (with 4-thread concurrent EH/SEH/TLS)!
    {
        const std::string cn_dir = context.scratch("测试动态库目录_中文");
        std::filesystem::create_directories(utf8_fs_path(cn_dir));
        const std::string ip_dll = cn_dir + "\\异常处理库_中文.dll";
        RunResult dpack = pack_executable(
            context, dll_bin, ip_dll,
            {"--seed", "2206", "--in-place", "--watermark", "WinEH-DLL-InPlace"});
        if (dpack.exit_code != 0) throw Error("in-place win_eh_dll failed: " + dpack.err);
        verify_pe64_inplace_structure(tajimari::platform::read_file(ip_dll),
                                      "win_eh_dll --in-place");

        RunResult dwm_ok = context.run(
            tajimari, {"watermark", "scan", ip_dll, "--watermark", "WinEH-DLL-InPlace"});
        check(dwm_ok.exit_code == 0 && contains(dwm_ok.out, "match: YES"),
              "in-place DLL watermark scan matches: " + dwm_ok.out);
        RunResult dwm_bad = context.run(
            tajimari, {"watermark", "scan", ip_dll, "--watermark", "Wrong-DLL-WM"});
        check(dwm_bad.exit_code == 1 && contains(dwm_bad.out, "match: NO"),
              "in-place DLL watermark scan rejects wrong watermark");

        // Load UTF-8 in-place mutated DLL from native, --in-place, and Selective-VM EXEs.
        expect_result(context.run(exe_bin, {"--dll", ip_dll}), 0, native_dll.out, "",
                      "native EXE loads --in-place Chinese-path EH/SEH/TLS DLL");
        expect_result(context.run(ip_exe, {"--dll", ip_dll}), 0, native_dll.out, "",
                      "--in-place EXE loads --in-place Chinese-path EH/SEH/TLS DLL");
        expect_result(context.run(sel_exe, {"--dll", ip_dll}), 0, native_dll.out, "",
                      "Selective-VM EXE loads --in-place Chinese-path EH/SEH/TLS DLL");

        // Explicit --mutate-function on all 3 exported DLL functions.
        const std::string ip_dll_exp = context.scratch("win_eh_dll_explicit.dll");
        RunResult dpack2 = pack_executable(
            context, dll_bin, ip_dll_exp,
            {"--seed", "2207", "--in-place",
             "--mutate-function", "win_dll_cxx_eh",
             "--mutate-function", "win_dll_seh",
             "--mutate-function", "win_dll_tls_step"});
        if (dpack2.exit_code != 0) {
            throw Error("in-place explicit win_eh_dll failed: " + dpack2.err);
        }
        check(contains(dpack2.out, "3 mutated"),
              "in-place explicit win_eh_dll reports 3 mutated: " + dpack2.out);
        verify_pe64_inplace_structure(tajimari::platform::read_file(ip_dll_exp),
                                      "win_eh_dll --in-place explicit");
        expect_result(context.run(exe_bin, {"--dll", ip_dll_exp}), 0, native_dll.out, "",
                      "explicit --in-place EH/SEH/TLS DLL execution");
    }
#endif
}

void test_windows_pdb_map_and_utf8_workflows(TestContext& context) {
#if !defined(_WIN32)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_win_features");
    const std::string real_pdb = context.built_file("tajimari_win_features.pdb");
    const std::string real_map = context.built_file("tajimari_win_features.map");

    RunResult native = context.run(sample, {});
    check(native.exit_code == 0, "win_features baseline exits 0");

    // 1. Real MSVC .pdb auto-discovery: select `static` internal function
    //    `win_internal_secret_fn` (present ONLY in PDB per-module DBI S_LPROC32).
    {
        const std::string out = context.scratch_exe("win_pdb_autodiscover");
        RunResult pack = pack_executable(
            context, sample, out,
            {"--seed", "2301", "--virtualize-function", "win_internal_secret_fn"});
        if (pack.exit_code != 0) {
            throw Error("real PDB auto-discovery pack failed: " + pack.err);
        }
        check(contains(pack.out, "1 selected virtualized functions"),
              "real PDB auto-discovery selected 1 static function: " + pack.out);
        expect_result(context.run(out, {}), 0, native.out, "",
                      "real PDB auto-discovery protected run");
    }

    // 2. Copy executable alone into an isolated directory (no sibling .pdb/.map):
    //    confirm static & non-exported symbols fail without --symbols, then succeed
    //    with real MSVC .pdb AND real MSVC /MAP at UTF-8 Chinese paths!
    const std::string iso_dir = context.scratch("isolated_pe_nosyms");
    std::filesystem::create_directories(utf8_fs_path(iso_dir));
    const std::string iso_exe = iso_dir + "\\isolated_win_features.exe";
    tajimari::platform::write_file(iso_exe, tajimari::platform::read_file(sample));

    expect_cli_fail(context,
                    {"pack", iso_exe, "--virtualize-function", "win_internal_secret_fn"},
                    "isolated PE without PDB cannot resolve static function by name");
    expect_cli_fail(context,
                    {"pack", iso_exe, "--virtualize-function", "win_map_visible_fn"},
                    "isolated PE without MAP/PDB cannot resolve non-exported function by name");

    const std::string cn_sym_dir = context.scratch("测试符号与工程_中文");
    std::filesystem::create_directories(utf8_fs_path(cn_sym_dir));
    const std::string cn_pdb = cn_sym_dir + "\\真实符号_中文.pdb";
    const std::string cn_map = cn_sym_dir + "\\链接映射_中文.map";
    tajimari::platform::write_file(cn_pdb, tajimari::platform::read_file(real_pdb));
    tajimari::platform::write_file(cn_map, tajimari::platform::read_file(real_map));

    // 2a. Explicit --symbols <chinese .pdb> with --ultra-function + Multi-VM.
    {
        const std::string out = cn_sym_dir + "\\符号保护_Ultra.exe";
        RunResult pack = pack_executable(
            context, iso_exe, out,
            {"--seed", "2302", "--symbols", cn_pdb,
             "--ultra-function", "win_internal_secret_fn", "--vm-count", "2"});
        if (pack.exit_code != 0) throw Error("explicit Chinese PDB ultra pack failed: " + pack.err);
        expect_result(context.run(out, {}), 0, native.out, "",
                      "explicit Chinese real PDB ultra run");
    }

    // 2b. Explicit --symbols <chinese .pdb> with --in-place --mutate-function.
    {
        const std::string out = cn_sym_dir + "\\符号保护_原地.exe";
        RunResult pack = pack_executable(
            context, iso_exe, out,
            {"--seed", "2303", "--in-place", "--symbols", cn_pdb,
             "--mutate-function", "win_internal_secret_fn"});
        if (pack.exit_code != 0) throw Error("explicit Chinese PDB in-place failed: " + pack.err);
        check(contains(pack.out, "1 mutated"),
              "explicit PDB in-place reports 1 mutated: " + pack.out);
        expect_result(context.run(out, {}), 0, native.out, "",
                      "explicit Chinese real PDB in-place run");
    }

    // 2c. Explicit --symbols <chinese real MSVC .map> with --virtualize-function & --in-place.
    {
        const std::string out_vm = cn_sym_dir + "\\映射保护_VM.exe";
        RunResult pack_vm = pack_executable(
            context, iso_exe, out_vm,
            {"--seed", "2304", "--symbols", cn_map,
             "--virtualize-function", "win_map_visible_fn"});
        if (pack_vm.exit_code != 0) {
            throw Error("explicit Chinese MSVC .map VM pack failed: " + pack_vm.err);
        }
        check(contains(pack_vm.out, "1 selected virtualized functions"),
              "explicit MSVC .map selected 1 function: " + pack_vm.out);
        expect_result(context.run(out_vm, {}), 0, native.out, "",
                      "explicit Chinese MSVC .map VM run");

        const std::string out_ip = cn_sym_dir + "\\映射保护_原地.exe";
        RunResult pack_ip = pack_executable(
            context, iso_exe, out_ip,
            {"--seed", "2305", "--in-place", "--symbols", cn_map,
             "--mutate-function", "win_map_visible_fn"});
        if (pack_ip.exit_code != 0) {
            throw Error("explicit Chinese MSVC .map in-place pack failed: " + pack_ip.err);
        }
        check(contains(pack_ip.out, "1 mutated"),
              "explicit MSVC .map in-place reports 1 mutated: " + pack_ip.out);
        expect_result(context.run(out_ip, {}), 0, native.out, "",
                      "explicit Chinese MSVC .map in-place run");
    }

    // 3. UTF-8 Chinese .tjproj project + virtual file + watermark scan workflow.
    {
        const std::string cn_sdk_in = cn_sym_dir + "\\输入_SDK示例.exe";
        const std::string cn_sdk_out = cn_sym_dir + "\\输出_SDK工程.exe";
        const std::string cn_vfile = cn_sym_dir + "\\虚拟资产_中文.txt";
        const std::string cn_proj = cn_sym_dir + "\\项目配置_中文.tjproj";
        tajimari::platform::write_file(
            cn_sdk_in, tajimari::platform::read_file(context.binary("tajimari_sdk_sample")));
        const std::string vf_payload = "utf8-project-vfile-ok\n";
        tajimari::platform::write_file(
            cn_vfile, std::vector<uint8_t>(vf_payload.begin(), vf_payload.end()));

        tajimari::packager::PackRequest req;
        req.input_path = cn_sdk_in;
        req.output_path = cn_sdk_out;
        req.seed = 2306;
        req.memory_protection = true;
        req.string_protection = true;
        req.watermark = tajimari::project::parse_watermark_spec("CN-Project-WM-2026");
        req.virtual_files.push_back({"config/cn.txt", cn_vfile});
        tajimari::project::save_project(cn_proj, req);

        RunResult ppack = context.run(tajimari, {"pack", "--project", cn_proj});
        if (ppack.exit_code != 0) throw Error("Chinese .tjproj pack failed: " + ppack.err);
        RunResult prun = context.run(cn_sdk_out, {});
        check(prun.exit_code == 0 &&
                  contains(prun.out, "protected 1\n") &&
                  contains(prun.out, "vfiles 1\nvfile config/cn.txt 22 "),
              "Chinese .tjproj protected SDK binary runs and reads virtual file: " + prun.out);
        RunResult pwm = context.run(
            tajimari, {"watermark", "scan", cn_sdk_out, "--watermark", "CN-Project-WM-2026"});
        check(pwm.exit_code == 0 && contains(pwm.out, "match: YES"),
              "Chinese .tjproj watermark scan matches: " + pwm.out);
    }

    // 4. UTF-8 Chinese paths for `vm assemble`, `vm disassemble`, and `vm run --data`.
    {
        const std::string cn_asm = cn_sym_dir + "\\脚本_中文.vmasm";
        const std::string cn_tvm = cn_sym_dir + "\\字节码_中文.tvm";
        const std::string cn_data = cn_sym_dir + "\\数据_中文.bin";
        const std::string script =
            "mov r2, 0\nload32 r3, r0, r2\nadd r3, 100\nret r3\n";
        tajimari::platform::write_file(
            cn_asm, std::vector<uint8_t>(script.begin(), script.end()));
        tajimari::platform::write_file(cn_data, std::vector<uint8_t>{0x2A, 0x00, 0x00, 0x00});

        RunResult a = context.run(tajimari, {"vm", "assemble", cn_asm, "--seed", "77", "-o", cn_tvm});
        check(a.exit_code == 0, "UTF-8 vm assemble exits 0: " + a.err);
        RunResult d = context.run(tajimari, {"vm", "disassemble", cn_tvm});
        check(d.exit_code == 0 && contains(d.out, "Load32"),
              "UTF-8 vm disassemble prints Load32: " + d.out);
        RunResult r = context.run(tajimari, {"vm", "run", cn_tvm, "--data", cn_data});
        check(r.exit_code == 0 && contains(r.out, "VM result: 142"),
              "UTF-8 vm run reads Chinese --data and computes 142: " + r.out);
    }
#endif
}

void test_windows_pe64_structure_quoting_and_spawn(TestContext& context) {
#if !defined(_WIN32)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");

    // 1. PE64 stub brand-scrubbing audit: Export Directory module name & RSDS PDB path.
    {
        const std::string neutral_in = context.write_exe(
            "app_brand_audit", tajimari::platform::read_file(context.binary("tajimari_fibonacci")));
        const std::string neutral_out = context.scratch_exe("app_brand_audit_out");
        RunResult pack = pack_executable(context, neutral_in, neutral_out, {"--seed", "2401"});
        check(pack.exit_code == 0, "brand audit pack exits 0: " + pack.err);

        const auto bytes = tajimari::platform::read_file(neutral_out);
        const uint32_t nt = tajimari::read_u32(bytes, 0x3C, "PE e_lfanew");
        const uint16_t nsec = tajimari::read_u16(bytes, nt + 6, "PE nsec");
        const uint16_t opt_sz = tajimari::read_u16(bytes, nt + 20, "PE opt sz");
        const size_t opt = static_cast<size_t>(nt) + 24U;
        const size_t sec_tbl = opt + opt_sz;
        const uint32_t dd_cnt = tajimari::read_u32(bytes, opt + 108, "PE dd cnt");
        auto rva_to_off = [&](uint32_t rva) -> std::optional<size_t> {
            for (uint16_t i = 0; i < nsec; ++i) {
                const size_t sh = sec_tbl + static_cast<size_t>(i) * 40U;
                const uint32_t vsz = tajimari::read_u32(bytes, sh + 8, "vsz");
                const uint32_t va = tajimari::read_u32(bytes, sh + 12, "va");
                const uint32_t rsz = tajimari::read_u32(bytes, sh + 16, "rsz");
                const uint32_t roff = tajimari::read_u32(bytes, sh + 20, "roff");
                if (rva >= va && rva < va + std::max(vsz, rsz)) {
                    const size_t off = static_cast<size_t>(roff) + (rva - va);
                    if (off < bytes.size()) return off;
                }
            }
            return std::nullopt;
        };

        // DataDirectory[0]: Export Directory DLL name must not leak "tajimari".
        if (dd_cnt > 0) {
            const uint32_t exp_rva = tajimari::read_u32(bytes, opt + 112, "exp rva");
            const uint32_t exp_sz = tajimari::read_u32(bytes, opt + 116, "exp sz");
            if (exp_rva != 0 && exp_sz >= 40) {
                auto exp_off = rva_to_off(exp_rva);
                check(exp_off.has_value(), "export directory RVA resolves");
                const uint32_t name_rva =
                    tajimari::read_u32(bytes, *exp_off + 12, "exp name rva");
                auto name_off = rva_to_off(name_rva);
                check(name_off.has_value(), "export name RVA resolves");
                std::string exp_name;
                for (size_t p = *name_off; p < bytes.size() && bytes[p] != 0 && exp_name.size() < 260; ++p) {
                    unsigned char c = bytes[p];
                    exp_name.push_back((c >= 'A' && c <= 'Z')
                                           ? static_cast<char>(c - 'A' + 'a')
                                           : static_cast<char>(c));
                }
                check(!contains(exp_name, "tajimari"),
                      "PE Export Directory module name scrubbed of tool brand (got: " + exp_name + ")");
            }
        }

        // DataDirectory[6]: Any RSDS CodeView debug entry must have zeroed PDB path.
        if (dd_cnt > 6) {
            const uint32_t dbg_rva = tajimari::read_u32(bytes, opt + 112 + 48, "dbg rva");
            const uint32_t dbg_sz = tajimari::read_u32(bytes, opt + 112 + 52, "dbg sz");
            if (dbg_rva != 0 && dbg_sz >= 28) {
                if (auto dbg_off = rva_to_off(dbg_rva); dbg_off.has_value()) {
                    for (size_t pos = 0; pos + 28 <= dbg_sz && *dbg_off + pos + 28 <= bytes.size(); pos += 28) {
                        const uint32_t type = tajimari::read_u32(bytes, *dbg_off + pos + 12, "dbg type");
                        const uint32_t sz = tajimari::read_u32(bytes, *dbg_off + pos + 16, "dbg sz");
                        const uint32_t ptr = tajimari::read_u32(bytes, *dbg_off + pos + 24, "dbg ptr");
                        if (type == 2U && sz > 24 && static_cast<size_t>(ptr) + sz <= bytes.size() &&
                            std::memcmp(bytes.data() + ptr, "RSDS", 4) == 0) {
                            for (size_t k = 24; k < sz; ++k) {
                                check(bytes[ptr + k] == 0,
                                      "PE RSDS Debug Directory PDB path is zero-scrubbed");
                            }
                        }
                    }
                }
            }
        }
    }

    // 2. Windows command-line quoting & UTF-16 GetCommandLineW() preservation across
    //    Native, Full Target VM, and --no-target-vm spawn paths!
    {
        const std::string feat_bin = context.binary("tajimari_win_features");
        const std::vector<std::string> tricky_args = {
            "--echo-cmdline",
            "",
            "hello world",
            "say \"hi\"",
            "C:\\dir\\sub\\",
            "a\\\"b",
            "中文-テスト",
        };
        const std::string expected_ascii_prefix =
            "argc=6 [0]=<> [1]=<hello world> [2]=<say \"hi\"> "
            "[3]=<C:\\dir\\sub\\> [4]=<a\\\"b>";
        const std::string expected_utf16_marker = "\\u4e2d\\u6587-\\u30c6\\u30b9\\u30c8";

        auto check_cmdline_run = [&](const std::string& bin, const std::string& label) {
            RunResult r = context.run(bin, tricky_args);
            check(r.exit_code == 0 &&
                      contains(r.out, expected_ascii_prefix) &&
                      contains(r.out, expected_utf16_marker),
                  label + " preserved tricky Windows quoting & UTF-16 cmdline (got: " +
                      r.out + " stderr: " + r.err + ")");
        };

        check_cmdline_run(feat_bin, "native");

        const std::string vm_out = context.scratch_exe("win_quoting_vm");
        check(pack_executable(context, feat_bin, vm_out, {"--seed", "2402"}).exit_code == 0,
              "pack win_features for quoting VM");
        check_cmdline_run(vm_out, "Full Target VM");

        const std::string spawn_out = context.scratch_exe("win_quoting_spawn");
        check(pack_executable(context, feat_bin, spawn_out,
                              {"--seed", "2403", "--no-target-vm"}).exit_code == 0,
              "pack win_features for quoting --no-target-vm");
        check_cmdline_run(spawn_out, "--no-target-vm spawn");
    }

    // 3. --no-target-vm child-spawn path: env vars, file I/O, stderr, 24 KiB stdin,
    //    edge exit codes, and zero leaked rt-* temp directories after exit.
    {
        const std::string io_native = context.binary("tajimari_runtime_io");
        const std::string io_spawn = context.scratch_exe("win_spawn_runtime_io");
        check(pack_executable(context, io_native, io_spawn,
                              {"--seed", "2404", "--no-target-vm"}).exit_code == 0,
              "pack runtime_io --no-target-vm");

        const std::vector<std::pair<std::string, std::string>> env = {
            {"TAJIMARI_E2E_ENV", "win-spawn-env-99"}};
        const std::string native_file = context.scratch("win_spawn_io_native.bin");
        const std::string spawn_file = context.scratch("win_spawn_io_child.bin");
        const std::vector<std::string> extra = {"", "two words", "q\"uote\\end\\"};
        auto make_args = [&](const std::string& p) {
            std::vector<std::string> a = {p};
            a.insert(a.end(), extra.begin(), extra.end());
            return a;
        };
        RunResult nat_io = context.run(io_native, make_args(native_file), "", env);
        check(nat_io.exit_code == 0 && contains(nat_io.out, "env=win-spawn-env-99\n"),
              "native runtime_io for spawn comparison");

        const size_t temp_before = count_windows_rt_temp_dirs();
        expect_result(context.run(io_spawn, make_args(spawn_file), "", env),
                      0, nat_io.out, nat_io.err, "--no-target-vm runtime_io");
        check(tajimari::platform::read_file(spawn_file) ==
                  tajimari::platform::read_file(native_file),
              "--no-target-vm runtime_io wrote exact file bytes");
        const size_t temp_after = count_windows_rt_temp_dirs();
        check(temp_after <= temp_before,
              "--no-target-vm cleaned up rt-* temp directory after exit (before=" +
                  std::to_string(temp_before) + " after=" + std::to_string(temp_after) + ")");

        // 24 KiB stdin piped through --no-target-vm shell -> child checksum.
        std::string big_in(24576, '\0');
        uint32_t st = 0x87654321U;
        for (char& ch : big_in) {
            st = st * 1664525U + 1013904223U;
            ch = static_cast<char>(0x21U + ((st >> 24) % 93U));
        }
        const uint64_t hash = tajimari::fnv1a64(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(big_in.data()), big_in.size()));
        const std::string ck_spawn = context.scratch_exe("win_spawn_checksum");
        check(pack_executable(context, context.binary("tajimari_checksum"), ck_spawn,
                              {"--seed", "2405", "--no-target-vm"}).exit_code == 0,
              "pack checksum --no-target-vm");
        expect_result(context.run(ck_spawn, {}, big_in), 0,
                      "fnv1a64=" + tajimari::hex_u64(hash) + "\n", "",
                      "--no-target-vm 24 KiB stdin");

        // Edge exit codes propagated from child process.
        const std::string ex_spawn = context.scratch_exe("win_spawn_exit");
        check(pack_executable(context, context.binary("tajimari_exit_status"), ex_spawn,
                              {"--seed", "2406", "--no-target-vm"}).exit_code == 0,
              "pack exit_status --no-target-vm");
        for (int code : {0, 1, 42, 255}) {
            const std::string arg = std::to_string(code);
            expect_result(context.run(ex_spawn, {arg}), code,
                          "returning " + arg + "\n", "",
                          "--no-target-vm exit_status " + arg);
        }
    }

    // 4. Windows SDK Unicode (UTF-8 -> UTF-16 CJK) license serial metadata roundtrip.
    {
        RunResult kg = context.run(
            tajimari, {"license", "keygen", "--seed", std::string(64, 'a')});
        check(kg.exit_code == 0, "keygen for Unicode serial test");
        auto [priv_k, pub_k] = parse_keygen_output(kg.out);

        RunResult gen = context.run(
            tajimari, {"license", "generate", "--private-key", priv_k,
                       "--user", "测试用户", "--email", "u@example.com",
                       "--data", "0102ff"});
        check(gen.exit_code == 0, "generate Unicode Ed25519 serial: " + gen.err);
        const std::string serial = trim_newlines(gen.out);

        const std::string sdk_out = context.scratch_exe("win_sdk_unicode_serial");
        RunResult pack = pack_executable(
            context, context.binary("tajimari_sdk_full"), sdk_out,
            {"--seed", "2407", "--license-public-key", pub_k});
        check(pack.exit_code == 0, "pack sdk_full for Unicode serial test: " + pack.err);

        RunResult run = context.run(sdk_out, {serial});
        check(run.exit_code == 0 &&
                  contains(run.out,
                           "user=\\u6d4b\\u8bd5\\u7528\\u6237 email=u@example.com udata=0102ff\n"),
              "Windows SDK decodes UTF-8 CJK serial username to exact UTF-16 code units: " +
                  run.out);
    }
#endif
}

struct TestCase {
    const char* name;
    void (*function)(TestContext&);
};

}  // namespace

int main(int argc, char** argv) {
    std::string fallback = argc > 0 && argv[0] != nullptr ? argv[0] : "";
    std::string self_path = tajimari::platform::executable_path(fallback);
    std::string self_dir =
        std::filesystem::weakly_canonical(self_path).parent_path().string();
#ifdef _WIN32
    std::string exe_suffix = ".exe";
#else
    std::string exe_suffix;
#endif

    int failures = 0;
    std::string temp_dir;
    try {
        temp_dir = tajimari::platform::make_temp_directory();
        TestContext context(temp_dir, self_dir, exe_suffix);
        const TestCase cases[] = {
            {"cli usage", test_cli_usage},
            {"pack errors", test_pack_errors},
            {"cli and license errors", test_cli_and_license_errors},
            {"vm tools", test_vm_tools},
            {"vm tools extended", test_vm_tools_extended},
            {"pack and run samples", test_pack_and_run_samples},
            {"pack modes and inspect", test_pack_modes_and_inspect},
            {"tampering and integrity", test_tampering_and_integrity},
            {"combined protection modes", test_combined_protection_modes},
            {"sdk licensing and virtual files", test_sdk_licensing_and_virtual_files},
            {"sdk comprehensive licensing and vfiles",
             test_sdk_comprehensive_licensing_and_vfiles},
            {"payload string protection", test_payload_string_protection},
            {"stripped binary packing", test_stripped_binary_packing},
            {"runtime io and env edge cases", test_runtime_io_and_env_edge_cases},
            {"concurrency and nested callbacks", test_concurrency_and_nested_callbacks},
            {"selective function virtualization", test_selective_function_virtualization},
            {"mutation, ultra, and multi-VM", test_mutation_ultra_and_multivm},
            {"lock-to-key, revocation, and real-time CRC", test_lock_to_key_revocation_and_crc},
            {"external symbols, project, watermark, and in-place injection",
             test_symbols_project_watermark_and_inplace},
            {"windows UTF-8 paths, .tjsdk section, and zero temp leaks",
             test_windows_utf8_tjsdk_and_temp_hygiene},
            {"windows native features (TLS, chkstk, Win32 callbacks, delay-load, CPUID/RDTSC)",
             test_windows_native_features},
            {"windows PE .rsrc resource protection",
             test_windows_resource_protection},
            {"windows C++ exceptions, SEH, and in-place EH/SEH/TLS DLL",
             test_windows_exceptions_seh_and_dll},
            {"windows real PDB/MAP symbols and UTF-8 project/VM workflows",
             test_windows_pdb_map_and_utf8_workflows},
            {"windows PE64 structure, brand audit, cmdline quoting, spawn, and Unicode SDK",
             test_windows_pe64_structure_quoting_and_spawn},
            {"crafted bundle rejection", test_crafted_bundle_rejection},
        };
        for (const TestCase& test_case : cases) {
            try {
                test_case.function(context);
                std::cout << "[PASS] " << test_case.name << "\n";
            } catch (const std::exception& error) {
                std::cout << "[FAIL] " << test_case.name << ": " << error.what() << "\n";
                ++failures;
            }
        }
    } catch (const std::exception& error) {
        std::cout << "[FAIL] e2e setup: " << error.what() << "\n";
        ++failures;
    }

    if (!temp_dir.empty()) {
        std::error_code error;
        std::filesystem::remove_all(temp_dir, error);
    }

    std::cout << (failures == 0 ? "All e2e tests passed.\n" : "E2E tests failed.\n");
    return failures == 0 ? 0 : 1;
}
