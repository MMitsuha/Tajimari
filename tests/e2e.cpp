// End-to-end tests: drive the built tajimari CLI and protected sample
// executables through real process launches and verify observable behavior.

#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <iostream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#include "tajimari/archive.hpp"
#include "tajimari/base.hpp"
#include "tajimari/binary.hpp"
#include "tajimari/platform.hpp"
#include "tajimari/runtime_config.hpp"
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

std::string replace_all(std::string text, const std::string& from,
                        const std::string& to) {
    if (from.empty()) {
        return text;
    }
    size_t position = 0;
    while ((position = text.find(from, position)) != std::string::npos) {
        text.replace(position, from.size(), to);
        position += to.size();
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

std::string read_text_file(const std::string& path) {
    std::vector<uint8_t> bytes = tajimari::platform::read_file(path);
    return normalize_newlines(std::string(bytes.begin(), bytes.end()));
}

struct RunResult {
    int exit_code = 0;
    std::string out;
    std::string err;
};

#ifdef _WIN32
std::wstring to_wide(const std::string& text) {
    if (text.empty()) {
        return std::wstring();
    }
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

class TestContext {
public:
    TestContext(std::string temp_dir, std::string self_dir, std::string exe_suffix)
        : temp_dir_(std::move(temp_dir)),
          self_dir_(std::move(self_dir)),
          exe_suffix_(std::move(exe_suffix)) {}

    ~TestContext() {
        std::error_code error;
        std::filesystem::remove_all(temp_dir_, error);
    }

    const std::string& temp_dir() const { return temp_dir_; }
    const std::string& exe_suffix() const { return exe_suffix_; }

    std::string scratch(const std::string& name) const {
        return (std::filesystem::path(temp_dir_) / name).string();
    }

    std::string binary(const std::string& name) const {
        std::filesystem::path path =
            std::filesystem::path(self_dir_) / (name + exe_suffix_);
        if (!std::filesystem::exists(path)) {
            throw Error("required built binary is missing: " + path.string());
        }
        return path.string();
    }

    std::string callback_library() const {
        std::vector<std::string> candidates;
#ifdef _WIN32
        candidates = {"tajimari_callback_native.dll",
                      "libtajimari_callback_native.dll"};
#elif defined(__APPLE__)
        candidates = {"libtajimari_callback_native.dylib",
                      "tajimari_callback_native.dylib"};
#else
        candidates = {"libtajimari_callback_native.so",
                      "tajimari_callback_native.so"};
#endif
        for (const std::string& candidate : candidates) {
            std::filesystem::path path =
                std::filesystem::path(self_dir_) / candidate;
            if (std::filesystem::exists(path)) {
                return path.string();
            }
        }
        throw Error("required native callback library is missing from " +
                    self_dir_);
    }

    RunResult run(
        const std::string& executable,
        const std::vector<std::string>& arguments,
        const std::string& stdin_data = std::string(),
        const std::vector<std::pair<std::string, std::string>>& env = {}) {
        size_t serial = serial_++;
        std::string input_path = scratch("stdin_" + std::to_string(serial) + ".bin");
        std::string output_path = scratch("stdout_" + std::to_string(serial) + ".txt");
        std::string error_path = scratch("stderr_" + std::to_string(serial) + ".txt");
        std::vector<uint8_t> input_bytes(stdin_data.begin(), stdin_data.end());
        tajimari::platform::write_file(input_path, input_bytes);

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
                for (const auto& entry : overrides) {
                    Saved item;
                    item.key = to_wide(entry.first);
                    DWORD needed =
                        GetEnvironmentVariableW(item.key.c_str(), nullptr, 0);
                    if (needed > 0) {
                        item.had_value = true;
                        item.old_value.resize(needed);
                        DWORD written = GetEnvironmentVariableW(
                            item.key.c_str(), item.old_value.data(), needed);
                        item.old_value.resize(written);
                    }
                    saved.push_back(std::move(item));
                    std::wstring value = to_wide(entry.second);
                    SetEnvironmentVariableW(
                        saved.back().key.c_str(),
                        entry.second.empty() ? L"" : value.c_str());
                }
            }
            ~EnvGuard() {
                for (auto it = saved.rbegin(); it != saved.rend(); ++it) {
                    if (it->had_value) {
                        SetEnvironmentVariableW(it->key.c_str(),
                                                it->old_value.c_str());
                    } else {
                        SetEnvironmentVariableW(it->key.c_str(), nullptr);
                    }
                }
            }
        } env_guard(env);

        SECURITY_ATTRIBUTES attributes{};
        attributes.nLength = sizeof(attributes);
        attributes.bInheritHandle = TRUE;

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
        DWORD wait_result = WaitForSingleObject(process.hProcess, INFINITE);
        if (wait_result != WAIT_OBJECT_0) {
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
            for (const auto& entry : env) {
                (void)::setenv(entry.first.c_str(), entry.second.c_str(), 1);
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
            if (errno != EINTR) {
                throw Error("waitpid failed");
            }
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
        std::filesystem::remove(input_path, error);
        std::filesystem::remove(output_path, error);
        std::filesystem::remove(error_path, error);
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

std::string expand_program(std::string text, const std::string& program) {
    return replace_all(std::move(text), "{PROGRAM}", program);
}

std::vector<SampleSpec> sample_specs() {
    std::vector<SampleSpec> specs;

    SampleSpec sample;
    sample.name = "sample";
    sample.cases.push_back({
        {"hello", "vm-world"}, false, "", 0,
        "Tajimari sample payload: hello from the protected executable!\n"
        "argv[0] = {PROGRAM}\n"
        "arg[1] = hello\n"
        "arg[2] = vm-world\n",
        ""});
    sample.cases.push_back({
        {}, false, "", 0,
        "Tajimari sample payload: hello from the protected executable!\n"
        "argv[0] = {PROGRAM}\n",
        ""});
    specs.push_back(std::move(sample));

    SampleSpec fibonacci;
    fibonacci.name = "fibonacci";
    fibonacci.cases.push_back(
        {{"10"}, false, "", 0, "fib(10) = 55\nfib_iterative(10) = 55\n", ""});
    fibonacci.cases.push_back(
        {{"0"}, false, "", 0, "fib(0) = 0\nfib_iterative(0) = 0\n", ""});
    fibonacci.cases.push_back(
        {{"20"}, false, "", 0, "fib(20) = 6765\nfib_iterative(20) = 6765\n", ""});
    fibonacci.cases.push_back(
        {{"abc"}, false, "", 0, "fib(10) = 55\nfib_iterative(10) = 55\n", ""});
    fibonacci.cases.push_back({
        {"-1"}, false, "", 2, "",
        "fibonacci: n must be non-negative\n"});
    specs.push_back(std::move(fibonacci));

    SampleSpec checksum;
    checksum.name = "checksum";
    checksum.cases.push_back(
        {{"hello", "world"}, false, "", 0, "fnv1a64=7401c5c6850a2279\n", ""});
    checksum.cases.push_back(
        {{"hello"}, false, "", 0, "fnv1a64=a430d84680aabd0b\n", ""});
    checksum.cases.push_back(
        {{}, true, "Tajimari\n", 0, "fnv1a64=e4dd8a128af9f882\n", ""});
    checksum.cases.push_back(
        {{}, true, "", 0, "fnv1a64=cbf29ce484222325\n", ""});
    specs.push_back(std::move(checksum));

    SampleSpec sort;
    sort.name = "sort";
    sort.cases.push_back({{"5", "-2", "9", "0", "5", "1"}, false, "", 0,
                          "-2,0,1,5,5,9\n", ""});
    sort.cases.push_back({{}, false, "", 0, "\n", ""});
    sort.cases.push_back({{"-9", "-1", "12", "3"}, false, "", 0,
                          "-9,-1,3,12\n", ""});
    sort.cases.push_back({{"3", "x"}, false, "", 2, "",
                          "sort: invalid integer: x\n"});
    specs.push_back(std::move(sort));

    SampleSpec primes;
    primes.name = "primes";
    primes.cases.push_back({{"100"}, false, "", 0, "primes<=100: 25\n", ""});
    primes.cases.push_back({{"10000"}, false, "", 0, "primes<=10000: 1229\n", ""});
    primes.cases.push_back({{"1"}, false, "", 0, "primes<=1: 0\n", ""});
    primes.cases.push_back({{"-5"}, false, "", 0, "primes<=100: 25\n", ""});
    primes.cases.push_back({{"abc"}, false, "", 0, "primes<=100: 25\n", ""});
    specs.push_back(std::move(primes));

    SampleSpec exit_status;
    exit_status.name = "exit_status";
    exit_status.cases.push_back({{"42"}, false, "", 42, "returning 42\n", ""});
    exit_status.cases.push_back({{"0"}, false, "", 0, "returning 0\n", ""});
    exit_status.cases.push_back({{"abc"}, false, "", 64, "",
                                 "exit_status: invalid code: abc\n"});
    exit_status.cases.push_back({{}, false, "", 64, "",
                                 "usage: exit_status <code>\n"});
    specs.push_back(std::move(exit_status));

    SampleSpec callback;
    callback.name = "callback";
    callback.cases.push_back(
        {{}, false, "", 0, "6 14 22 30 38 46 54 62\n", ""});
    specs.push_back(std::move(callback));

    SampleSpec callback_fp;
    callback_fp.name = "callback_fp";
    callback_fp.cases.push_back(
        {{"{CALLBACK_LIB}"}, false, "", 0,
         "465678 77655 75000 50000 3001\n"
#if defined(_WIN32)
         "stack 55 55 55\nwide 3240\nthread 42\ndeferred callback\n",
#else
         "stack 55 55 55\nwide 3240\nthread 42\nsignal 42\n"
         "deferred callback\n",
#endif
         ""});
    specs.push_back(std::move(callback_fp));

    SampleSpec global_order;
    global_order.name = "global_order";
    global_order.cases.push_back(
        {{}, false, "", 0, "init 42\nmain 7\nfini 7\n", ""});
    specs.push_back(std::move(global_order));

    SampleSpec complex_sample;
    complex_sample.name = "complex";
    complex_sample.cases.push_back(
        {{}, false, "", 0,
         "result 2600 856462 10 hello-2582:2:100\n", ""});
    specs.push_back(std::move(complex_sample));

    SampleSpec stress_sample;
    stress_sample.name = "stress";
    stress_sample.cases.push_back(
        {{}, false, "", 0,
         "stress 40 155 867 0 "
         "w0,w10,w13,w15,w17,w20,w22,w25,w27,w3,w30,w32,w34,w37,w39,"
         "w42,w44,w47,w49,w5,w51,w54,w56,w59,w61,w64,w66,w68,w71,w73,"
         "w76,w78,w8,w81,w83,w85,w88,w90,w93,w95 1.6469\n",
         ""});
    specs.push_back(std::move(stress_sample));

    SampleSpec atomic_simd_sample;
    atomic_simd_sample.name = "atomic_simd";
    atomic_simd_sample.cases.push_back(
        {{}, false, "", 0,
         "atomic_simd 267473272 14690178869636340641 308 739.2500 630.5552 "
         "16970606239824979542 60216\n",
         ""});
    specs.push_back(std::move(atomic_simd_sample));

    return specs;
}

void test_cli_usage(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");

    RunResult help = context.run(tajimari, {"--help"});
    check(help.exit_code == 0, "tajimari --help exits 0");
    check(contains(help.out, "Usage:"), "help prints usage");
    check(contains(help.out, "tajimari pack"), "help lists pack command");

    RunResult no_args = context.run(tajimari, {});
    check(no_args.exit_code == 0, "tajimari without args exits 0");
    check(contains(no_args.out, "Usage:"), "no-arg invocation prints usage");

    RunResult unknown = context.run(tajimari, {"bogus-command"});
    check(unknown.exit_code != 0, "unknown command fails");
    check(contains(unknown.err, "Tajimari error"), "unknown command reports error");

    RunResult inspect_missing = context.run(tajimari, {"inspect"});
    check(inspect_missing.exit_code != 0, "inspect without file fails");
    check(contains(inspect_missing.err, "Tajimari error"),
          "inspect missing argument reports error");

    RunResult inspect_extra = context.run(tajimari, {"inspect", "a", "b"});
    check(inspect_extra.exit_code != 0, "inspect with extra args fails");

    RunResult vm_missing = context.run(tajimari, {"vm"});
    check(vm_missing.exit_code != 0, "vm without subcommand fails");
    RunResult vm_unknown = context.run(tajimari, {"vm", "explode"});
    check(vm_unknown.exit_code != 0, "unknown vm subcommand fails");
}

void test_pack_errors(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");

    RunResult no_input = context.run(tajimari, {"pack"});
    check(no_input.exit_code != 0, "pack without input fails");
    check(contains(no_input.err, "Tajimari error"), "pack missing input reports error");

    RunResult missing = context.run(tajimari, {"pack", context.scratch("does-not-exist")});
    check(missing.exit_code != 0, "pack missing file fails");
    check(contains(missing.err, "Tajimari error"), "pack missing file reports error");

    std::string text_path = context.scratch("not_an_executable.txt");
    std::string text = "Tajimari e2e non-executable payload\n";
    tajimari::platform::write_file(
        text_path, std::vector<uint8_t>(text.begin(), text.end()));
    RunResult not_executable = context.run(tajimari, {"pack", text_path});
    check(not_executable.exit_code != 0, "pack non-executable fails");
    check(contains(not_executable.err, "Tajimari error"),
          "pack non-executable reports error");

    RunResult unknown_option =
        context.run(tajimari, {"pack", context.binary("tajimari_sample"),
                               "--not-a-real-option"});
    check(unknown_option.exit_code != 0, "pack unknown option fails");
    check(contains(unknown_option.err, "Tajimari error"),
          "pack unknown option reports error");
}

void test_vm_tools(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");

    auto write_text = [&](const std::string& name, const std::string& content) {
        std::string path = context.scratch(name);
        tajimari::platform::write_file(
            path, std::vector<uint8_t>(content.begin(), content.end()));
        return path;
    };

    std::string arithmetic_script = write_text(
        "arithmetic.vmasm",
        "mov r0, 5\n"
        "mov r1, 7\n"
        "add r0, r1\n"
        "mul r0, 2\n"
        "ret r0\n");
    std::string blob_a = context.scratch("arithmetic_a.tvm");
    std::string blob_b = context.scratch("arithmetic_b.tvm");
    std::string blob_c = context.scratch("arithmetic_c.tvm");

    RunResult assemble_a = context.run(
        tajimari, {"vm", "assemble", arithmetic_script, "--seed", "17",
                   "-o", blob_a});
    check(assemble_a.exit_code == 0, "vm assemble exits 0");
    check(contains(assemble_a.out, "VM blob written to"),
          "vm assemble prints output path");
    check(contains(assemble_a.out, "instructions"), "vm assemble prints stats");

    RunResult assemble_b = context.run(
        tajimari, {"vm", "assemble", arithmetic_script, "--seed", "17",
                   "-o", blob_b});
    check(assemble_b.exit_code == 0, "second vm assemble exits 0");
    std::vector<uint8_t> bytes_a = tajimari::platform::read_file(blob_a);
    std::vector<uint8_t> bytes_b = tajimari::platform::read_file(blob_b);
    check(!bytes_a.empty(), "assembled blob is non-empty");
    check(bytes_a == bytes_b, "seeded vm assemble is deterministic");

    RunResult assemble_c = context.run(
        tajimari, {"vm", "assemble", arithmetic_script, "--seed", "18",
                   "-o", blob_c});
    check(assemble_c.exit_code == 0, "different-seed vm assemble exits 0");
    std::vector<uint8_t> bytes_c = tajimari::platform::read_file(blob_c);
    check(bytes_a != bytes_c, "different seeds produce different handler encoding");

    RunResult disassemble = context.run(tajimari, {"vm", "disassemble", blob_a});
    check(disassemble.exit_code == 0, "vm disassemble exits 0");
    check(contains(disassemble.out, "VM program:"), "disassemble prints header");
    check(contains(disassemble.out, "Mul"), "disassemble lists Mul instruction");
    check(contains(disassemble.out, "Ret"), "disassemble lists Ret instruction");

    RunResult run_arithmetic = context.run(tajimari, {"vm", "run", blob_a});
    check(run_arithmetic.exit_code == 0, "vm run exits 0");
    check(contains(run_arithmetic.out, "VM result: 24"),
          "vm run arithmetic result is 24");

    std::string add_script = write_text(
        "add.vmasm",
        "add r0, r1\n"
        "ret r0\n");
    std::string add_blob = context.scratch("add.tvm");
    RunResult assemble_add = context.run(
        tajimari, {"vm", "assemble", add_script, "--seed", "3", "-o", add_blob});
    check(assemble_add.exit_code == 0, "vm assemble add exits 0");
    RunResult run_regs = context.run(
        tajimari, {"vm", "run", add_blob, "--reg", "r0=10", "--reg", "r1=32"});
    check(run_regs.exit_code == 0, "vm run with register overrides exits 0");
    check(contains(run_regs.out, "VM result: 42"),
          "vm run register overrides produce 42");

    std::string loop_script = write_text("loop.vmasm", "loop:\njmp loop\n");
    std::string loop_blob = context.scratch("loop.tvm");
    RunResult assemble_loop = context.run(
        tajimari, {"vm", "assemble", loop_script, "--seed", "5", "-o", loop_blob});
    check(assemble_loop.exit_code == 0, "vm assemble loop exits 0");
    RunResult run_loop = context.run(
        tajimari, {"vm", "run", loop_blob, "--limit", "100"});
    check(run_loop.exit_code != 0, "vm run enforces step budget");
    check(contains(run_loop.err, "Tajimari error"), "step budget reports error");

    std::string guard_script = write_text(
        "guard.vmasm",
        "mov r2, 0xcbf29ce484222325\n"
        "mov r3, 0\n"
        "mov r7, 0x100000001b3\n"
        "loop:\n"
        "cmp r3, r1\n"
        "je done\n"
        "load8 r4, r0, r3\n"
        "xor r2, r4\n"
        "mul r2, r7\n"
        "add r3, 1\n"
        "jmp loop\n"
        "done:\n"
        "cmp r2, r5\n"
        "je ok\n"
        "mov r6, 1\n"
        "ret r6\n"
        "ok:\n"
        "mov r6, 0\n"
        "ret r6\n");
    std::string guard_blob = context.scratch("guard.tvm");
    RunResult assemble_guard = context.run(
        tajimari, {"vm", "assemble", guard_script, "--seed", "23", "-o", guard_blob});
    check(assemble_guard.exit_code == 0, "vm assemble guard exits 0");

    std::vector<uint8_t> payload = {0, 1, 2, 3, 255, 42, 7};
    std::string data_path = context.scratch("payload.bin");
    tajimari::platform::write_file(data_path, payload);
    uint64_t expected_hash = tajimari::fnv1a64(payload);
    std::string hash_arg = "r5=0x" + tajimari::hex_u64(expected_hash);

    RunResult guard_ok = context.run(
        tajimari, {"vm", "run", guard_blob, "--data", data_path,
                   "--reg", hash_arg, "--limit", "1000000"});
    check(guard_ok.exit_code == 0, "vm run guard accepts intact payload");
    check(contains(guard_ok.out, "VM result: 0"), "guard returns 0 for intact payload");

    std::string bad_hash_arg =
        "r5=0x" + tajimari::hex_u64(expected_hash ^ 1ULL);
    RunResult guard_bad = context.run(
        tajimari, {"vm", "run", guard_blob, "--data", data_path,
                   "--reg", bad_hash_arg, "--limit", "1000000"});
    check(guard_bad.exit_code == 0, "vm run guard runs with wrong hash");
    check(contains(guard_bad.out, "VM result: 1"), "guard returns 1 for wrong hash");

    RunResult bad_reg = context.run(
        tajimari, {"vm", "run", add_blob, "--reg", "r99=1"});
    check(bad_reg.exit_code != 0, "vm run rejects out-of-range register");
    check(contains(bad_reg.err, "Tajimari error"),
          "out-of-range register reports error");

    RunResult missing_script = context.run(
        tajimari, {"vm", "assemble", context.scratch("missing.vmasm")});
    check(missing_script.exit_code != 0, "vm assemble missing script fails");

    std::string bad_blob = write_text("bad.tvm", "not a vm blob");
    RunResult disassemble_bad = context.run(
        tajimari, {"vm", "disassemble", bad_blob});
    check(disassemble_bad.exit_code != 0, "vm disassemble rejects bad blob");
    check(contains(disassemble_bad.err, "Tajimari error"),
          "bad blob reports error");
}

void test_pack_and_run_samples(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
#if defined(__APPLE__) || defined(__linux__)
    const bool expect_target_vm = true;
    const std::vector<std::string> base_flags = {};
#else
    // Windows PE entry points are CRT startup code rather than a
    // Mach-O/ELF-style main(argc, argv); exercise the shell fallback there.
    const bool expect_target_vm = false;
    const std::vector<std::string> base_flags = {"--no-target-vm"};
#endif
    const std::string callback_library = context.callback_library();
    auto expand_arguments = [&](std::vector<std::string> arguments) {
        for (std::string& argument : arguments) {
            argument = replace_all(argument, "{CALLBACK_LIB}", callback_library);
        }
        return arguments;
    };

    for (const SampleSpec& spec : sample_specs()) {
        std::string name = "tajimari_" + spec.name;
        std::string native_path = context.binary(name);
        std::string protected_path =
            context.scratch(spec.name + "_protected" + context.exe_suffix());

        for (size_t i = 0; i < spec.cases.size(); ++i) {
            const SampleCase& sample_case = spec.cases[i];
            std::string label = spec.name + " native case " + std::to_string(i);
            // The protected executable sees itself as argv[0]; native runs see
            // their own path. Both use the {PROGRAM} placeholder.
            RunResult native = context.run(
                native_path, expand_arguments(sample_case.args),
                sample_case.has_stdin ? sample_case.stdin_data : "");
            std::string expected_native_out =
                expand_program(sample_case.expected_out, native_path);
            std::string expected_native_err =
                expand_program(sample_case.expected_err, native_path);
            expect_result(native, sample_case.exit_code, expected_native_out,
                          expected_native_err, label);
        }

        std::vector<std::string> pack_args = {"pack", native_path, "-o",
                                              protected_path, "--seed", "2024"};
        pack_args.insert(pack_args.end(), base_flags.begin(), base_flags.end());
        RunResult pack = context.run(tajimari, pack_args);
        if (pack.exit_code != 0) {
            throw Error("pack " + spec.name + " failed: " + pack.err);
        }
        check(contains(pack.out, "Packed:"), "pack reports output for " + spec.name);
        if (expect_target_vm) {
            check(contains(pack.out, "target-virtualization"),
                  "pack virtualizes target user code for " + spec.name +
                      " (output: " + pack.out + " stderr: " + pack.err + ")");
            check(!contains(pack.err, "translation unavailable"),
                  "pack has no translator fallback warning for " + spec.name);
        }
        check(contains(pack.out, "virtualized-guard"),
              "VM guard is enabled for " + spec.name);

        for (size_t i = 0; i < spec.cases.size(); ++i) {
            const SampleCase& sample_case = spec.cases[i];
            std::string label = spec.name + " protected case " + std::to_string(i);
            RunResult protected_run = context.run(
                protected_path, expand_arguments(sample_case.args),
                sample_case.has_stdin ? sample_case.stdin_data : "");
            std::string expected_out =
                expand_program(sample_case.expected_out, protected_path);
            std::string expected_err =
                expand_program(sample_case.expected_err, protected_path);
            expect_result(protected_run, sample_case.exit_code, expected_out,
                          expected_err, label);
        }
    }
}

void test_pack_modes_and_inspect(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_fibonacci");
    const std::string expected_out =
        "fib(10) = 55\nfib_iterative(10) = 55\n";

    struct ModeCase {
        std::string name;
        std::vector<std::string> extra_flags;
        std::vector<std::string> required_out;
        std::vector<std::string> forbidden_out;
    };

#if defined(__APPLE__) || defined(__linux__)
    std::vector<ModeCase> mode_cases = {
        {"no-target-vm",
         {"--no-target-vm"},
         {"virtualized-guard"},
         {"target-virtualization", "code-scrubbed"}},
        {"no-compress",
         {"--no-compress"},
         {"virtualized-guard", "target-virtualization", "code-scrubbed"},
         {"compressed"}},
        {"no-vm",
         {"--no-vm"},
         {"compressed", "target-virtualization", "code-scrubbed"},
         {"virtualized-guard"}},
        {"plain",
         {"--no-vm", "--no-target-vm"},
         {"compressed"},
         {"virtualized-guard", "target-virtualization", "code-scrubbed"}},
        {"anti-debug",
         {"--anti-debug"},
         {"anti-debug", "virtualized-guard", "target-virtualization",
          "code-scrubbed"},
         {}},
        {"memory-protection",
         {"--memory-protection"},
         {"memory-protected", "virtualized-guard", "target-virtualization",
          "code-scrubbed"},
         {}},
        {"import-protection",
         {"--import-protection"},
         {"import-protected", "virtualized-guard", "target-virtualization",
          "code-scrubbed"},
         {}},
        {"string-protection",
         {"--string-protection"},
         {"string-protected", "virtualized-guard", "target-virtualization",
          "code-scrubbed"},
         {}},
    };
#else
    std::vector<ModeCase> mode_cases = {
        {"no-compress",
         {"--no-compress", "--no-target-vm"},
         {"virtualized-guard"},
         {"compressed"}},
        {"no-vm",
         {"--no-vm", "--no-target-vm"},
         {"compressed"},
         {"virtualized-guard"}},
        {"plain",
         {"--no-vm", "--no-target-vm"},
         {"compressed"},
         {"virtualized-guard"}},
        {"anti-debug",
         {"--anti-debug", "--no-target-vm"},
         {"anti-debug", "compressed", "virtualized-guard"},
         {}},
        {"memory-protection",
         {"--memory-protection", "--no-target-vm"},
         {"memory-protected", "compressed", "virtualized-guard"},
         {}},
        {"string-protection",
         {"--string-protection", "--no-target-vm"},
         {"string-protected", "compressed", "virtualized-guard"},
         {}},
    };
#endif

    for (const ModeCase& mode : mode_cases) {
        std::string protected_path =
            context.scratch("mode_" + mode.name + context.exe_suffix());
        std::vector<std::string> args = {"pack", sample, "-o", protected_path,
                                         "--seed", "99"};
        args.insert(args.end(), mode.extra_flags.begin(), mode.extra_flags.end());
        RunResult pack = context.run(tajimari, args);
        if (pack.exit_code != 0) {
            throw Error("pack mode " + mode.name + " failed: " + pack.err);
        }

        RunResult inspect = context.run(tajimari, {"inspect", protected_path});
        check(inspect.exit_code == 0, "inspect mode " + mode.name + " exits 0");
        check(contains(inspect.out, "Tajimari archive footer"),
              "inspect prints footer for " + mode.name);
        check(contains(inspect.out, "Protected payload"),
              "inspect prints payload for " + mode.name);
        check(contains(inspect.out, "format       :"),
              "inspect prints binary format for " + mode.name);
        for (const std::string& required : mode.required_out) {
            check(contains(inspect.out, required),
                  "mode " + mode.name + " flags include " + required +
                      " (inspect: " + inspect.out + ")");
        }
        for (const std::string& forbidden : mode.forbidden_out) {
            check(!contains(inspect.out, forbidden),
                  "mode " + mode.name + " flags omit " + forbidden);
        }

        RunResult run = context.run(protected_path, {"10"});
        expect_result(run, 0, expected_out, "", "mode " + mode.name + " run");
    }

    // Virtual-machine detection flag: expected runtime behavior depends on
    // whether the test host itself reports a hypervisor.
    {
        std::string anti_vm_path =
            context.scratch("mode_anti_vm" + context.exe_suffix());
        std::vector<std::string> args = {"pack", sample, "-o", anti_vm_path,
                                         "--seed", "99", "--anti-vm"};
#if defined(_WIN32)
        args.push_back("--no-target-vm");
#endif
        RunResult pack = context.run(tajimari, args);
        check(pack.exit_code == 0, "pack anti-vm exits 0");
        RunResult inspect = context.run(tajimari, {"inspect", anti_vm_path});
        check(inspect.exit_code == 0 && contains(inspect.out, "anti-vm"),
              "inspect anti-vm flag");
        RunResult run = context.run(anti_vm_path, {"10"});
        if (tajimari::platform::virtual_machine_present()) {
            expect_result(run, 1, "", "Tajimari: virtual machine detected\n",
                          "anti-vm mode under hypervisor");
        } else {
            expect_result(run, 0, expected_out, "", "anti-vm mode on host");
        }
    }

    // Inspect the original unprotected sample as well.
    RunResult inspect_native = context.run(tajimari, {"inspect", sample});
    check(inspect_native.exit_code == 0, "inspect native executable exits 0");
    check(contains(inspect_native.out, "Executable"),
          "inspect native labels executable");
    check(contains(inspect_native.out, "entry point"), "inspect native prints entry");
    check(contains(inspect_native.out, "sections"), "inspect native prints sections");
    check(!contains(inspect_native.out, "Tajimari archive footer"),
          "inspect native omits archive footer");

    // Explicit shell image.
    std::string shell_output =
        context.scratch("shell_image" + context.exe_suffix());
    std::vector<std::string> shell_pack_args = {
        "pack", sample, "-o", shell_output, "--seed", "11", "--shell", tajimari};
#if defined(_WIN32)
    shell_pack_args.push_back("--no-target-vm");
#endif
    RunResult shell_pack = context.run(tajimari, shell_pack_args);
    check(shell_pack.exit_code == 0, "pack with --shell exits 0");
    RunResult shell_run = context.run(shell_output, {"10"});
    expect_result(shell_run, 0, expected_out, "", "--shell protected run");

    // Seeded packing is deterministic; different seeds change the output.
    std::string seed_a = context.scratch("seed_a" + context.exe_suffix());
    std::string seed_b = context.scratch("seed_b" + context.exe_suffix());
    std::string seed_c = context.scratch("seed_c" + context.exe_suffix());
    std::vector<std::string> seed_base = {"pack", sample};
#if defined(_WIN32)
    seed_base.push_back("--no-target-vm");
#endif
    auto pack_seed = [&](const std::string& output, const std::string& seed) {
        std::vector<std::string> args = seed_base;
        args.insert(args.end(), {"-o", output, "--seed", seed});
        RunResult result = context.run(tajimari, args);
        check(result.exit_code == 0, "seeded pack exits 0");
    };
    pack_seed(seed_a, "555");
    pack_seed(seed_b, "555");
    pack_seed(seed_c, "556");
    std::vector<uint8_t> seed_a_bytes = tajimari::platform::read_file(seed_a);
    std::vector<uint8_t> seed_b_bytes = tajimari::platform::read_file(seed_b);
    std::vector<uint8_t> seed_c_bytes = tajimari::platform::read_file(seed_c);
    check(seed_a_bytes == seed_b_bytes, "same seed produces identical protected file");
    check(seed_a_bytes != seed_c_bytes, "different seed changes protected file");

    // Default output name derives from the input file stem.
    std::string input_copy =
        context.scratch("named_input" + context.exe_suffix());
    tajimari::platform::write_file(input_copy,
                                   tajimari::platform::read_file(sample));
    tajimari::platform::make_executable(input_copy);
    std::vector<std::string> default_name_args = {"pack", input_copy};
#if defined(_WIN32)
    default_name_args.push_back("--no-target-vm");
#endif
    RunResult default_name_pack = context.run(tajimari, default_name_args);
    check(default_name_pack.exit_code == 0, "pack without -o exits 0");
    std::string expected_default_output =
        context.scratch("named_input_protected" + context.exe_suffix());
    check(std::filesystem::exists(expected_default_output),
          "default output file exists");
    RunResult default_name_run = context.run(expected_default_output, {"10"});
    expect_result(default_name_run, 0, expected_out, "", "default output run");

    // Tampering with the encrypted payload is rejected at startup.
    std::string protected_path =
        context.scratch("tampered_payload" + context.exe_suffix());
    std::vector<std::string> pack_args = {"pack", sample, "-o", protected_path,
                                          "--seed", "31337"};
#if defined(_WIN32)
    pack_args.push_back("--no-target-vm");
#endif
    RunResult pack = context.run(tajimari, pack_args);
    check(pack.exit_code == 0, "pack for tamper test exits 0");
    std::vector<uint8_t> packed_bytes =
        tajimari::platform::read_file(protected_path);
    auto footer_opt = tajimari::pack::parse_footer(packed_bytes);
    check(footer_opt.has_value(), "packed file parses footer");
    const tajimari::pack::Footer footer = footer_opt.value();

    std::vector<uint8_t> tampered = packed_bytes;
    tampered[static_cast<size_t>(footer.payload_offset)] ^= 0x5A;
    std::string tampered_path =
        context.scratch("tampered_run" + context.exe_suffix());
    tajimari::platform::write_file(tampered_path, tampered);
    tajimari::platform::make_executable(tampered_path);
    RunResult tampered_run = context.run(tampered_path, {"10"});
    check(tampered_run.exit_code != 0, "tampered payload fails to launch");
    check(contains(tampered_run.err, "Tajimari error"),
          "tampered payload reports integrity error");

    // Tampering with the footer FNV-1a hash is also rejected.
    std::vector<uint8_t> bad_hash = packed_bytes;
    size_t footer_base = bad_hash.size() - tajimari::pack::FOOTER_SIZE;
    bad_hash[footer_base + 64] ^= 1;
    std::string bad_hash_path =
        context.scratch("tampered_hash" + context.exe_suffix());
    tajimari::platform::write_file(bad_hash_path, bad_hash);
    tajimari::platform::make_executable(bad_hash_path);
    RunResult bad_hash_run = context.run(bad_hash_path, {"10"});
    check(bad_hash_run.exit_code != 0, "corrupted footer hash fails to launch");
    check(contains(bad_hash_run.err, "Tajimari error"),
          "corrupted footer hash reports error");
}

void test_sdk_licensing_and_virtual_files(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_sdk_sample");
    const std::string secret =
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    RunResult hwid = context.run(tajimari, {"license", "hwid"});
    check(hwid.exit_code == 0 &&
              !normalize_newlines(hwid.out).empty() &&
              normalize_newlines(hwid.out).find('\n') != 0,
          "license hwid prints a hardware identifier");

    RunResult generate = context.run(
        tajimari, {"license", "generate", "--secret", secret, "--user",
                   "alice", "--email", "a@example.com", "--data", "0102"});
    check(generate.exit_code == 0, "license generate exits 0");
    std::string serial = normalize_newlines(generate.out);
    while (!serial.empty() && (serial.back() == '\n' || serial.back() == '\r')) {
        serial.pop_back();
    }
    check(serial.rfind("TJ1.", 0) == 0, "license generate prints a serial");

    std::string greeting_path = context.scratch("greeting.txt");
    const std::string greeting = "virtual-content\n";
    tajimari::platform::write_file(
        greeting_path,
        std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(greeting.data()),
            greeting.size()));

    std::string protected_path =
        context.scratch("sdk_protected" + context.exe_suffix());
    RunResult pack = context.run(
        tajimari, {"pack", sample, "-o", protected_path, "--seed", "7",
                   "--license-secret", secret, "--virtual-file",
                   "greeting.txt=" + greeting_path});
    if (pack.exit_code != 0) {
        throw Error("pack SDK sample failed: " + pack.err);
    }
#if defined(__APPLE__) || defined(__linux__)
    check(contains(pack.out, "target-virtualization"),
          "pack virtualizes target user code for sdk_sample (output: " +
              pack.out + " stderr: " + pack.err + ")");
    check(!contains(pack.err, "translation unavailable"),
          "pack has no translator fallback warning for sdk_sample (stderr: " +
              pack.err + ")");
#endif
    check(contains(pack.out, "licensing"), "SDK pack enables licensing");
    check(contains(pack.out, "virtual-files"),
          "SDK pack enables virtual files");

    RunResult inspect = context.run(tajimari, {"inspect", protected_path});
    check(inspect.exit_code == 0 && contains(inspect.out, "licensing") &&
              contains(inspect.out, "virtual-files"),
          "SDK inspect reports licensing and virtual files");

    std::vector<uint8_t> protected_bytes =
        tajimari::platform::read_file(protected_path);
    std::string protected_text(protected_bytes.begin(), protected_bytes.end());
    check(protected_text.find("tajimari-sdk-secret") == std::string::npos,
          "protected executable hides plaintext string literals");
    check(protected_text.find("wide-secret") == std::string::npos,
          "protected executable hides plaintext wide literals");
    check(protected_text.find("virtual-content") == std::string::npos,
          "protected executable hides virtual file contents");

    RunResult run = context.run(protected_path, {serial});
    if (run.exit_code != 0) {
        throw Error("protected SDK sample failed: exit=" +
                    std::to_string(run.exit_code) + " stderr=" + run.err);
    }
#if defined(__APPLE__) || defined(__linux__)
    const std::string expected =
        "protected 1\n"
        "secret tajimari-sdk-secret\n"
        "wide wide-secret\n"
        "hwid 1 1\n"
        "serial 0 1\n"
        "user alice a@example.com\n"
        "data 0102\n"
        "vfiles 1\n"
        "vfile greeting.txt 16 7669727475616c2d636f6e74656e740a\n"
        "offline 1\n";
    expect_result(run, 0, expected, "", "protected SDK sample with serial");
#else
    check(contains(run.out, "secret tajimari-sdk-secret") &&
              contains(run.out, "wide wide-secret"),
          "SDK sample decrypts compile-time literals in fallback mode");
#endif

    RunResult bad = context.run(protected_path, {"NOT-A-VALID-SERIAL"});
    check(bad.exit_code == 0 && contains(bad.out, "serial 2 1") &&
              !contains(bad.out, "user alice"),
          "invalid serial reports INVALID state");

    RunResult no_serial = context.run(protected_path, {});
    check(no_serial.exit_code == 0 && contains(no_serial.out, "serial 2 1"),
          "missing serial reports INVALID state");

    // Ed25519 public-key licensing path.
    RunResult keygen = context.run(
        tajimari, {"license", "keygen", "--seed",
                   "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"});
    check(keygen.exit_code == 0, "license keygen exits 0");
    std::string keygen_text = normalize_newlines(keygen.out);
    std::string private_key;
    std::string public_key;
    size_t line_start = 0;
    while (line_start < keygen_text.size()) {
        size_t line_end = keygen_text.find('\n', line_start);
        if (line_end == std::string::npos) line_end = keygen_text.size();
        std::string line = keygen_text.substr(line_start, line_end - line_start);
        if (line.rfind("private ", 0) == 0) private_key = line.substr(8);
        if (line.rfind("public ", 0) == 0) public_key = line.substr(7);
        line_start = line_end + 1;
    }
    check(private_key.size() == 64 && public_key.size() == 64 &&
              public_key ==
                  "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
          "license keygen derives expected Ed25519 key pair");
    RunResult ed_generate = context.run(
        tajimari, {"license", "generate", "--private-key", private_key,
                   "--user", "bob", "--email", "b@example.com", "--data",
                   "beef"});
    check(ed_generate.exit_code == 0, "Ed25519 license generate exits 0");
    std::string ed_serial = normalize_newlines(ed_generate.out);
    while (!ed_serial.empty() &&
           (ed_serial.back() == '\n' || ed_serial.back() == '\r')) {
        ed_serial.pop_back();
    }
    check(ed_serial.rfind("TJE1.", 0) == 0,
          "Ed25519 license generate prints TJE1 serial");

    std::string ed_path =
        context.scratch("sdk_protected_ed25519" + context.exe_suffix());
    RunResult ed_pack = context.run(
        tajimari, {"pack", sample, "-o", ed_path, "--seed", "8",
                   "--license-public-key", public_key, "--virtual-file",
                   "greeting.txt=" + greeting_path});
    if (ed_pack.exit_code != 0) {
        throw Error("pack Ed25519 SDK sample failed: " + ed_pack.err);
    }
#if defined(__APPLE__) || defined(__linux__)
    check(contains(ed_pack.out, "target-virtualization"),
          "pack virtualizes target user code for sdk_sample Ed25519 (output: " +
              ed_pack.out + " stderr: " + ed_pack.err + ")");
    check(!contains(ed_pack.err, "translation unavailable"),
          "pack has no translator fallback warning for sdk_sample Ed25519 (stderr: " +
              ed_pack.err + ")");
#endif
    RunResult ed_run = context.run(ed_path, {ed_serial});
    if (ed_run.exit_code != 0) {
        throw Error("protected Ed25519 SDK sample failed: exit=" +
                    std::to_string(ed_run.exit_code) + " stderr=" + ed_run.err);
    }
#if defined(__APPLE__) || defined(__linux__)
    const std::string ed_expected =
        "protected 1\n"
        "secret tajimari-sdk-secret\n"
        "wide wide-secret\n"
        "hwid 1 1\n"
        "serial 0 1\n"
        "user bob b@example.com\n"
        "data beef\n"
        "vfiles 1\n"
        "vfile greeting.txt 16 7669727475616c2d636f6e74656e740a\n"
        "offline 1\n";
    expect_result(ed_run, 0, ed_expected, "", "protected SDK sample with Ed25519 serial");
#else
    check(contains(ed_run.out, "secret tajimari-sdk-secret"),
          "Ed25519 SDK sample runs in fallback mode");
#endif
    RunResult ed_bad = context.run(ed_path, {"TJE1.invalid.invalid"});
    check(ed_bad.exit_code == 0 && contains(ed_bad.out, "serial 2 1"),
          "invalid Ed25519 serial reports INVALID state");
}

void test_payload_string_protection(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_fibonacci");
    std::string protected_path =
        context.scratch("string_protected" + context.exe_suffix());
    RunResult pack = context.run(
        tajimari, {"pack", sample, "-o", protected_path, "--seed", "5",
                   "--string-protection"});
    check(pack.exit_code == 0 && contains(pack.out, "string-protected"),
          "pack enables string protection");

    std::vector<uint8_t> protected_bytes =
        tajimari::platform::read_file(protected_path);
    tajimari::pack::Unpacked unpacked = tajimari::pack::unpack(protected_bytes);
    std::string stored(unpacked.payload.begin(), unpacked.payload.end());
    check(stored.find("fib_iterative(") == std::string::npos,
          "stored payload does not contain plaintext string literals");

    tajimari::runtime::Extracted extracted =
        tajimari::runtime::extract_config(unpacked.payload);
    check(!extracted.config.string_ranges.empty(),
          "string protection stores protected ranges in runtime config");
    tajimari::runtime::apply_payload_protection(extracted.payload,
                                                extracted.config);
    std::string restored(extracted.payload.begin(), extracted.payload.end());
    check(restored.find("fib_iterative(") != std::string::npos,
          "runtime config restores protected string literals");
}

std::string trim_newlines(std::string text) {
    text = normalize_newlines(std::move(text));
    while (!text.empty() && (text.back() == '\n' || text.back() == '\r')) {
        text.pop_back();
    }
    return text;
}

std::pair<std::string, std::string> parse_keygen_output(const std::string& raw) {
    std::string text = normalize_newlines(raw);
    std::string private_key;
    std::string public_key;
    size_t start = 0;
    while (start < text.size()) {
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
        bool ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
                  (c >= 'A' && c <= 'F');
        if (!ok) return false;
    }
    return true;
}

void test_crafted_bundle_rejection(TestContext& context) {
#if !defined(__APPLE__) && !defined(__linux__)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_fibonacci");
    std::vector<uint8_t> shell = tajimari::platform::read_file(tajimari);
    std::vector<uint8_t> target = tajimari::platform::read_file(sample);
    tajimari::binary::BinaryInfo info = tajimari::binary::parse_binary(target);
    uint64_t target_entry =
        info.main_entry_point != 0 ? info.main_entry_point : info.entry_point;

    auto make_minimal_program = [&](uint16_t register_count) {
        tajimari::vm::Program program;
        program.register_count = register_count;
        program.entry = 0;
        tajimari::vm::HandlerDescriptor handler;
        handler.encoded_id = 0;
        handler.kind = tajimari::vm::Kind::Nop;
        program.handlers.push_back(handler);
        tajimari::vm::Instruction instruction;
        instruction.kind = tajimari::vm::Kind::Nop;
        instruction.handler_index = 0;
        program.instructions.push_back(instruction);
        return program;
    };

    // 1. ARM64 requires at least 37 registers for translator scratch space and
    //    x86-64 requires at least 20; verify below-bound rejection.
    {
        uint16_t small_regs =
            info.architecture == tajimari::binary::Architecture::ARM_64 ? 33 : 17;
        tajimari::vm::Program program = make_minimal_program(small_regs);
        auto blob = tajimari::targetvm::serialize_bundle(
            program, {{target_entry - info.image_base, 0}});

        tajimari::pack::PackOptions options;
        options.compress = true;
        options.virtualize = true;
        options.seed = 123;
        options.target_vm_blob = blob;
        std::vector<uint8_t> packed =
            tajimari::pack::create_pack(shell, target, options);
        std::string output =
            context.scratch("crafted_bundle_regs" + context.exe_suffix());
        tajimari::platform::write_file(output, packed);
        tajimari::platform::make_executable(output);
        RunResult result = context.run(output, {"10"});
        check(result.exit_code == 1,
              "crafted small-register bundle exits with error rather than crashing");
        check(contains(result.err, "scratch registers"),
              "crafted small-register bundle reports missing scratch registers: " +
                  result.err);
    }

    // 2. Valid register count, but bundle does not map the target entry point.
    {
        tajimari::vm::Program program = make_minimal_program(64);
        uint64_t bogus_offset = (target_entry - info.image_base) ^ 0x400ULL;
        auto blob = tajimari::targetvm::serialize_bundle(
            program, {{bogus_offset, 0}});

        tajimari::pack::PackOptions options;
        options.compress = true;
        options.virtualize = true;
        options.seed = 124;
        options.target_vm_blob = blob;
        std::vector<uint8_t> packed =
            tajimari::pack::create_pack(shell, target, options);
        std::string output =
            context.scratch("crafted_bundle_entry" + context.exe_suffix());
        tajimari::platform::write_file(output, packed);
        tajimari::platform::make_executable(output);
        RunResult result = context.run(output, {"10"});
        check(result.exit_code == 1,
              "crafted missing-entry bundle exits with error");
        check(contains(result.err, "no entry"),
              "crafted missing-entry bundle reports missing entry: " +
                  result.err);
    }

    // 3. Corrupted target VM bundle bytes (bad magic) rejected during unpack.
    {
        std::string bad_text = "NOT_A_VALID_TARGET_VM_BUNDLE";
        tajimari::pack::PackOptions options;
        options.compress = true;
        options.virtualize = true;
        options.seed = 125;
        options.target_vm_blob =
            std::vector<uint8_t>(bad_text.begin(), bad_text.end());
        std::vector<uint8_t> packed =
            tajimari::pack::create_pack(shell, target, options);
        std::string output =
            context.scratch("crafted_bundle_magic" + context.exe_suffix());
        tajimari::platform::write_file(output, packed);
        tajimari::platform::make_executable(output);
        RunResult result = context.run(output, {"10"});
        check(result.exit_code != 0 && contains(result.err, "Tajimari error"),
              "malformed target VM bundle fails cleanly");
        RunResult inspect = context.run(tajimari, {"inspect", output});
        check(inspect.exit_code != 0 && contains(inspect.err, "Tajimari error"),
              "inspect rejects malformed target VM bundle");
    }
#endif
}

void test_cli_and_license_errors(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_sample");
    const std::string valid_hex64 =
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const std::string bad_hex64 =
        "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";

    auto expect_cli_fail = [&](const std::vector<std::string>& args,
                               const std::string& label) {
        RunResult r = context.run(tajimari, args);
        check(r.exit_code != 0, label + " should fail");
        check(contains(r.err, "Tajimari error"),
              label + " should report Tajimari error (stderr: " + r.err + ")");
    };

    // pack --help / -h
    RunResult pack_help = context.run(tajimari, {"pack", "--help"});
    check(pack_help.exit_code == 0 && contains(pack_help.out, "Usage:"),
          "pack --help prints usage");
    RunResult pack_h = context.run(tajimari, {"pack", "-h"});
    check(pack_h.exit_code == 0 && contains(pack_h.out, "Usage:"),
          "pack -h prints usage");

    // pack option validation
    std::string empty_file = context.scratch("empty_shell.bin");
    tajimari::platform::write_file(empty_file, {});
    std::string vf_file = context.scratch("dup_vf.txt");
    std::string vf_text = "dup";
    tajimari::platform::write_file(
        vf_file, std::vector<uint8_t>(vf_text.begin(), vf_text.end()));

    expect_cli_fail({"pack", sample, "-o"}, "pack missing -o value");
    expect_cli_fail({"pack", sample, "--output"}, "pack missing --output value");
    expect_cli_fail({"pack", sample, "--shell"}, "pack missing --shell value");
    expect_cli_fail({"pack", sample, "--shell", context.scratch("no_shell")},
                    "pack missing --shell file");
    expect_cli_fail({"pack", sample, "--shell", empty_file},
                    "pack empty --shell file");
    expect_cli_fail({"pack", sample, "--seed"}, "pack missing --seed value");
    expect_cli_fail({"pack", sample, "--seed", "not_a_num"},
                    "pack invalid --seed");
    expect_cli_fail({"pack", sample, "--license-secret"},
                    "pack missing --license-secret value");
    expect_cli_fail({"pack", sample, "--license-secret", "abcd"},
                    "pack short --license-secret");
    expect_cli_fail({"pack", sample, "--license-secret", bad_hex64},
                    "pack non-hex --license-secret");
    expect_cli_fail({"pack", sample, "--license-public-key"},
                    "pack missing --license-public-key value");
    expect_cli_fail({"pack", sample, "--license-public-key", "abcd"},
                    "pack short --license-public-key");
    expect_cli_fail({"pack", sample, "--license-public-key", bad_hex64},
                    "pack non-hex --license-public-key");
    expect_cli_fail({"pack", sample, "--virtual-file"},
                    "pack missing --virtual-file value");
    expect_cli_fail({"pack", sample, "--virtual-file", "no_equals"},
                    "pack --virtual-file without equals");
    expect_cli_fail({"pack", sample, "--virtual-file", "=" + vf_file},
                    "pack --virtual-file empty name");
    expect_cli_fail({"pack", sample, "--virtual-file", "a="},
                    "pack --virtual-file empty path");
    expect_cli_fail(
        {"pack", sample, "--virtual-file", "a=" + context.scratch("missing_vf")},
        "pack --virtual-file missing file");
    expect_cli_fail({"pack", sample, "--virtual-file", "same=" + vf_file,
                     "--virtual-file", "same=" + vf_file},
                    "pack duplicate --virtual-file name");
    expect_cli_fail({"pack", sample, sample}, "pack extra input argument");

#if defined(__APPLE__) || defined(_WIN32)
    // Shared libraries (Mach-O MH_DYLIB / PE DLL) are not executables.
    expect_cli_fail({"pack", context.callback_library()},
                    "pack rejects shared library");
#endif

    // license subcommand validation & unseeded keygen randomness
    expect_cli_fail({"license"}, "license missing subcommand");
    expect_cli_fail({"license", "bogus"}, "license unknown subcommand");
    expect_cli_fail({"license", "hwid", "extra"}, "license hwid extra arg");

    RunResult kg1 = context.run(tajimari, {"license", "keygen"});
    RunResult kg2 = context.run(tajimari, {"license", "keygen"});
    check(kg1.exit_code == 0 && kg2.exit_code == 0,
          "unseeded license keygen exits 0");
    auto [priv1, pub1] = parse_keygen_output(kg1.out);
    auto [priv2, pub2] = parse_keygen_output(kg2.out);
    check(is_hex64(priv1) && is_hex64(pub1) && is_hex64(priv2) && is_hex64(pub2),
          "unseeded license keygen prints valid 64-hex keys");
    check(priv1 != priv2 && pub1 != pub2,
          "two unseeded license keygen calls generate distinct key pairs");

    expect_cli_fail({"license", "keygen", "--seed"},
                    "keygen missing --seed value");
    expect_cli_fail({"license", "keygen", "--seed", "deadbeef"},
                    "keygen short --seed");
    expect_cli_fail({"license", "keygen", "--unknown"},
                    "keygen unknown option");

    expect_cli_fail({"license", "generate"}, "generate without key");
    expect_cli_fail({"license", "generate", "--secret", valid_hex64,
                     "--private-key", valid_hex64},
                    "generate with both --secret and --private-key");
    expect_cli_fail({"license", "generate", "--secret", "abcd"},
                    "generate short --secret");
    expect_cli_fail({"license", "generate", "--private-key", "abcd"},
                    "generate short --private-key");
    expect_cli_fail({"license", "generate", "--secret", valid_hex64,
                     "--expire", "20261301"},
                    "generate invalid month in --expire");
    expect_cli_fail({"license", "generate", "--secret", valid_hex64,
                     "--expire", "20260132"},
                    "generate invalid day in --expire");
    expect_cli_fail({"license", "generate", "--secret", valid_hex64,
                     "--expire", "202601"},
                    "generate short --expire");
    expect_cli_fail({"license", "generate", "--secret", valid_hex64,
                     "--max-build", "abcd1234"},
                    "generate non-numeric --max-build");
    expect_cli_fail({"license", "generate", "--secret", valid_hex64,
                     "--data", "abc"},
                    "generate odd-length --data hex");
    expect_cli_fail({"license", "generate", "--secret", valid_hex64,
                     "--data", "zzzz"},
                    "generate non-hex --data");
    expect_cli_fail({"license", "generate", "--secret", valid_hex64,
                     "--running-time", "abc"},
                    "generate invalid --running-time");
    expect_cli_fail({"license", "generate", "--secret", valid_hex64, "--user"},
                    "generate missing --user value");
    expect_cli_fail({"license", "generate", "--secret", valid_hex64,
                     "--bogus", "x"},
                    "generate unknown option");

    // vm CLI validation
    std::string ok_script = context.scratch("vm_err_ok.vmasm");
    std::string ok_text = "mov r0, 1\nret r0\n";
    tajimari::platform::write_file(
        ok_script, std::vector<uint8_t>(ok_text.begin(), ok_text.end()));
    std::string ok_blob = context.scratch("vm_err_ok.tvm");
    RunResult ok_asm =
        context.run(tajimari, {"vm", "assemble", ok_script, "-o", ok_blob});
    check(ok_asm.exit_code == 0, "assemble helper script exits 0");

    std::string bad_syntax = context.scratch("vm_bad_syntax.vmasm");
    std::string bad_syntax_text = "bogus_op r0, 1\n";
    tajimari::platform::write_file(
        bad_syntax,
        std::vector<uint8_t>(bad_syntax_text.begin(), bad_syntax_text.end()));
    std::string bad_label = context.scratch("vm_bad_label.vmasm");
    std::string bad_label_text = "jmp nowhere\n";
    tajimari::platform::write_file(
        bad_label,
        std::vector<uint8_t>(bad_label_text.begin(), bad_label_text.end()));

    expect_cli_fail({"vm", "assemble"}, "vm assemble missing script");
    expect_cli_fail({"vm", "assemble", ok_script, "-o"},
                    "vm assemble missing -o value");
    expect_cli_fail({"vm", "assemble", ok_script, "--seed"},
                    "vm assemble missing --seed value");
    expect_cli_fail({"vm", "assemble", ok_script, "--bogus"},
                    "vm assemble unknown option");
    expect_cli_fail({"vm", "assemble", bad_syntax},
                    "vm assemble bad opcode");
    expect_cli_fail({"vm", "assemble", bad_label},
                    "vm assemble unknown label");
    expect_cli_fail({"vm", "disassemble"}, "vm disassemble missing blob");
    expect_cli_fail({"vm", "disassemble", ok_blob, ok_blob},
                    "vm disassemble extra argument");
    expect_cli_fail({"vm", "run"}, "vm run missing blob");
    expect_cli_fail({"vm", "run", ok_blob, "--limit", "0"},
                    "vm run rejects --limit 0");
    expect_cli_fail({"vm", "run", ok_blob, "--limit", "abc"},
                    "vm run rejects invalid --limit");
    expect_cli_fail({"vm", "run", ok_blob, "--reg", "badfmt"},
                    "vm run rejects malformed --reg");
    expect_cli_fail({"vm", "run", ok_blob, "--reg", "r=1"},
                    "vm run rejects empty register index");
    expect_cli_fail({"vm", "run", ok_blob, "--reg", "rx=1"},
                    "vm run rejects non-numeric register index");
    expect_cli_fail({"vm", "run", ok_blob, "--reg", "r256=1"},
                    "vm run rejects register index > 255");
    expect_cli_fail({"vm", "run", ok_blob, "--data", context.scratch("no_data")},
                    "vm run rejects missing --data file");
    expect_cli_fail({"vm", "run", ok_blob, "--bogus"},
                    "vm run rejects unknown option");
}

void test_vm_tools_extended(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    auto write_text = [&](const std::string& name, const std::string& content) {
        std::string path = context.scratch(name);
        tajimari::platform::write_file(
            path, std::vector<uint8_t>(content.begin(), content.end()));
        return path;
    };

    // Default output naming for .vmasm and extensionless scripts.
    std::string auto_vmasm = write_text("auto_out.vmasm", "mov r0, 77\nret r0\n");
    RunResult auto_asm =
        context.run(tajimari, {"vm", "assemble", auto_vmasm, "--seed", "11"});
    check(auto_asm.exit_code == 0, "vm assemble default .tvm output exits 0");
    std::string auto_tvm = context.scratch("auto_out.tvm");
    check(std::filesystem::exists(auto_tvm), "default .tvm file created");
    RunResult auto_run = context.run(tajimari, {"vm", "run", auto_tvm});
    check(auto_run.exit_code == 0 && contains(auto_run.out, "VM result: 77"),
          "default .tvm executes to 77");

    std::string raw_script = write_text("noext_script", "mov r0, 88\nret r0\n");
    RunResult raw_asm =
        context.run(tajimari, {"vm", "assemble", raw_script, "--seed", "12"});
    check(raw_asm.exit_code == 0, "vm assemble extensionless script exits 0");
    std::string raw_tvm = context.scratch("noext_script.tvm");
    check(std::filesystem::exists(raw_tvm), "extensionless .tvm file created");

    // Comprehensive ALU, signed/unsigned branching, push/pop, call/ret.
    std::string alu_script = write_text(
        "alu_branch_call.vmasm",
        "mov r0, 100\n"
        "sub r0, 36\n"          // 64
        "div r0, 4\n"           // 16
        "shl r0, 2\n"           // 64
        "shr r0, 1\n"           // 32
        "or r0, 5\n"            // 37
        "and r0, 0x3f\n"        // 37
        "xor r0, 3\n"           // 38
        "push r0\n"
        "call add_ten\n"        // r0 += 10 -> 48
        "pop r1\n"              // r1 = 38
        "add r0, r1\n"          // 86
        // Verify signed vs unsigned comparison on -1 (0xffffffffffffffff) vs 1.
        "mov r2, 0xffffffffffffffff\n"
        "mov r3, 1\n"
        "cmp r2, r3\n"
        "jgt unsigned_gt_ok\n"
        "mov r0, 999\n"
        "ret r0\n"
        "unsigned_gt_ok:\n"
        "cmp r2, r3\n"
        "jslt signed_lt_ok\n"
        "mov r0, 998\n"
        "ret r0\n"
        "signed_lt_ok:\n"
        // Arithmetic right shift of -16 by 2 gives -4; add 10 -> 6.
        "mov r4, 0xfffffffffffffff0\n"
        "sar r4, 2\n"
        "add r4, 10\n"          // 6
        "add r0, r4\n"          // 92
        "ret r0\n"
        "add_ten:\n"
        "add r0, 10\n"
        "ret\n");
    std::string alu_blob = context.scratch("alu_branch_call.tvm");
    RunResult alu_asm = context.run(
        tajimari, {"vm", "assemble", alu_script, "--seed", "33", "-o", alu_blob});
    check(alu_asm.exit_code == 0, "vm assemble ALU/branch/call exits 0");
    RunResult alu_dis = context.run(tajimari, {"vm", "disassemble", alu_blob});
    check(alu_dis.exit_code == 0 && contains(alu_dis.out, "Call ->") &&
              contains(alu_dis.out, "JSlt ->") && contains(alu_dis.out, "Jgt ->"),
          "disassemble displays Call, JSlt, Jgt");
    RunResult alu_run = context.run(tajimari, {"vm", "run", alu_blob});
    check(alu_run.exit_code == 0 && contains(alu_run.out, "VM result: 92"),
          "ALU/branch/call program evaluates to 92 (got: " + alu_run.out + ")");

    // Read/write memory window roundtrip across store8/16/32/64 & load8/16/32/64.
    std::string mem_script = write_text(
        "mem_rw.vmasm",
        "mov r2, 0\n"
        "mov r3, 0x1122334455667788\n"
        "store64 r0, r3, r2\n"
        "mov r4, 8\n"
        "mov r5, 0xaabbccdd\n"
        "store32 r0, r5, r4\n"
        "mov r6, 12\n"
        "mov r7, 0xbeef\n"
        "store16 r0, r7, r6\n"
        "mov r8, 14\n"
        "mov r9, 0x5a\n"
        "store8 r0, r9, r8\n"
        "load64 r10, r0, r2\n"
        "load32 r11, r0, r4\n"
        "load16 r12, r0, r6\n"
        "load8 r13, r0, r8\n"
        "xor r10, r11\n"
        "xor r10, r12\n"
        "xor r10, r13\n"
        "ret r10\n");
    std::string mem_blob = context.scratch("mem_rw.tvm");
    RunResult mem_asm = context.run(
        tajimari, {"vm", "assemble", mem_script, "--seed", "44", "-o", mem_blob});
    check(mem_asm.exit_code == 0, "vm assemble memory rw exits 0");
    std::string data_buf = context.scratch("mem_buf.bin");
    tajimari::platform::write_file(data_buf, std::vector<uint8_t>(32, 0));
    uint64_t expected_mem =
        0x1122334455667788ULL ^ 0xaabbccddULL ^ 0xbeefULL ^ 0x5aULL;
    RunResult mem_run =
        context.run(tajimari, {"vm", "run", mem_blob, "--data", data_buf});
    check(mem_run.exit_code == 0 &&
              contains(mem_run.out, "0x" + tajimari::hex_u64(expected_mem)),
          "memory rw roundtrip matches expected xor (got: " + mem_run.out + ")");

    // Out-of-bounds read against --data window fails cleanly.
    std::string oob_script = write_text(
        "mem_oob.vmasm",
        "mov r2, 64\n"
        "load8 r3, r0, r2\n"
        "ret r3\n");
    std::string oob_blob = context.scratch("mem_oob.tvm");
    check(context.run(tajimari,
                      {"vm", "assemble", oob_script, "--seed", "45", "-o", oob_blob})
              .exit_code == 0,
          "vm assemble oob exits 0");
    RunResult oob_run =
        context.run(tajimari, {"vm", "run", oob_blob, "--data", data_buf});
    check(oob_run.exit_code != 0 && contains(oob_run.err, "Tajimari error"),
          "out-of-bounds memory read reports Tajimari error");
}

void test_tampering_and_integrity(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_fibonacci");
    std::string packed_path =
        context.scratch("integrity_base" + context.exe_suffix());
    std::vector<std::string> base_pack = {"pack", sample, "-o", packed_path,
                                          "--seed", "4242"};
#if defined(_WIN32)
    base_pack.push_back("--no-target-vm");
#endif
    check(context.run(tajimari, base_pack).exit_code == 0,
          "pack base binary for tamper suite");
    std::vector<uint8_t> packed = tajimari::platform::read_file(packed_path);
    auto footer_opt = tajimari::pack::parse_footer(packed);
    check(footer_opt.has_value(), "base binary has valid footer");
    const tajimari::pack::Footer footer = footer_opt.value();
    const size_t footer_base = packed.size() - tajimari::pack::FOOTER_SIZE;

    auto write_variant = [&](const std::string& name,
                             const std::vector<uint8_t>& bytes) {
        std::string path = context.scratch(name + context.exe_suffix());
        tajimari::platform::write_file(path, bytes);
        tajimari::platform::make_executable(path);
        return path;
    };

    // 1. Shell prefix tampering breaks shell-digest key-mask unwrapping.
    {
        std::vector<uint8_t> mutated = packed;
        check(footer.payload_offset > 64, "shell prefix has bytes to mutate");
        mutated[static_cast<size_t>(footer.payload_offset - 1)] ^= 0x01;
        std::string path = write_variant("tamper_shell_prefix", mutated);
        RunResult inspect = context.run(tajimari, {"inspect", path});
        check(inspect.exit_code != 0 && contains(inspect.err, "Tajimari error"),
              "shell prefix tampering breaks key unwrapping in inspect");
    }

    // 2. VM guard blob tampering rejected at launch and inspect.
    if (footer.vm_size > 0) {
        std::vector<uint8_t> mutated = packed;
        mutated[static_cast<size_t>(footer.vm_offset + footer.vm_size / 2)] ^=
            0x3C;
        std::string path = write_variant("tamper_vm_guard", mutated);
        RunResult run = context.run(path, {"10"});
        check(run.exit_code != 0 && contains(run.err, "Tajimari error"),
              "tampered VM guard blob fails launch");
        RunResult inspect = context.run(tajimari, {"inspect", path});
        check(inspect.exit_code != 0 && contains(inspect.err, "Tajimari error"),
              "tampered VM guard blob fails inspect");
    }

    // 3. Target VM blob tampering rejected at launch and inspect.
    if (footer.target_vm_size > 0) {
        std::vector<uint8_t> mutated = packed;
        mutated[static_cast<size_t>(footer.target_vm_offset +
                                    footer.target_vm_size / 2)] ^= 0xA5;
        std::string path = write_variant("tamper_target_vm", mutated);
        RunResult run = context.run(path, {"10"});
        check(run.exit_code != 0 && contains(run.err, "Tajimari error"),
              "tampered target VM blob fails launch");
        RunResult inspect = context.run(tajimari, {"inspect", path});
        check(inspect.exit_code != 0 && contains(inspect.err, "Tajimari error"),
              "tampered target VM blob fails inspect");
    }

    // 4. Footer wrapped key tampering.
    {
        std::vector<uint8_t> mutated = packed;
        mutated[footer_base + 72] ^= 0x80;
        std::string path = write_variant("tamper_footer_key", mutated);
        RunResult run = context.run(path, {"10"});
        check(run.exit_code != 0 && contains(run.err, "Tajimari error"),
              "tampered footer wrapped key fails launch");
        RunResult inspect = context.run(tajimari, {"inspect", path});
        check(inspect.exit_code != 0 && contains(inspect.err, "Tajimari error"),
              "tampered footer wrapped key fails inspect");
    }

    // 5. Footer nonce tampering.
    {
        std::vector<uint8_t> mutated = packed;
        mutated[footer_base + 104] ^= 0x04;
        std::string path = write_variant("tamper_footer_nonce", mutated);
        RunResult run = context.run(path, {"10"});
        check(run.exit_code != 0 && contains(run.err, "Tajimari error"),
              "tampered footer nonce fails launch");
        RunResult inspect = context.run(tajimari, {"inspect", path});
        check(inspect.exit_code != 0 && contains(inspect.err, "Tajimari error"),
              "tampered footer nonce fails inspect");
    }

    // 6. Unknown flag bit set in footer.
    {
        std::vector<uint8_t> mutated = packed;
        mutated[footer_base + 7] |= 0x80;
        std::string path = write_variant("tamper_footer_flags", mutated);
        RunResult run = context.run(path, {"10"});
        check(run.exit_code != 0 && contains(run.err, "unknown flags"),
              "unknown footer flag bit rejected at launch: " + run.err);
        RunResult inspect = context.run(tajimari, {"inspect", path});
        check(inspect.exit_code != 0 && contains(inspect.err, "unknown flags"),
              "unknown footer flag bit rejected by inspect: " + inspect.err);
    }

    // 7. Trailing bytes invalidate footer detection (treated as plain executable).
    {
        std::vector<uint8_t> mutated = packed;
        const char trailer[] = "EXTRA";
        mutated.insert(mutated.end(), trailer, trailer + 5);
        std::string path = write_variant("tamper_trailing_bytes", mutated);
        RunResult inspect = context.run(tajimari, {"inspect", path});
        check(inspect.exit_code == 0 &&
                  !contains(inspect.out, "Tajimari archive footer"),
              "trailing bytes after footer are not recognized as archive");
    }

    // 8. Tampering in --no-vm and --no-compress modes is still rejected.
    for (const std::string& flag :
         std::vector<std::string>{"--no-vm", "--no-compress"}) {
        std::string mode_path =
            context.scratch("tamper_mode_" + flag.substr(2) + context.exe_suffix());
        std::vector<std::string> args = {"pack", sample, "-o", mode_path,
                                         "--seed", "4243", flag};
#if defined(_WIN32)
        args.push_back("--no-target-vm");
#endif
        check(context.run(tajimari, args).exit_code == 0,
              "pack tamper variant " + flag);
        std::vector<uint8_t> bytes = tajimari::platform::read_file(mode_path);
        auto f = tajimari::pack::parse_footer(bytes);
        check(f.has_value(), "variant footer parses");
        bytes[static_cast<size_t>(f->payload_offset + f->payload_size / 2)] ^=
            0x11;
        std::string mutated_path =
            write_variant("tamper_mutated_" + flag.substr(2), bytes);
        RunResult run = context.run(mutated_path, {"10"});
        check(run.exit_code != 0 && contains(run.err, "Tajimari error"),
              "tampered payload rejected in " + flag + " mode");
    }

#if defined(__APPLE__) || defined(__linux__)
    // 9. Verify code scrubbing overwrites user code bytes in default mode
    //    while --no-target-vm preserves them intact.
    {
        std::vector<uint8_t> original = tajimari::platform::read_file(sample);
        tajimari::binary::BinaryInfo info =
            tajimari::binary::parse_binary(original);
        const tajimari::binary::Section* text_section = nullptr;
        for (const auto& section : info.sections) {
            if (section.executable && section.file_size >= 64 &&
                (section.name == ".text" || section.name == "__text")) {
                text_section = &section;
                break;
            }
        }
        check(text_section != nullptr, "sample executable has .text/__text");

        tajimari::pack::Unpacked scrubbed = tajimari::pack::unpack(packed);
        size_t off = static_cast<size_t>(text_section->file_offset);
        size_t len = static_cast<size_t>(text_section->file_size);
        check(off + len <= original.size() && off + len <= scrubbed.payload.size(),
              "text section within unpacked payload bounds");
        bool scrubbed_differs = false;
        for (size_t i = 0; i < len; ++i) {
            if (original[off + i] != scrubbed.payload[off + i]) {
                scrubbed_differs = true;
                break;
            }
        }
        check(scrubbed_differs,
              "default target-VM pack scrubs original user code bytes");

        std::string plain_path =
            context.scratch("no_scrub_check" + context.exe_suffix());
        check(context.run(tajimari, {"pack", sample, "-o", plain_path,
                                     "--seed", "4242", "--no-target-vm"})
                  .exit_code == 0,
              "pack --no-target-vm succeeds");
        tajimari::pack::Unpacked unscrubbed =
            tajimari::pack::unpack(tajimari::platform::read_file(plain_path));
        bool unscrubbed_equal = true;
        for (size_t i = 0; i < len; ++i) {
            if (original[off + i] != unscrubbed.payload[off + i]) {
                unscrubbed_equal = false;
                break;
            }
        }
        check(unscrubbed_equal,
              "--no-target-vm preserves original user code bytes");
    }
#endif
}

void test_combined_protection_modes(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string callback_library = context.callback_library();

    struct TargetRun {
        std::string binary_name;
        std::vector<std::string> args;
        std::string expected_out;
    };

    std::vector<TargetRun> targets = {
        {"tajimari_complex", {}, "result 2600 856462 10 hello-2582:2:100\n"},
        {"tajimari_stress",
         {},
         "stress 40 155 867 0 "
         "w0,w10,w13,w15,w17,w20,w22,w25,w27,w3,w30,w32,w34,w37,w39,"
         "w42,w44,w47,w49,w5,w51,w54,w56,w59,w61,w64,w66,w68,w71,w73,"
         "w76,w78,w8,w81,w83,w85,w88,w90,w93,w95 1.6469\n"},
        {"tajimari_atomic_simd",
         {},
         "atomic_simd 267473272 14690178869636340641 308 739.2500 630.5552 "
         "16970606239824979542 60216\n"},
        {"tajimari_global_order", {}, "init 42\nmain 7\nfini 7\n"},
        {"tajimari_callback_fp",
         {callback_library},
         "465678 77655 75000 50000 3001\n"
#if defined(_WIN32)
         "stack 55 55 55\nwide 3240\nthread 42\ndeferred callback\n"
#else
         "stack 55 55 55\nwide 3240\nthread 42\nsignal 42\n"
         "deferred callback\n"
#endif
        },
    };

    for (size_t i = 0; i < targets.size(); ++i) {
        const TargetRun& item = targets[i];
        std::string out_path = context.scratch(
            "hardened_" + item.binary_name + context.exe_suffix());
        // Exercise --output long option alongside the full hardening flag stack.
        std::vector<std::string> pack_args = {
            "pack",
            context.binary(item.binary_name),
            "--output",
            out_path,
            "--seed",
            std::to_string(700 + i),
            "--anti-debug",
            "--memory-protection",
            "--import-protection",
            "--string-protection",
            "--resource-protection"};
#if defined(_WIN32)
        pack_args.push_back("--no-target-vm");
#endif
        RunResult pack = context.run(tajimari, pack_args);
        if (pack.exit_code != 0) {
            throw Error("hardened pack failed for " + item.binary_name + ": " +
                        pack.err);
        }
        RunResult inspect = context.run(tajimari, {"inspect", out_path});
        check(inspect.exit_code == 0,
              "inspect hardened " + item.binary_name + " exits 0");
        check(contains(inspect.out, "anti-debug") &&
                  contains(inspect.out, "memory-protected") &&
                  contains(inspect.out, "import-protected") &&
                  contains(inspect.out, "string-protected") &&
                  contains(inspect.out, "virtualized-guard"),
              "inspect hardened " + item.binary_name +
                  " lists all enabled hardening flags (got: " + inspect.out +
                  ")");
#if defined(__APPLE__) || defined(__linux__)
        check(contains(inspect.out, "target-virtualization") &&
                  contains(inspect.out, "code-scrubbed"),
              "inspect hardened " + item.binary_name +
                  " enables target-vm and code scrubbing");
        check(!contains(pack.err, "translation unavailable"),
              "hardened " + item.binary_name + " has no translator fallback");
#endif
        RunResult run = context.run(out_path, item.args);
        expect_result(run, 0, item.expected_out, "",
                      "hardened " + item.binary_name);
    }

    // Also test --no-compress combined with hardening flags.
    std::string nocomp_path =
        context.scratch("hardened_nocompress" + context.exe_suffix());
    std::vector<std::string> nocomp_args = {
        "pack", context.binary("tajimari_complex"), "-o", nocomp_path,
        "--seed", "777", "--no-compress", "--memory-protection",
        "--import-protection", "--string-protection"};
#if defined(_WIN32)
    nocomp_args.push_back("--no-target-vm");
#endif
    check(context.run(tajimari, nocomp_args).exit_code == 0,
          "pack hardened --no-compress exits 0");
    RunResult nocomp_inspect = context.run(tajimari, {"inspect", nocomp_path});
    check(nocomp_inspect.exit_code == 0 &&
              !contains(nocomp_inspect.out, "compressed") &&
              contains(nocomp_inspect.out, "memory-protected") &&
              contains(nocomp_inspect.out, "string-protected"),
          "inspect hardened --no-compress flags");
    RunResult nocomp_run = context.run(nocomp_path, {});
    expect_result(nocomp_run, 0, "result 2600 856462 10 hello-2582:2:100\n", "",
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
              "unprotected sdk_full reports INVALID serial state");
        check(contains(native.out, "vfiles count=0 guards=1,1,0,0\n"),
              "unprotected sdk_full reports 0 virtual files and safe guards");
        check(contains(native.out, "activation=10,10,10,10,10,0,10,10,0,10\n"),
              "unprotected sdk_full reports ACTIVATION_NOT_AVAILABLE");
    }

    // 2. Obtain host HWID and generate HMAC + two Ed25519 key pairs.
    RunResult hwid_res = context.run(tajimari, {"license", "hwid"});
    check(hwid_res.exit_code == 0, "license hwid exits 0");
    const std::string host_hwid = trim_newlines(hwid_res.out);
    check(is_hex64(host_hwid), "host HWID is 64 hex chars");

    const std::string hmac_secret =
        "102030405060708090a0b0c0d0e0f001102030405060708090a0b0c0d0e0f001";
    RunResult kg1 = context.run(
        tajimari, {"license", "keygen", "--seed",
                   "1111111111111111111111111111111111111111111111111111111111111111"});
    RunResult kg2 = context.run(
        tajimari, {"license", "keygen", "--seed",
                   "2222222222222222222222222222222222222222222222222222222222222222"});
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
        if (r.exit_code != 0) {
            throw Error("license generate failed: " + r.err);
        }
        return trim_newlines(r.out);
    };

    const std::string wrong_hwid =
        "0000000000000000000000000000000000000000000000000000000000000000";

    std::string hmac_valid = gen_serial(
        {"--secret", hmac_secret, "--user", "Alice", "--email",
         "alice@tajimari.dev", "--expire", "20991231", "--max-build",
         "20991231", "--hwid", host_hwid, "--running-time", "60", "--data",
         "deadbeef00ff"});
    std::string hmac_expired = gen_serial(
        {"--secret", hmac_secret, "--user", "Alice", "--expire", "20200101"});
    std::string hmac_maxbuild = gen_serial(
        {"--secret", hmac_secret, "--user", "Alice", "--max-build", "20200101"});
    std::string hmac_bad_hwid = gen_serial(
        {"--secret", hmac_secret, "--user", "Alice", "--hwid", wrong_hwid});
    std::string hmac_combo = gen_serial(
        {"--secret", hmac_secret, "--user", "Alice", "--expire", "20200101",
         "--max-build", "20200101", "--hwid", wrong_hwid});
    std::string hmac_tampered = hmac_valid;
    hmac_tampered.back() = (hmac_tampered.back() == 'A') ? 'B' : 'A';

    std::string ed1_valid = gen_serial(
        {"--private-key", ed_priv1, "--user", "Bob", "--email",
         "bob@tajimari.dev", "--expire", "20990615", "--max-build", "20990615",
         "--hwid", host_hwid, "--running-time", "120", "--data", "cafe01"});
    std::string ed1_expired = gen_serial(
        {"--private-key", ed_priv1, "--user", "Bob", "--expire", "20200101"});
    std::string ed1_bad_hwid = gen_serial(
        {"--private-key", ed_priv1, "--user", "Bob", "--hwid", wrong_hwid});
    std::string ed1_combo = gen_serial(
        {"--private-key", ed_priv1, "--user", "Bob", "--expire", "20200101",
         "--max-build", "20200101", "--hwid", wrong_hwid});
    std::string ed2_wrong_key = gen_serial(
        {"--private-key", ed_priv2, "--user", "Eve", "--email", "e@x.dev"});
    std::string ed1_tampered = ed1_valid;
    ed1_tampered.back() = (ed1_tampered.back() == 'A') ? 'B' : 'A';

    // 3. Create 3 virtual files: text, binary with NULs/high bytes, and 0-byte empty.
    std::string vf_text_path = context.scratch("vf_alpha.txt");
    const std::string vf_text_data = "hello virtual world\n";
    tajimari::platform::write_file(
        vf_text_path,
        std::vector<uint8_t>(vf_text_data.begin(), vf_text_data.end()));

    std::string vf_bin_path = context.scratch("vf_binary.bin");
    const std::vector<uint8_t> vf_bin_data = {
        0x00, 0x01, 0x7f, 0x80, 0xfe, 0xff, 0x00, 0x42};
    tajimari::platform::write_file(vf_bin_path, vf_bin_data);

    std::string vf_empty_path = context.scratch("vf_empty.dat");
    tajimari::platform::write_file(vf_empty_path, {});

    // 4. Pack HMAC-only, Ed25519-only, and Dual-key + hardened + 3 virtual files.
    auto pack_sdk = [&](const std::string& out_name,
                        const std::vector<std::string>& extra_flags) {
        std::string out_path = context.scratch(out_name + context.exe_suffix());
        std::vector<std::string> args = {"pack", sample, "-o", out_path,
                                         "--seed", "808"};
        args.insert(args.end(), extra_flags.begin(), extra_flags.end());
#if defined(_WIN32)
        args.push_back("--no-target-vm");
#endif
        RunResult r = context.run(tajimari, args);
        if (r.exit_code != 0) {
            throw Error("pack " + out_name + " failed: " + r.err);
        }
#if defined(__APPLE__) || defined(__linux__)
        check(contains(r.out, "target-virtualization") &&
                  !contains(r.err, "translation unavailable"),
              out_name + " translated without fallback");
#endif
        return out_path;
    };

    std::string hmac_bin = pack_sdk("sdk_full_hmac",
                                    {"--license-secret", hmac_secret});
    std::string ed_bin = pack_sdk("sdk_full_ed25519",
                                  {"--license-public-key", ed_pub1});
    std::string dual_bin = pack_sdk(
        "sdk_full_dual",
        {"--license-secret", hmac_secret, "--license-public-key", ed_pub1,
         "--anti-debug", "--memory-protection", "--import-protection",
         "--string-protection",
         "--virtual-file", "alpha.txt=" + vf_text_path,
         "--virtual-file", "nested/binary.bin=" + vf_bin_path,
         "--virtual-file", "empty.dat=" + vf_empty_path});

    // Verify packed binary hides compile-time strings and virtual file contents.
    {
        std::vector<uint8_t> bytes = tajimari::platform::read_file(dual_bin);
        std::string raw(bytes.begin(), bytes.end());
        check(raw.find("tajimari-full-secret-alpha") == std::string::npos &&
                  raw.find("tajimari-full-secret-beta") == std::string::npos &&
                  raw.find("tajimari-wide-omega") == std::string::npos &&
                  raw.find("hello virtual world") == std::string::npos,
              "dual protected binary hides all literals and virtual file data");
    }

#if defined(__APPLE__) || defined(__linux__)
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
              "sdk_full_hmac HWID matches host HWID and truncates properly: " +
                  r.out);
        check(contains(r.out, "bad_data_rc=0,0\n"),
              "sdk_full_hmac rejects invalid GetSerialNumberData args");
        check(contains(r.out,
                       "serial set=0 get=0 ok=1 state=0 exp=2099-12-31 "
                       "maxb=2099-12-31 rt=60 user=Alice email=alice@tajimari.dev "
                       "udata=deadbeef00ff\n"),
              "HMAC valid serial populates all metadata: " + r.out);
        check(contains(r.out, "serial set=8 get=8 ok=1 state=8 exp=2020-01-01 "),
              "HMAC expired serial returns DATE_EXPIRED (8): " + r.out);
        check(contains(r.out,
                       "serial set=64 get=64 ok=1 state=64 exp=0000-00-00 "
                       "maxb=2020-01-01 "),
              "HMAC max-build expired returns MAX_BUILD_EXPIRED (64): " + r.out);
        check(contains(r.out, "serial set=32 get=32 ok=1 state=32 "),
              "HMAC wrong HWID returns BAD_HWID (32): " + r.out);
        check(contains(r.out, "serial set=104 get=104 ok=1 state=104 "),
              "HMAC combined failure returns 8|32|64=104: " + r.out);
        check(contains(r.out, "serial set=2 get=2 ok=1 state=2 "),
              "HMAC tampered / TJE1 serial returns INVALID (2): " + r.out);
        // Count how many state=2 lines appeared (both hmac_tampered and ed1_valid).
        size_t pos = 0;
        int invalid_count = 0;
        while ((pos = r.out.find("serial set=2 get=2 ok=1 state=2 ", pos)) !=
               std::string::npos) {
            ++invalid_count;
            pos += 1;
        }
        check(invalid_count == 2,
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
              "Ed25519 expired serial returns DATE_EXPIRED (8)");
        check(contains(r.out, "serial set=32 get=32 ok=1 state=32 "),
              "Ed25519 bad HWID returns BAD_HWID (32)");
        check(contains(r.out, "serial set=104 get=104 ok=1 state=104 "),
              "Ed25519 combined failure returns 104");
        size_t pos = 0;
        int invalid_count = 0;
        while ((pos = r.out.find("serial set=2 get=2 ok=1 state=2 ", pos)) !=
               std::string::npos) {
            ++invalid_count;
            pos += 1;
        }
        check(invalid_count == 3,
              "Ed25519-only binary rejected tampered TJE1, wrong-keypair TJE1, and TJ1");
    }

    // 7. Dual-key + hardened + 3 virtual files binary: accepts BOTH TJ1 and TJE1
    //    and switches serials dynamically across calls.
    {
        RunResult r = context.run(
            dual_bin, {"NOT-VALID", hmac_valid, ed1_expired, ed1_valid,
                       ed2_wrong_key});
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
        check(contains(r.out,
                       "vfile[1]=nested/binary.bin ok=1 size=8 "
                       "hex=00017f80feff0042\n"),
              "dual binary vfile[1] binary content with NULs matches");
        check(contains(r.out, "vfile[2]=empty.dat ok=1 size=0 hex=\n"),
              "dual binary vfile[2] 0-byte empty file matches");
    }
#else
    // Windows fallback mode still runs and decrypts compile-time strings.
    RunResult win_run = context.run(dual_bin, {hmac_valid});
    check(win_run.exit_code == 0 &&
              contains(win_run.out,
                       "strings=tajimari-full-secret-alpha|"
                       "tajimari-full-secret-beta|tajimari-wide-omega\n"),
          "Windows fallback sdk_full decrypts compile-time literals");
#endif
}

void test_stripped_binary_packing(TestContext& context) {
#if !defined(__APPLE__) && !defined(__linux__)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");
    std::string strip_bin;
    for (const char* candidate :
         {"/usr/bin/strip", "/bin/strip", "/usr/local/bin/strip"}) {
        if (std::filesystem::exists(candidate)) {
            strip_bin = candidate;
            break;
        }
    }
    check(!strip_bin.empty(), "strip utility is available on POSIX host");

    struct StrippedTarget {
        std::string name;
        std::vector<std::string> args;
        std::string expected_out;
    };

    const std::vector<StrippedTarget> targets = {
        {"tajimari_fibonacci", {"10"}, "fib(10) = 55\nfib_iterative(10) = 55\n"},
        {"tajimari_complex", {}, "result 2600 856462 10 hello-2582:2:100\n"},
        {"tajimari_global_order", {}, "init 42\nmain 7\nfini 7\n"},
    };

    for (size_t i = 0; i < targets.size(); ++i) {
        const StrippedTarget& item = targets[i];
        std::string stripped_path =
            context.scratch("stripped_" + item.name + context.exe_suffix());
        tajimari::platform::write_file(
            stripped_path,
            tajimari::platform::read_file(context.binary(item.name)));
        tajimari::platform::make_executable(stripped_path);

        RunResult strip_res = context.run(strip_bin, {stripped_path});
        if (strip_res.exit_code != 0) {
            throw Error("strip failed on " + item.name + ": " + strip_res.err);
        }

        // Verify stripped binary itself runs before packing.
        RunResult native_run = context.run(stripped_path, item.args);
        expect_result(native_run, 0, item.expected_out, "",
                      "stripped native " + item.name);

        std::string packed_path = context.scratch(
            "stripped_packed_" + item.name + context.exe_suffix());
        RunResult pack = context.run(
            tajimari, {"pack", stripped_path, "-o", packed_path, "--seed",
                       std::to_string(900 + i)});
        if (pack.exit_code != 0) {
            throw Error("pack stripped " + item.name + " failed: " + pack.err);
        }
        check(contains(pack.out, "target-virtualization") &&
                  contains(pack.out, "code-scrubbed"),
              "stripped " + item.name +
                  " virtualized and scrubbed (out: " + pack.out +
                  " err: " + pack.err + ")");
        check(!contains(pack.err, "translation unavailable"),
              "stripped " + item.name + " had no translator fallback warning");

        RunResult inspect = context.run(tajimari, {"inspect", packed_path});
        check(inspect.exit_code == 0 &&
                  contains(inspect.out, "target-virtualization") &&
                  contains(inspect.out, "code-scrubbed"),
              "inspect stripped packed " + item.name);

        RunResult protected_run = context.run(packed_path, item.args);
        expect_result(protected_run, 0, item.expected_out, "",
                      "stripped protected " + item.name);
    }
#endif
}

void test_runtime_io_and_env_edge_cases(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string native_io = context.binary("tajimari_runtime_io");

    std::vector<std::string> extra_args = {"", "hello world", "a=b;c'd\"e"};
    for (int i = 0; i < 20; ++i) {
        extra_args.push_back("arg_" + std::to_string(i));
    }

    auto build_args = [&](const std::string& io_file) {
        std::vector<std::string> args;
        args.push_back(io_file);
        args.insert(args.end(), extra_args.begin(), extra_args.end());
        return args;
    };

    const std::vector<std::pair<std::string, std::string>> env = {
        {"TAJIMARI_E2E_ENV", "tajimari-env-42"}};

    std::string native_file = context.scratch("runtime_io_native.bin");
    RunResult native =
        context.run(native_io, build_args(native_file), "", env);
    check(native.exit_code == 0,
          "native runtime_io exits 0 (stderr: " + native.err + ")");
    check(contains(native.out, "env=tajimari-env-42\n"),
          "native runtime_io reads env var");
    check(contains(native.out, "io=36:tajimari:1\n"),
          "native runtime_io file roundtrip succeeds: " + native.out);
    check(contains(native.out, "rec=161:159 expr=176:1 bsearch=2 "),
          "native runtime_io recursion/parser/bsearch match: " + native.out);
    check(contains(native.out,
                   "math=75:11:15:-9876543210:123456789012:-19.50:ok\n"),
          "native runtime_io math and variadics match: " + native.out);
    check(contains(native.out,
                   "extra_argc=23 [0]=<> [1]=<hello world> [2]=<a=b;c'd\"e>"),
          "native runtime_io preserves empty/spaced/special/many args");
    check(native.err == "runtime_io_stderr:ok:23\n",
          "native runtime_io emits expected stderr: " + native.err);
    std::vector<uint8_t> expected_file_bytes =
        tajimari::platform::read_file(native_file);

    // Pack default and hardened variants and compare byte-for-byte with native.
    const std::vector<std::pair<std::string, std::vector<std::string>>> modes = {
        {"default", {}},
        {"hardened",
         {"--anti-debug", "--memory-protection", "--import-protection",
          "--string-protection"}},
    };
    for (size_t i = 0; i < modes.size(); ++i) {
        std::string packed_io = context.scratch(
            "runtime_io_" + modes[i].first + context.exe_suffix());
        std::vector<std::string> pack_args = {
            "pack", native_io, "-o", packed_io, "--seed",
            std::to_string(1000 + i)};
        pack_args.insert(pack_args.end(), modes[i].second.begin(),
                         modes[i].second.end());
#if defined(_WIN32)
        pack_args.push_back("--no-target-vm");
#endif
        RunResult pack = context.run(tajimari, pack_args);
        if (pack.exit_code != 0) {
            throw Error("pack runtime_io (" + modes[i].first + ") failed: " +
                        pack.err);
        }
#if defined(__APPLE__) || defined(__linux__)
        check(contains(pack.out, "target-virtualization") &&
                  !contains(pack.err, "translation unavailable"),
              "runtime_io (" + modes[i].first + ") translated without fallback");
#endif

        std::string io_file =
            context.scratch("runtime_io_out_" + modes[i].first + ".bin");
        RunResult prot = context.run(packed_io, build_args(io_file), "", env);
        expect_result(prot, 0, native.out, native.err,
                      "protected runtime_io (" + modes[i].first + ")");
        std::vector<uint8_t> actual_file_bytes =
            tajimari::platform::read_file(io_file);
        check(actual_file_bytes == expected_file_bytes,
              "protected runtime_io wrote identical binary file bytes");

        // Verify missing-arg error path and unset env path on default variant.
        if (i == 0) {
            RunResult usage = context.run(packed_io, {});
            check(usage.exit_code == 2 &&
                      contains(usage.err, "usage: runtime_io"),
                  "protected runtime_io missing args returns exit 2");
            std::string unset_file =
                context.scratch("runtime_io_unset.bin");
            RunResult unset_run = context.run(packed_io, {unset_file});
            check(unset_run.exit_code == 0 &&
                      contains(unset_run.out, "env=(unset)\n"),
                  "protected runtime_io sees unset env variable");
        }
    }

    // Large multi-buffer stdin (24 KiB printable ASCII for cross-platform
    // text/binary stdin parity and Debug step-budget headroom).
    {
        std::string large_input;
        large_input.resize(24576);
        uint32_t state = 0x12345678U;
        for (size_t i = 0; i < large_input.size(); ++i) {
            state = state * 1664525U + 1013904223U;
            large_input[i] = static_cast<char>(0x20U + ((state >> 24) % 95U));
        }
        uint64_t expected_hash = tajimari::fnv1a64(std::span<const uint8_t>(
            reinterpret_cast<const uint8_t*>(large_input.data()),
            large_input.size()));
        std::string expected_line =
            "fnv1a64=" + tajimari::hex_u64(expected_hash) + "\n";

        std::string packed_checksum =
            context.scratch("checksum_large" + context.exe_suffix());
        std::vector<std::string> pack_args = {
            "pack", context.binary("tajimari_checksum"), "-o", packed_checksum,
            "--seed", "1050"};
#if defined(_WIN32)
        pack_args.push_back("--no-target-vm");
#endif
        check(context.run(tajimari, pack_args).exit_code == 0,
              "pack checksum for large stdin test");
        RunResult large_run = context.run(packed_checksum, {}, large_input);
        expect_result(large_run, 0, expected_line, "",
                      "protected checksum 24 KiB stdin");
    }

    // Edge exit codes (0, 1, 125, 255) on protected tajimari_exit_status.
    {
        std::string packed_exit =
            context.scratch("exit_status_edges" + context.exe_suffix());
        std::vector<std::string> pack_args = {
            "pack", context.binary("tajimari_exit_status"), "-o", packed_exit,
            "--seed", "1051"};
#if defined(_WIN32)
        pack_args.push_back("--no-target-vm");
#endif
        check(context.run(tajimari, pack_args).exit_code == 0,
              "pack exit_status for edge code test");
        for (int code : {0, 1, 125, 255}) {
            std::string arg = std::to_string(code);
            RunResult r = context.run(packed_exit, {arg});
            expect_result(r, code, "returning " + arg + "\n", "",
                          "protected exit_status " + arg);
        }
    }
}

void test_concurrency_and_nested_callbacks(TestContext& context) {
    const std::string tajimari = context.binary("tajimari");
    const std::string native_bin =
        context.binary("tajimari_concurrency_callbacks");
    const std::string callback_lib = context.callback_library();

    const std::string expected_out =
        "nested 95 37.00\n"
        "concurrent 12 1014\n"
        "queue 16300100\n"
        "atexit second\n"
        "atexit first\n";

    RunResult native = context.run(native_bin, {callback_lib});
    expect_result(native, 0, expected_out, "",
                  "native concurrency_callbacks");

    const std::vector<std::pair<std::string, std::vector<std::string>>> modes = {
        {"default", {}},
        {"hardened",
         {"--memory-protection", "--import-protection", "--string-protection"}},
    };
    for (size_t i = 0; i < modes.size(); ++i) {
        std::string packed_bin = context.scratch(
            "concurrency_" + modes[i].first + context.exe_suffix());
        std::vector<std::string> pack_args = {
            "pack", native_bin, "-o", packed_bin, "--seed",
            std::to_string(1100 + i)};
        pack_args.insert(pack_args.end(), modes[i].second.begin(),
                         modes[i].second.end());
#if defined(_WIN32)
        pack_args.push_back("--no-target-vm");
#endif
        RunResult pack = context.run(tajimari, pack_args);
        if (pack.exit_code != 0) {
            throw Error("pack concurrency_callbacks (" + modes[i].first +
                        ") failed: " + pack.err);
        }
#if defined(__APPLE__) || defined(__linux__)
        check(contains(pack.out, "target-virtualization") &&
                  !contains(pack.err, "translation unavailable"),
              "concurrency_callbacks (" + modes[i].first +
                  ") translated without fallback (stderr: " + pack.err + ")");
#endif
        RunResult prot = context.run(packed_bin, {callback_lib});
        expect_result(prot, 0, expected_out, "",
                      "protected concurrency_callbacks (" + modes[i].first + ")");
    }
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
            {"sdk licensing and virtual files",
             test_sdk_licensing_and_virtual_files},
            {"sdk comprehensive licensing and vfiles",
             test_sdk_comprehensive_licensing_and_vfiles},
            {"payload string protection", test_payload_string_protection},
            {"stripped binary packing", test_stripped_binary_packing},
            {"runtime io and env edge cases",
             test_runtime_io_and_env_edge_cases},
            {"concurrency and nested callbacks",
             test_concurrency_and_nested_callbacks},
            {"crafted bundle rejection", test_crafted_bundle_rejection},
        };
        for (const TestCase& test_case : cases) {
            try {
                test_case.function(context);
                std::cout << "[PASS] " << test_case.name << "\n";
            } catch (const std::exception& error) {
                std::cout << "[FAIL] " << test_case.name << ": " << error.what()
                          << "\n";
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

    std::cout << (failures == 0 ? "All e2e tests passed.\n"
                                : "E2E tests failed.\n");
    return failures == 0 ? 0 : 1;
}
