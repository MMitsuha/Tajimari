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

    RunResult run(const std::string& executable,
                  const std::vector<std::string>& arguments,
                  const std::string& stdin_data = std::string()) {
        size_t serial = serial_++;
        std::string input_path = scratch("stdin_" + std::to_string(serial) + ".bin");
        std::string output_path = scratch("stdout_" + std::to_string(serial) + ".txt");
        std::string error_path = scratch("stderr_" + std::to_string(serial) + ".txt");
        std::vector<uint8_t> input_bytes(stdin_data.begin(), stdin_data.end());
        tajimari::platform::write_file(input_path, input_bytes);

        RunResult result;
#ifdef _WIN32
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
#if defined(__APPLE__)
    const bool expect_target_vm = true;
    const std::vector<std::string> base_flags = {};
#else
    // ELF/PE entry points are CRT startup code rather than a Mach-O-style
    // main(argc, argv); exercise the shell fallback outside Mach-O.
    const bool expect_target_vm = false;
    const std::vector<std::string> base_flags = {"--no-target-vm"};
#endif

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
                native_path, sample_case.args,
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
                protected_path, sample_case.args,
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

#if defined(__APPLE__)
    std::vector<ModeCase> mode_cases = {
        {"no-target-vm",
         {"--no-target-vm"},
         {"virtualized-guard"},
         {"target-virtualization"}},
        {"no-compress",
         {"--no-compress"},
         {"virtualized-guard", "target-virtualization"},
         {"compressed"}},
        {"no-vm",
         {"--no-vm"},
         {"compressed", "target-virtualization"},
         {"virtualized-guard"}},
        {"plain",
         {"--no-vm", "--no-target-vm"},
         {"compressed"},
         {"virtualized-guard", "target-virtualization"}},
        {"anti-debug",
         {"--anti-debug"},
         {"anti-debug", "virtualized-guard", "target-virtualization"},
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
#if !defined(__APPLE__)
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
#if !defined(__APPLE__)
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
#if !defined(__APPLE__)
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
#if !defined(__APPLE__)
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

void test_crafted_bundle_rejection(TestContext& context) {
#if !defined(__APPLE__)
    (void)context;
    return;
#else
    const std::string tajimari = context.binary("tajimari");
    const std::string sample = context.binary("tajimari_fibonacci");
    std::vector<uint8_t> shell = tajimari::platform::read_file(tajimari);
    std::vector<uint8_t> target = tajimari::platform::read_file(sample);
    tajimari::binary::BinaryInfo info = tajimari::binary::parse_binary(target);

    tajimari::vm::Program program;
    // ARM64 requires at least 37 registers for translator scratch space and
    // x86-64 requires at least 20; use one below the bound to ensure the
    // shell rejects the bundle instead of writing out of bounds.
    program.register_count =
        info.architecture == tajimari::binary::Architecture::ARM_64 ? 33 : 17;
    program.entry = 0;
    tajimari::vm::HandlerDescriptor handler;
    handler.encoded_id = 0;
    handler.kind = tajimari::vm::Kind::Nop;
    program.handlers.push_back(handler);
    tajimari::vm::Instruction instruction;
    instruction.kind = tajimari::vm::Kind::Nop;
    instruction.handler_index = 0;
    program.instructions.push_back(instruction);
    auto blob = tajimari::targetvm::serialize_bundle(
        program, {{info.entry_point - info.image_base, 0}});

    tajimari::pack::PackOptions options;
    options.compress = true;
    options.virtualize = true;
    options.seed = 123;
    options.target_vm_blob = blob;
    std::vector<uint8_t> packed =
        tajimari::pack::create_pack(shell, target, options);
    std::string output = context.scratch("crafted_bundle" + context.exe_suffix());
    tajimari::platform::write_file(output, packed);
    tajimari::platform::make_executable(output);
    RunResult result = context.run(output, {"10"});
    check(result.exit_code == 1,
          "crafted small-register bundle exits with error rather than crashing");
    check(contains(result.err, "scratch registers"),
          "crafted small-register bundle reports missing scratch registers");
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
            {"vm tools", test_vm_tools},
            {"pack and run samples", test_pack_and_run_samples},
            {"pack modes and inspect", test_pack_modes_and_inspect},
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
