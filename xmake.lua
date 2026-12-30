add_rules("mode.debug", "mode.release")
add_rules("plugin.compile_commands.autoupdate", {outputdir = ".vscode"})

set_languages("c++20")
set_warnings("all")

if is_os("windows") then
    add_defines("WIN32_LEAN_AND_MEAN", "NOMINMAX", "_CRT_SECURE_NO_WARNINGS")
    add_cxxflags("/utf-8", {tools = {"cl", "clang_cl"}})
end

local runtime_sources = {
    "src/tajimari/archive.cpp",
    "src/tajimari/binary.cpp",
    "src/tajimari/compress.cpp",
    "src/tajimari/ed25519.cpp",
    "src/tajimari/license.cpp",
    "src/tajimari/platform.cpp",
    "src/tajimari/runtime_config.cpp",
    "src/tajimari/shell.cpp",
    "src/tajimari/targetvm_runtime.cpp",
    "src/tajimari/vm.cpp",
}

target("tajimari_lib")
    set_kind("static")
    add_files(table.unpack(runtime_sources))
    add_files(
        "src/tajimari/archive_pack.cpp",
        "src/tajimari/cli.cpp",
        "src/tajimari/injector.cpp",
        "src/tajimari/mutator.cpp",
        "src/tajimari/packager.cpp",
        "src/tajimari/project.cpp",
        "src/tajimari/symbols.cpp",
        "src/tajimari/targetvm.cpp"
    )
    add_includedirs("src", {public = true})
    add_includedirs("sdk", {public = true})

target("tajimari_stub")
    set_kind("binary")
    add_files("src/stub_main.cpp")
    add_files(table.unpack(runtime_sources))
    add_defines("TAJIMARI_STUB_BUILD", "NDEBUG")
    add_includedirs("src", "sdk")
    -- Declarative optimize/symbols/strip prevent mode.debug from adding
    -- -O0/-g/-Zi/-debug or libstdc++ assertion __PRETTY_FUNCTION__ strings
    -- and ensure the stub binary ships with no symbol table or PDB path.
    set_optimize("fastest")
    set_symbols("hidden")
    set_strip("all")
    if is_os("windows") then
        set_runtimes("MD")
        add_cxxflags("/GR-", {force = true})
        add_ldflags("/DEBUG:NONE", "/INCREMENTAL:NO", {force = true})
    else
        add_cxxflags(
            "-fno-rtti",
            "-fvisibility=hidden",
            "-fvisibility-inlines-hidden",
            "-ffunction-sections",
            "-fdata-sections",
            {force = true}
        )
    end
    if is_os("linux") then
        add_cxxflags("-fno-gnu-unique", "-U_GLIBCXX_ASSERTIONS", {force = true})
        add_ldflags("-Wl,--export-dynamic-symbol=rt_svc_dispatch", "-Wl,--gc-sections", {force = true})
    end

target("tajimari")
    set_kind("binary")
    add_files("src/main.cpp")
    add_deps("tajimari_lib", "tajimari_stub")
    add_includedirs("src")
    if is_os("linux") then
        add_ldflags("-rdynamic", {force = true})
    end

target("tajimari_tests")
    set_kind("binary")
    add_files("tests/main.cpp")
    add_deps("tajimari_lib")
    add_includedirs("src")
    if is_os("linux") then
        add_syslinks("pthread")
    end

local example_targets = {
    {name = "tajimari_sample",                src = "examples/sample.cpp"},
    {name = "tajimari_fibonacci",             src = "examples/fibonacci.cpp"},
    {name = "tajimari_checksum",              src = "examples/checksum.cpp"},
    {name = "tajimari_sort",                  src = "examples/sort.cpp"},
    {name = "tajimari_primes",                src = "examples/primes.cpp"},
    {name = "tajimari_exit_status",           src = "examples/exit_status.cpp"},
    {name = "tajimari_callback",              src = "examples/callback.cpp"},
    {name = "tajimari_callback_native",       src = "examples/callback_native.cpp", kind = "shared"},
    {name = "tajimari_callback_fp",           src = "examples/callback_fp.cpp",     linux_links = {"dl", "pthread"}},
    {name = "tajimari_global_order",          src = "examples/global_order.cpp"},
    {name = "tajimari_complex",               src = "examples/complex.cpp"},
    {name = "tajimari_stress",                src = "examples/stress.cpp"},
    {name = "tajimari_atomic_simd",           src = "examples/atomic_simd.cpp",     linux_links = {"pthread"}, cx16 = true},
    {name = "tajimari_sdk_sample",            src = "examples/sdk_api.cpp",         sdk = true, linux_links = {"dl"}},
    {name = "tajimari_sdk_full",              src = "examples/sdk_full.cpp",        sdk = true, linux_links = {"dl"}},
    {name = "tajimari_lock_to_key",           src = "examples/lock_to_key.cpp",     sdk = true, linux_links = {"dl"}, rdynamic = true},
    {name = "tajimari_runtime_io",            src = "examples/runtime_io.cpp"},
    {name = "tajimari_concurrency_callbacks", src = "examples/concurrency_callbacks.cpp", linux_links = {"dl", "pthread"}},
}

local e2e_deps = {"tajimari_lib", "tajimari", "tajimari_stub"}

for _, spec in ipairs(example_targets) do
    table.insert(e2e_deps, spec.name)
    target(spec.name)
        set_kind(spec.kind or "binary")
        add_files(spec.src)
        if spec.sdk then
            add_files("sdk/tajimari_sdk.cpp")
            add_includedirs("sdk")
        end
        if spec.linux_links and is_os("linux") then
            add_syslinks(table.unpack(spec.linux_links))
        end
        if spec.rdynamic and is_os("linux") then
            add_ldflags("-rdynamic", {force = true})
        end
        if spec.cx16 and not is_os("windows") and is_arch("x86_64") then
            add_cxxflags("-mcx16", {force = true})
        end
    target_end()
end

if is_os("windows") then
    table.insert(e2e_deps, "tajimari_win_features")
    table.insert(e2e_deps, "tajimari_win_exceptions")
    table.insert(e2e_deps, "tajimari_win_eh_dll")

    target("tajimari_win_features")
        set_kind("binary")
        add_files("examples/win_native_features.cpp", "examples/win_features.rc")
        -- Always emit a real MSVC .pdb and .map (in both debug and release)
        -- so Windows E2E tests exercise MSF 7.0 PDB & MSVC /MAP symbol loading.
        set_symbols("debug")
        add_syslinks("version", "delayimp")
        add_ldflags("/DELAYLOAD:version.dll", {force = true})
        on_config(function (target)
            local mapfile = path.join(target:targetdir(), target:basename() .. ".map")
            target:add("ldflags", "/MAP:" .. mapfile, {force = true})
        end)
    target_end()

    target("tajimari_win_eh_dll")
        set_kind("shared")
        add_files("examples/win_exceptions_dll.cpp")
    target_end()

    target("tajimari_win_exceptions")
        set_kind("binary")
        add_files("examples/win_exceptions.cpp")
        add_deps("tajimari_win_eh_dll")
    target_end()
end

target("tajimari_e2e")
    set_kind("binary")
    add_files("tests/e2e.cpp")
    add_deps(table.unpack(e2e_deps))
    add_includedirs("src")

option("gui")
    set_default(false)
    set_showmenu(true)
    set_description("Build the Qt 6 GUI workbench (tajimari_gui)")
option_end()

if has_config("gui") then
    target("tajimari_gui")
        add_rules("qt.widgetapp")
        add_files("src/gui/*.cpp")
        add_files(
            "src/gui/archive_map_widget.hpp",
            "src/gui/inspect_page.hpp",
            "src/gui/license_page.hpp",
            "src/gui/main_window.hpp",
            "src/gui/pack_page.hpp",
            "src/gui/vm_page.hpp",
            "src/gui/vmasm_highlighter.hpp"
        )
        add_headerfiles("src/gui/theme.hpp")
        add_deps("tajimari_lib", "tajimari", "tajimari_stub")
        add_includedirs("src")
        if is_os("linux") then
            add_syslinks("pthread")
        end
    target_end()
end
