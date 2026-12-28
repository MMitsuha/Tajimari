add_rules("mode.debug", "mode.release")

set_languages("c++20")
set_warnings("all")

if is_os("windows") then
    add_defines("WIN32_LEAN_AND_MEAN", "NOMINMAX")
end

target("tajimari_lib")
    set_kind("static")
    add_files("src/tajimari/*.cpp")
    add_includedirs("src", {public = true})
    add_includedirs("sdk", {public = true})

target("tajimari")
    set_kind("binary")
    add_files("src/main.cpp")
    add_deps("tajimari_lib")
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
    {name = "tajimari_runtime_io",            src = "examples/runtime_io.cpp"},
    {name = "tajimari_concurrency_callbacks", src = "examples/concurrency_callbacks.cpp", linux_links = {"dl", "pthread"}},
}

local e2e_deps = {"tajimari_lib", "tajimari"}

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
        if spec.cx16 and not is_os("windows") and is_arch("x86_64") then
            add_cxxflags("-mcx16", {force = true})
        end
    target_end()
end

target("tajimari_e2e")
    set_kind("binary")
    add_files("tests/e2e.cpp")
    add_deps(table.unpack(e2e_deps))
    add_includedirs("src")
