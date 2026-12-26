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

target("tajimari_sample")
    set_kind("binary")
    add_files("examples/sample.cpp")

target("tajimari_fibonacci")
    set_kind("binary")
    add_files("examples/fibonacci.cpp")

target("tajimari_checksum")
    set_kind("binary")
    add_files("examples/checksum.cpp")

target("tajimari_sort")
    set_kind("binary")
    add_files("examples/sort.cpp")

target("tajimari_primes")
    set_kind("binary")
    add_files("examples/primes.cpp")

target("tajimari_exit_status")
    set_kind("binary")
    add_files("examples/exit_status.cpp")

target("tajimari_callback")
    set_kind("binary")
    add_files("examples/callback.cpp")

target("tajimari_callback_native")
    set_kind("shared")
    add_files("examples/callback_native.cpp")

target("tajimari_callback_fp")
    set_kind("binary")
    add_files("examples/callback_fp.cpp")
    if is_os("linux") then
        add_syslinks("dl", "pthread")
    end

target("tajimari_global_order")
    set_kind("binary")
    add_files("examples/global_order.cpp")

target("tajimari_complex")
    set_kind("binary")
    add_files("examples/complex.cpp")

target("tajimari_stress")
    set_kind("binary")
    add_files("examples/stress.cpp")

target("tajimari_atomic_simd")
    set_kind("binary")
    add_files("examples/atomic_simd.cpp")
    if is_os("linux") then
        add_syslinks("pthread")
    end
    if not is_os("windows") and is_arch("x86_64") then
        add_cxxflags("-mcx16", {force = true})
    end

target("tajimari_sdk_sample")
    set_kind("binary")
    add_files("examples/sdk_api.cpp", "sdk/tajimari_sdk.cpp")
    add_includedirs("sdk")
    if is_os("linux") then
        add_syslinks("dl")
    end

target("tajimari_sdk_full")
    set_kind("binary")
    add_files("examples/sdk_full.cpp", "sdk/tajimari_sdk.cpp")
    add_includedirs("sdk")
    if is_os("linux") then
        add_syslinks("dl")
    end

target("tajimari_runtime_io")
    set_kind("binary")
    add_files("examples/runtime_io.cpp")

target("tajimari_concurrency_callbacks")
    set_kind("binary")
    add_files("examples/concurrency_callbacks.cpp")
    if is_os("linux") then
        add_syslinks("dl", "pthread")
    end

target("tajimari_e2e")
    set_kind("binary")
    add_files("tests/e2e.cpp")
    add_deps("tajimari_lib", "tajimari", "tajimari_sample",
             "tajimari_fibonacci", "tajimari_checksum", "tajimari_sort",
             "tajimari_primes", "tajimari_exit_status", "tajimari_callback",
             "tajimari_callback_native", "tajimari_callback_fp",
             "tajimari_global_order", "tajimari_sdk_sample",
             "tajimari_sdk_full", "tajimari_runtime_io",
             "tajimari_concurrency_callbacks",
             "tajimari_complex", "tajimari_stress", "tajimari_atomic_simd")
    add_includedirs("src")
