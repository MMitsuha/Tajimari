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

target("tajimari")
    set_kind("binary")
    add_files("src/main.cpp")
    add_deps("tajimari_lib")
    add_includedirs("src")

target("tajimari_tests")
    set_kind("binary")
    add_files("tests/main.cpp")
    add_deps("tajimari_lib")
    add_includedirs("src")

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

target("tajimari_e2e")
    set_kind("binary")
    add_files("tests/e2e.cpp")
    add_deps("tajimari_lib", "tajimari", "tajimari_sample",
             "tajimari_fibonacci", "tajimari_checksum", "tajimari_sort",
             "tajimari_primes", "tajimari_exit_status")
    add_includedirs("src")
