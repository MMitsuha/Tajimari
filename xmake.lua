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
    add_files("tests/*.cpp")
    add_deps("tajimari_lib")
    add_includedirs("src")

target("tajimari_sample")
    set_kind("binary")
    add_files("examples/sample.cpp")
