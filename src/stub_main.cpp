#include <exception>
#include <iostream>
#include <string>
#include <vector>

#include "tajimari/platform.hpp"
#include "tajimari/shell.hpp"

int main(int argc, char** argv) {
    try {
        const std::string fallback = (argc > 0 && argv[0]) ? argv[0] : "";
        const std::string self_path = tajimari::platform::executable_path(fallback);
        const std::vector<uint8_t> self_image = tajimari::platform::read_file(self_path);

        std::vector<std::string> arguments;
        arguments.reserve(argc > 0 ? static_cast<size_t>(argc) : 0);
        for (int i = 0; i < argc; ++i) {
            arguments.emplace_back(argv[i] ? argv[i] : "");
        }

        return tajimari::shell::execute_packed(self_image, arguments);
    } catch (const std::exception&) {
        std::cerr << "runtime error\n";
        return 1;
    } catch (...) {
        std::cerr << "runtime error\n";
        return 1;
    }
}
