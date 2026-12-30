#include <exception>
#include <iostream>
#include <string>
#include <vector>

#include "tajimari/platform.hpp"
#include "tajimari/shell.hpp"

int main(int argc, char** argv) {
    try {
        const std::vector<std::string> arguments =
            tajimari::platform::command_line_arguments(argc, argv);
        const std::string fallback =
            arguments.empty() ? std::string{} : arguments[0];
        const std::string self_path = tajimari::platform::executable_path(fallback);
        const std::vector<uint8_t> self_image = tajimari::platform::read_file(self_path);

        return tajimari::shell::execute_packed(self_image, arguments);
    } catch (const std::exception&) {
        std::cerr << "runtime error\n";
        return 1;
    } catch (...) {
        std::cerr << "runtime error\n";
        return 1;
    }
}
