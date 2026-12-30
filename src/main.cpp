#include <iostream>
#include <string>
#include <vector>

#include "tajimari/archive.hpp"
#include "tajimari/base.hpp"
#include "tajimari/cli.hpp"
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

        // A protected file is the Tajimari executable image itself followed by
        // an archive footer. When launched, it acts as the shell.
        if (tajimari::pack::parse_footer(self_image).has_value()) {
            return tajimari::shell::execute_packed(self_image, arguments);
        }

        return tajimari::cli::run(arguments, self_image, self_path);
    } catch (const tajimari::Error& error) {
        std::cerr << "Tajimari error: " << error.what() << "\n";
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "Tajimari unexpected error: " << error.what() << "\n";
        return 1;
    }
}
