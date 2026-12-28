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
        const std::string fallback = (argc > 0 && argv[0]) ? argv[0] : "";
        const std::string self_path = tajimari::platform::executable_path(fallback);
        const std::vector<uint8_t> self_image = tajimari::platform::read_file(self_path);

        std::vector<std::string> arguments;
        arguments.reserve(argc > 0 ? static_cast<size_t>(argc) : 0);
        for (int i = 0; i < argc; ++i) {
            arguments.emplace_back(argv[i] ? argv[i] : "");
        }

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
