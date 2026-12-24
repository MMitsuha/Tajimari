#include <iostream>

namespace {

int parse_int(const char* text, bool& ok) {
    ok = false;
    if (text == nullptr || *text == '\0') {
        return 0;
    }
    int sign = 1;
    const char* cursor = text;
    if (*cursor == '-') {
        sign = -1;
        ++cursor;
    } else if (*cursor == '+') {
        ++cursor;
    }
    if (*cursor < '0' || *cursor > '9') {
        return 0;
    }
    int value = 0;
    while (*cursor >= '0' && *cursor <= '9') {
        value = value * 10 + (*cursor - '0');
        ++cursor;
    }
    if (*cursor != '\0') {
        return 0;
    }
    ok = true;
    return sign * value;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc != 2) {
        std::cerr << "usage: exit_status <code>\n";
        return 64;
    }
    bool ok = false;
    int code = parse_int(argv[1], ok);
    if (!ok) {
        std::cerr << "exit_status: invalid code: " << argv[1] << "\n";
        return 64;
    }
    std::cout << "returning " << code << "\n";
    return code;
}
