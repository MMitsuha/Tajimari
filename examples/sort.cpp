#include <iostream>

namespace {

constexpr int MAX_VALUES = 64;

bool parse_int(const char* text, int& output) {
    if (text == nullptr || *text == '\0') {
        return false;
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
        return false;
    }
    int value = 0;
    while (*cursor >= '0' && *cursor <= '9') {
        value = value * 10 + (*cursor - '0');
        ++cursor;
    }
    if (*cursor != '\0') {
        return false;
    }
    output = sign * value;
    return true;
}

void insertion_sort(int* values, int count) {
    for (int i = 1; i < count; ++i) {
        int key = values[i];
        int j = i - 1;
        while (j >= 0 && values[j] > key) {
            values[j + 1] = values[j];
            --j;
        }
        values[j + 1] = key;
    }
}

}  // namespace

int main(int argc, char** argv) {
    int values[MAX_VALUES];
    int count = 0;
    for (int i = 1; i < argc; ++i) {
        int value = 0;
        if (!parse_int(argv[i], value)) {
            std::cerr << "sort: invalid integer: " << argv[i] << "\n";
            return 2;
        }
        if (count >= MAX_VALUES) {
            std::cerr << "sort: too many values (max " << MAX_VALUES << ")\n";
            return 2;
        }
        values[count] = value;
        ++count;
    }

    insertion_sort(values, count);

    for (int i = 0; i < count; ++i) {
        if (i > 0) {
            std::cout << ",";
        }
        std::cout << values[i];
    }
    std::cout << "\n";
    return 0;
}
