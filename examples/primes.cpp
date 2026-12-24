#include <iostream>

namespace {

constexpr int MAX_LIMIT = 10000;

int parse_int(const char* text, int fallback) {
    if (text == nullptr || *text == '\0') {
        return fallback;
    }
    int value = 0;
    bool any_digit = false;
    while (*text >= '0' && *text <= '9') {
        value = value * 10 + (*text - '0');
        any_digit = true;
        ++text;
    }
    return any_digit ? value : fallback;
}

int count_primes(int limit) {
    static unsigned char composite[MAX_LIMIT + 1];
    for (int i = 0; i <= MAX_LIMIT; ++i) {
        composite[i] = 0;
    }
    if (limit < 2) {
        return 0;
    }
    if (limit > MAX_LIMIT) {
        limit = MAX_LIMIT;
    }

    int count = 0;
    for (int i = 2; i <= limit; ++i) {
        if (composite[i] != 0) {
            continue;
        }
        ++count;
        if (i * i <= limit) {
            for (int multiple = i * i; multiple <= limit; multiple += i) {
                composite[multiple] = 1;
            }
        }
    }
    return count;
}

}  // namespace

int main(int argc, char** argv) {
    int limit = argc > 1 ? parse_int(argv[1], 100) : 100;
    if (limit < 0) {
        limit = 0;
    }
    int count = count_primes(limit);
    std::cout << "primes<=" << limit << ": " << count << "\n";
    return 0;
}
