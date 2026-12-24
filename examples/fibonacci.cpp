#include <iostream>

namespace {

int parse_int(const char* text, int fallback) {
    if (text == nullptr || *text == '\0') {
        return fallback;
    }
    int sign = 1;
    const char* cursor = text;
    if (*cursor == '-') {
        sign = -1;
        ++cursor;
    } else if (*cursor == '+') {
        ++cursor;
    }
    int value = 0;
    bool any_digit = false;
    while (*cursor >= '0' && *cursor <= '9') {
        value = value * 10 + (*cursor - '0');
        any_digit = true;
        ++cursor;
    }
    return any_digit ? sign * value : fallback;
}

// Recursive user function: calls itself through the virtualized function
// entry map, exercising nested VM invocations through the native-call bridge.
int fib(int n) {
    if (n <= 1) {
        return n;
    }
    return fib(n - 1) + fib(n - 2);
}

int fib_iterative(int n) {
    int previous = 0;
    int current = 1;
    for (int i = 0; i < n; ++i) {
        int next = previous + current;
        previous = current;
        current = next;
    }
    return previous;
}

}  // namespace

int main(int argc, char** argv) {
    int n = argc > 1 ? parse_int(argv[1], 10) : 10;
    if (n < 0) {
        std::cerr << "fibonacci: n must be non-negative\n";
        return 2;
    }
    if (n > 30) {
        n = 30;
    }
    int recursive = fib(n);
    int iterative = fib_iterative(n);
    std::cout << "fib(" << n << ") = " << recursive << "\n";
    std::cout << "fib_iterative(" << n << ") = " << iterative << "\n";
    return recursive == iterative ? 0 : 1;
}
