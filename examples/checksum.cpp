#include <cstdint>
#include <iostream>

namespace {

constexpr uint64_t FNV_OFFSET = 0xcbf29ce484222325ULL;
constexpr uint64_t FNV_PRIME = 0x100000001b3ULL;

uint64_t hash_byte(uint64_t hash, uint8_t byte) {
    hash ^= byte;
    hash *= FNV_PRIME;
    return hash;
}

uint64_t hash_text(uint64_t hash, const char* text) {
    if (text == nullptr) {
        return hash;
    }
    while (*text != '\0') {
        hash = hash_byte(hash, static_cast<uint8_t>(*text));
        ++text;
    }
    return hash;
}

void print_hex(uint64_t value) {
    static const char digits[] = "0123456789abcdef";
    char buffer[16];
    for (int i = 15; i >= 0; --i) {
        buffer[i] = digits[value & 0xFULL];
        value >>= 4;
    }
    for (int i = 0; i < 16; ++i) {
        std::cout << buffer[i];
    }
}

}  // namespace

int main(int argc, char** argv) {
    uint64_t hash = FNV_OFFSET;
    if (argc > 1) {
        // Hash arguments joined by single newlines so spaces stay significant.
        for (int i = 1; i < argc; ++i) {
            if (i > 1) {
                hash = hash_byte(hash, '\n');
            }
            hash = hash_text(hash, argv[i]);
        }
    } else {
        // Hash raw bytes from standard input (supports binary input).
        char ch = 0;
        while (std::cin.get(ch)) {
            hash = hash_byte(hash, static_cast<uint8_t>(ch));
        }
    }
    std::cout << "fnv1a64=";
    print_hex(hash);
    std::cout << "\n";
    return 0;
}
