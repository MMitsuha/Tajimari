#include <cstdint>
#include <cstdio>
#include <cstring>

#include "tajimari_sdk.h"

#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif

extern "C" NOINLINE uint64_t locked_secret_compute(uint64_t seed, int rounds) {
    uint64_t acc = seed ^ 0x5A3C96E1ULL;
    for (int i = 0; i < rounds; ++i) {
        acc = (acc * 1103515245ULL + 12345ULL) ^ (static_cast<uint64_t>(i) * 0x9E3779B9ULL);
        acc = (acc << 7) | (acc >> 57);
    }
    return acc & 0xFFFFFFFFULL;
}

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);

    int crc_before = TajimariIsValidImageCRC();
    std::printf("crc_before=%d\n", crc_before);

    if (argc > 2 && std::strcmp(argv[2], "--tamper-file") == 0 && argc > 3) {
        std::FILE* f = std::fopen(argv[3], "r+b");
        if (f != nullptr) {
            if (std::fseek(f, 0, SEEK_END) == 0) {
                long sz = std::ftell(f);
                if (sz > 64 && std::fseek(f, sz / 2, SEEK_SET) == 0) {
                    int b = std::fgetc(f);
                    if (b != EOF) {
                        std::fseek(f, sz / 2, SEEK_SET);
                        std::fputc(b ^ 0xFF, f);
                        std::fflush(f);
                    }
                }
            }
            std::fclose(f);
        }
        int crc_after = TajimariIsValidImageCRC();
        std::printf("crc_after=%d\n", crc_after);
        return 0;
    }

    int state = TAJIMARI_SERIAL_INVALID;
    if (argc > 1 && std::strcmp(argv[1], "--no-serial") != 0) {
        state = TajimariSetSerialNumber(argv[1]);
    }
    std::printf("serial_state=%d\n", state);

    if (argc > 1 && std::strcmp(argv[1], "--no-serial") == 0) {
        // Deliberately call locked function without a valid serial to verify hard block.
        uint64_t v = locked_secret_compute(42, 8);
        std::printf("unexpected=%llu\n", static_cast<unsigned long long>(v));
        return 0;
    }

    if (state != TAJIMARI_SERIAL_OK) {
        return 2;
    }

    uint64_t result = locked_secret_compute(42, 8);
    std::printf("secret_result=%llu\n", static_cast<unsigned long long>(result));
    return 0;
}
