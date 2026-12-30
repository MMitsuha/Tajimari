#include <cstdint>
#include <cstdio>
#include <cstring>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#include "tajimari_sdk.h"

#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline) __declspec(dllexport)
#else
#define NOINLINE __attribute__((noinline, visibility("default")))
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
        } else {
            // Linux enforces ETXTBSY for in-place writes to a running binary;
            // simulate on-disk replacement via read -> unlink -> rewrite.
            std::FILE* in = std::fopen(argv[3], "rb");
            if (in != nullptr) {
                if (std::fseek(in, 0, SEEK_END) == 0) {
                    long sz = std::ftell(in);
                    if (sz > 64 && std::fseek(in, 0, SEEK_SET) == 0) {
                        auto* buf = new unsigned char[static_cast<size_t>(sz)];
                        size_t got = std::fread(buf, 1, static_cast<size_t>(sz), in);
                        std::fclose(in);
                        in = nullptr;
                        if (got == static_cast<size_t>(sz)) {
                            buf[got / 2] ^= 0xFFU;
#ifdef _WIN32
                            // Windows disallows overwriting or deleting a running
                            // executable, but allows renaming it aside and writing
                            // a tampered replacement at the original path.
                            const size_t path_len = std::strlen(argv[3]);
                            auto* backup = new char[path_len + 6];
                            std::memcpy(backup, argv[3], path_len);
                            std::memcpy(backup + path_len, ".orig", 6);
                            MoveFileExA(argv[3], backup,
                                        MOVEFILE_REPLACE_EXISTING);
                            delete[] backup;
#else
                            std::remove(argv[3]);
#endif
                            std::FILE* out = std::fopen(argv[3], "wb");
                            if (out != nullptr) {
                                std::fwrite(buf, 1, got, out);
                                std::fflush(out);
                                std::fclose(out);
                            }
                        }
                        delete[] buf;
                    }
                }
                if (in != nullptr) std::fclose(in);
            }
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
