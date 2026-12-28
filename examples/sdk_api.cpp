#include <cstdio>

#include "tajimari_sdk.h"

namespace {

void print_wide_ascii(const TAJIMARI_SDK_WCHAR* text) {
    if (text == nullptr) {
        std::printf("(null)");
        return;
    }
    for (size_t i = 0; i < 256 && text[i] != 0; ++i) {
        unsigned int value = static_cast<unsigned int>(text[i]);
        std::putchar(value < 128 ? static_cast<int>(value) : '?');
    }
}

void print_hex(const unsigned char* bytes, size_t size) {
    for (size_t i = 0; i < size; ++i) {
        std::printf("%02x", bytes[i]);
    }
}

}  // namespace

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::fflush(stdout);
    TajimariBegin("sdk-main");
    TajimariBeginVirtualization("sdk-main");
    TajimariBeginMutation("sdk-main");
    TajimariBeginUltra("sdk-main");
    TajimariBeginVirtualizationLockByKey("sdk-main");
    TajimariBeginUltraLockByKey("sdk-main");

    const char* secret = TajimariDecryptStringA("tajimari-sdk-secret");
    const TAJIMARI_SDK_WCHAR* wide_secret =
        TajimariDecryptStringW(u"wide-secret");
    std::printf("protected %d\n", TajimariIsProtected());
    std::printf("secret %s\n", secret != nullptr ? secret : "(null)");
    std::printf("wide ");
    print_wide_ascii(wide_secret);
    std::printf("\n");
    TajimariFreeString(const_cast<char*>(secret));
    TajimariFreeString(const_cast<TAJIMARI_SDK_WCHAR*>(wide_secret));

    char hwid[256] = {};
    int hwid_length = TajimariGetCurrentHWID(hwid, sizeof(hwid));
    std::printf("hwid %d %d\n", hwid_length > 1 ? 1 : 0, hwid[0] != 0 ? 1 : 0);

    int serial_state = argc > 1 ? TajimariSetSerialNumber(argv[1])
                                : TajimariGetSerialNumberState();
    TajimariSerialNumberData data{};
    int data_ok =
        TajimariGetSerialNumberData(&data, static_cast<int>(sizeof(data)));
    std::printf("serial %d %d\n", serial_state, data_ok);
    if (data_ok && data.state == TAJIMARI_SERIAL_OK) {
        std::printf("user ");
        print_wide_ascii(data.user_name);
        std::printf(" ");
        print_wide_ascii(data.email);
        std::printf("\ndata ");
        print_hex(data.user_data, data.user_data_length);
        std::printf("\n");
    }

    int file_count = TajimariGetVirtualFileCount();
    std::printf("vfiles %d\n", file_count);
    for (int i = 0; i < file_count; ++i) {
        const char* name = TajimariGetVirtualFileName(i);
        const void* content = nullptr;
        size_t size = 0;
        if (name != nullptr && TajimariGetVirtualFile(name, &content, &size)) {
            std::printf("vfile %s %zu ", name, size);
            print_hex(static_cast<const unsigned char*>(content), size);
            std::printf("\n");
        }
    }

    int offline_ok = 0;
    char activation_code[256] = {};
    if (argc > 1 &&
        TajimariGetOfflineActivationString(argv[1], activation_code,
                                           sizeof(activation_code)) ==
            TAJIMARI_ACTIVATION_OK) {
        int rc = TajimariActivateLicense(activation_code, nullptr, 0);
        offline_ok = rc == TAJIMARI_ACTIVATION_SMALL_BUFFER ? 1 : 0;
    }
    std::printf("offline %d\n", offline_ok);

    TajimariIsDebuggerPresent(0);
    TajimariIsVirtualMachinePresent();
    TajimariIsValidImageCRC();
    TajimariEnd();
    return 0;
}
