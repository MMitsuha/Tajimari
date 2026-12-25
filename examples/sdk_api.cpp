#include <cstdio>
#include <cstring>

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

}  // namespace

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    std::fflush(stdout);
    VMProtectBegin("sdk-main");
    VMProtectBeginVirtualization("sdk-main");
    VMProtectBeginMutation("sdk-main");
    VMProtectBeginUltra("sdk-main");
    VMProtectBeginVirtualizationLockByKey("sdk-main");
    VMProtectBeginUltraLockByKey("sdk-main");

    const char* secret = VMProtectDecryptStringA("tajimari-sdk-secret");
    const TAJIMARI_SDK_WCHAR* wide_secret =
        VMProtectDecryptStringW(u"wide-secret");
    std::printf("protected %d\n", VMProtectIsProtected());
    std::printf("secret %s\n", secret != nullptr ? secret : "(null)");
    std::printf("wide ");
    print_wide_ascii(wide_secret);
    std::printf("\n");
    VMProtectFreeString(const_cast<char*>(secret));
    VMProtectFreeString(const_cast<TAJIMARI_SDK_WCHAR*>(wide_secret));

    char hwid[256] = {0};
    int hwid_length = VMProtectGetCurrentHWID(hwid, sizeof(hwid));
    std::printf("hwid %d %d\n", hwid_length > 1 ? 1 : 0,
                hwid[0] != 0 ? 1 : 0);

    int serial_state = argc > 1 ? VMProtectSetSerialNumber(argv[1])
                                : VMProtectGetSerialNumberState();
    VMProtectSerialNumberData data;
    std::memset(&data, 0, sizeof(data));
    int data_ok =
        VMProtectGetSerialNumberData(&data, static_cast<int>(sizeof(data)));
    std::printf("serial %d %d\n", serial_state, data_ok);
    if (data_ok && data.nState == SERIAL_STATE_SUCCESS) {
        std::printf("user ");
        print_wide_ascii(data.wUserName);
        std::printf(" ");
        print_wide_ascii(data.wEMail);
        std::printf("\n");
        std::printf("data ");
        for (unsigned int i = 0; i < data.nUserDataLength; ++i) {
            std::printf("%02x", data.bUserData[i]);
        }
        std::printf("\n");
    }

    int file_count = TajimariGetVirtualFileCount();
    std::printf("vfiles %d\n", file_count);
    for (int i = 0; i < file_count; ++i) {
        const char* name = TajimariGetVirtualFileName(i);
        const void* content = nullptr;
        size_t size = 0;
        if (name != nullptr &&
            TajimariGetVirtualFile(name, &content, &size)) {
            std::printf("vfile %s %zu ", name, size);
            const unsigned char* bytes =
                static_cast<const unsigned char*>(content);
            for (size_t j = 0; j < size; ++j) {
                std::printf("%02x", bytes[j]);
            }
            std::printf("\n");
        }
    }

    int offline_ok = 0;
    char activation_code[256] = {0};
    if (argc > 1 &&
        VMProtectGetOfflineActivationString(argv[1], activation_code,
                                             sizeof(activation_code)) ==
            ACTIVATION_OK) {
        int rc = VMProtectActivateLicense(
            activation_code, nullptr, 0);
        offline_ok = rc == ACTIVATION_SMALL_BUFFER ? 1 : 0;
    }
    std::printf("offline %d\n", offline_ok);

    VMProtectIsDebuggerPresent(0);
    VMProtectIsVirtualMachinePresent();
    VMProtectIsValidImageCRC();
    VMProtectEnd();
    return 0;
}
