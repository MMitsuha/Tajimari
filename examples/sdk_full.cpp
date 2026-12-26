#include <cstdint>
#include <cstdio>
#include <cstring>

#include "tajimari_sdk.h"

namespace {

void print_wide_escaped(const TAJIMARI_SDK_WCHAR* text) {
    if (text == nullptr) {
        std::printf("(null)");
        return;
    }
    for (size_t i = 0; i < 256 && text[i] != 0; ++i) {
        unsigned int value = static_cast<unsigned int>(text[i]);
        if (value >= 0x20 && value <= 0x7E) {
            std::putchar(static_cast<int>(value));
        } else {
            std::printf("\\u%04x", value & 0xFFFFU);
        }
    }
}

void print_hex(const unsigned char* bytes, size_t size) {
    for (size_t i = 0; i < size; ++i) {
        std::printf("%02x", bytes[i]);
    }
}

void inspect_serial(const char* serial) {
    int set_state = serial != nullptr ? VMProtectSetSerialNumber(serial)
                                      : VMProtectGetSerialNumberState();
    int get_state = VMProtectGetSerialNumberState();

    VMProtectSerialNumberData data;
    std::memset(&data, 0, sizeof(data));
    int data_ok =
        VMProtectGetSerialNumberData(&data, static_cast<int>(sizeof(data)));

    std::printf("serial set=%d get=%d ok=%d state=%d exp=%04u-%02u-%02u "
                "maxb=%04u-%02u-%02u rt=%d user=",
                set_state, get_state, data_ok, data.nState,
                static_cast<unsigned>(data.dtExpire.wYear),
                static_cast<unsigned>(data.dtExpire.bMonth),
                static_cast<unsigned>(data.dtExpire.bDay),
                static_cast<unsigned>(data.dtMaxBuild.wYear),
                static_cast<unsigned>(data.dtMaxBuild.bMonth),
                static_cast<unsigned>(data.dtMaxBuild.bDay),
                data.bRunningTime);
    print_wide_escaped(data.wUserName);
    std::printf(" email=");
    print_wide_escaped(data.wEMail);
    std::printf(" udata=");
    print_hex(data.bUserData, data.nUserDataLength);
    std::printf("\n");
}

}  // namespace

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    VMProtectBeginVirtualization("sdk-full");

    std::printf("protected=%d crc=%d dbg=%d/%d vm=%d\n",
                VMProtectIsProtected(), VMProtectIsValidImageCRC(),
                VMProtectIsDebuggerPresent(0), VMProtectIsDebuggerPresent(1),
                VMProtectIsVirtualMachinePresent());

    // Compile-time encrypted narrow & wide strings + free edge cases.
    const char* s1 = VMProtectDecryptStringA("tajimari-full-secret-alpha");
    const char* s2 = VMProtectDecryptStringA("tajimari-full-secret-beta");
    const TAJIMARI_SDK_WCHAR* w1 = VMProtectDecryptStringW(u"tajimari-wide-omega");
    std::printf("strings=%s|%s|", s1 != nullptr ? s1 : "(null)",
                s2 != nullptr ? s2 : "(null)");
    print_wide_escaped(w1);
    std::printf("\n");
    int free_null = VMProtectFreeString(nullptr);
    int free_s1_first = VMProtectFreeString(const_cast<char*>(s1));
    int free_s1_second = VMProtectFreeString(const_cast<char*>(s1));
    int free_s2 = VMProtectFreeString(const_cast<char*>(s2));
    int free_w1 = VMProtectFreeString(const_cast<TAJIMARI_SDK_WCHAR*>(w1));
    char stack_dummy[4] = {1, 2, 3, 4};
    int free_unknown = VMProtectFreeString(stack_dummy);
    std::printf("free=%d,%d,%d,%d,%d,%d\n", free_null, free_s1_first,
                free_s1_second, free_s2, free_w1, free_unknown);

    // HWID query: size query, truncated buffer, and full buffer.
    int hwid_needed = VMProtectGetCurrentHWID(nullptr, 0);
    char hwid_small[5] = {'x', 'x', 'x', 'x', 'x'};
    int hwid_small_rc = VMProtectGetCurrentHWID(hwid_small, sizeof(hwid_small));
    char hwid_full[256] = {};
    int hwid_full_rc = VMProtectGetCurrentHWID(hwid_full, sizeof(hwid_full));
    std::printf("hwid needed=%d small=%d:%s full=%d:%s\n", hwid_needed,
                hwid_small_rc, hwid_small, hwid_full_rc, hwid_full);

    // Invalid GetSerialNumberData calls must return 0.
    VMProtectSerialNumberData bad_data;
    int bad_null =
        VMProtectGetSerialNumberData(nullptr, static_cast<int>(sizeof(bad_data)));
    int bad_size = VMProtectGetSerialNumberData(&bad_data, 1);
    std::printf("bad_data_rc=%d,%d\n", bad_null, bad_size);

    // Exercise 0, 1, or multiple serials sequentially (runtime serial switching).
    if (argc <= 1) {
        inspect_serial(nullptr);
    } else {
        for (int i = 1; i < argc; ++i) {
            inspect_serial(argv[i]);
        }
    }

    // Virtual files API + bounds/error handling.
    int vcount = TajimariGetVirtualFileCount();
    int neg_null = TajimariGetVirtualFileName(-1) == nullptr ? 1 : 0;
    int oob_null = TajimariGetVirtualFileName(vcount) == nullptr ? 1 : 0;
    const void* missing_ptr = nullptr;
    size_t missing_size = 999;
    int missing_rc =
        TajimariGetVirtualFile("does-not-exist.bin", &missing_ptr, &missing_size);
    int null_arg_rc = TajimariGetVirtualFile("x", nullptr, &missing_size);
    std::printf("vfiles count=%d guards=%d,%d,%d,%d\n", vcount, neg_null,
                oob_null, missing_rc, null_arg_rc);
    for (int i = 0; i < vcount; ++i) {
        const char* name = TajimariGetVirtualFileName(i);
        const void* content = nullptr;
        size_t size = 0;
        int ok = (name != nullptr)
                     ? TajimariGetVirtualFile(name, &content, &size)
                     : 0;
        std::printf("vfile[%d]=%s ok=%d size=%zu hex=", i,
                    name != nullptr ? name : "(null)", ok, size);
        if (ok && content != nullptr && size > 0) {
            print_hex(static_cast<const unsigned char*>(content), size);
        }
        std::printf("\n");
    }

    // Offline activation & deactivation lifecycle.
    const char* sample_code = argc > 1 ? argv[1] : "DEMO-CODE";
    char tiny[4] = {};
    char act_str[512] = {};
    char act_serial[512] = {};
    char deact_str[512] = {};
    int off_act_small =
        VMProtectGetOfflineActivationString(sample_code, tiny, sizeof(tiny));
    int off_act_ok = VMProtectGetOfflineActivationString(
        sample_code, act_str, sizeof(act_str));
    int act_bad = VMProtectActivateLicense("NOT-TJACT", act_serial,
                                           sizeof(act_serial));
    int act_small =
        VMProtectActivateLicense(act_str, tiny, sizeof(tiny));
    int act_ok =
        VMProtectActivateLicense(act_str, act_serial, sizeof(act_serial));
    int act_roundtrip = (act_ok == ACTIVATION_OK &&
                         std::strcmp(act_serial, sample_code) == 0)
                            ? 1
                            : 0;
    int off_deact_small =
        VMProtectGetOfflineDeactivationString(sample_code, tiny, sizeof(tiny));
    int off_deact_ok = VMProtectGetOfflineDeactivationString(
        sample_code, deact_str, sizeof(deact_str));
    int deact_prefix = (off_deact_ok == ACTIVATION_OK &&
                        std::strncmp(deact_str, "TJDACT.", 7) == 0)
                           ? 1
                           : 0;
    int deact_rc = VMProtectDeactivateLicense(sample_code);
    std::printf("activation=%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n", off_act_small,
                off_act_ok, act_bad, act_small, act_ok, act_roundtrip,
                off_deact_small, off_deact_ok, deact_prefix, deact_rc);

    VMProtectEnd();
    return 0;
}
