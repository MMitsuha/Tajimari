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
    int set_state = serial != nullptr ? TajimariSetSerialNumber(serial)
                                      : TajimariGetSerialNumberState();
    int get_state = TajimariGetSerialNumberState();

    TajimariSerialNumberData data{};
    int data_ok =
        TajimariGetSerialNumberData(&data, static_cast<int>(sizeof(data)));

    std::printf(
        "serial set=%d get=%d ok=%d state=%d exp=%04u-%02u-%02u "
        "maxb=%04u-%02u-%02u rt=%d user=",
        set_state, get_state, data_ok, data.state,
        static_cast<unsigned>(data.expire.year),
        static_cast<unsigned>(data.expire.month),
        static_cast<unsigned>(data.expire.day),
        static_cast<unsigned>(data.max_build.year),
        static_cast<unsigned>(data.max_build.month),
        static_cast<unsigned>(data.max_build.day), data.running_time);
    print_wide_escaped(data.user_name);
    std::printf(" email=");
    print_wide_escaped(data.email);
    std::printf(" udata=");
    print_hex(data.user_data, data.user_data_length);
    std::printf("\n");
}

}  // namespace

int main(int argc, char** argv) {
    std::setvbuf(stdout, nullptr, _IONBF, 0);
    TajimariBeginVirtualization("sdk-full");

    std::printf("protected=%d crc=%d dbg=%d/%d vm=%d\n",
                TajimariIsProtected(), TajimariIsValidImageCRC(),
                TajimariIsDebuggerPresent(0), TajimariIsDebuggerPresent(1),
                TajimariIsVirtualMachinePresent());

    // Compile-time encrypted narrow & wide strings + free edge cases.
    const char* s1 = TajimariDecryptStringA("tajimari-full-secret-alpha");
    const char* s2 = TajimariDecryptStringA("tajimari-full-secret-beta");
    const TAJIMARI_SDK_WCHAR* w1 =
        TajimariDecryptStringW(u"tajimari-wide-omega");
    std::printf("strings=%s|%s|", s1 != nullptr ? s1 : "(null)",
                s2 != nullptr ? s2 : "(null)");
    print_wide_escaped(w1);
    std::printf("\n");

    char stack_dummy[4] = {1, 2, 3, 4};
    int free_null = TajimariFreeString(nullptr);
    int free_s1_first = TajimariFreeString(const_cast<char*>(s1));
    int free_s1_second = TajimariFreeString(const_cast<char*>(s1));
    int free_s2 = TajimariFreeString(const_cast<char*>(s2));
    int free_w1 = TajimariFreeString(const_cast<TAJIMARI_SDK_WCHAR*>(w1));
    int free_unknown = TajimariFreeString(stack_dummy);
    std::printf("free=%d,%d,%d,%d,%d,%d\n", free_null, free_s1_first,
                free_s1_second, free_s2, free_w1, free_unknown);

    // HWID query: size query, truncated buffer, and full buffer.
    int hwid_needed = TajimariGetCurrentHWID(nullptr, 0);
    char hwid_small[5] = {'x', 'x', 'x', 'x', 'x'};
    int hwid_small_rc = TajimariGetCurrentHWID(hwid_small, sizeof(hwid_small));
    char hwid_full[256] = {};
    int hwid_full_rc = TajimariGetCurrentHWID(hwid_full, sizeof(hwid_full));
    std::printf("hwid needed=%d small=%d:%s full=%d:%s\n", hwid_needed,
                hwid_small_rc, hwid_small, hwid_full_rc, hwid_full);

    // Invalid GetSerialNumberData calls must return 0.
    TajimariSerialNumberData bad_data{};
    std::printf(
        "bad_data_rc=%d,%d\n",
        TajimariGetSerialNumberData(nullptr, static_cast<int>(sizeof(bad_data))),
        TajimariGetSerialNumberData(&bad_data, 1));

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
    const void* missing_ptr = nullptr;
    size_t missing_size = 999;
    std::printf(
        "vfiles count=%d guards=%d,%d,%d,%d\n", vcount,
        TajimariGetVirtualFileName(-1) == nullptr ? 1 : 0,
        TajimariGetVirtualFileName(vcount) == nullptr ? 1 : 0,
        TajimariGetVirtualFile("does-not-exist.bin", &missing_ptr, &missing_size),
        TajimariGetVirtualFile("x", nullptr, &missing_size));
    for (int i = 0; i < vcount; ++i) {
        const char* name = TajimariGetVirtualFileName(i);
        const void* content = nullptr;
        size_t size = 0;
        int ok = name != nullptr ? TajimariGetVirtualFile(name, &content, &size)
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
        TajimariGetOfflineActivationString(sample_code, tiny, sizeof(tiny));
    int off_act_ok = TajimariGetOfflineActivationString(sample_code, act_str,
                                                        sizeof(act_str));
    int act_bad = TajimariActivateLicense("NOT-TJACT", act_serial,
                                          sizeof(act_serial));
    int act_small = TajimariActivateLicense(act_str, tiny, sizeof(tiny));
    int act_ok =
        TajimariActivateLicense(act_str, act_serial, sizeof(act_serial));
    int act_roundtrip = (act_ok == TAJIMARI_ACTIVATION_OK &&
                         std::strcmp(act_serial, sample_code) == 0)
                            ? 1
                            : 0;
    int off_deact_small =
        TajimariGetOfflineDeactivationString(sample_code, tiny, sizeof(tiny));
    int off_deact_ok = TajimariGetOfflineDeactivationString(
        sample_code, deact_str, sizeof(deact_str));
    int deact_prefix = (off_deact_ok == TAJIMARI_ACTIVATION_OK &&
                        std::strncmp(deact_str, "TJDACT.", 7) == 0)
                           ? 1
                           : 0;
    int deact_rc = TajimariDeactivateLicense(sample_code);
    std::printf("activation=%d,%d,%d,%d,%d,%d,%d,%d,%d,%d\n", off_act_small,
                off_act_ok, act_bad, act_small, act_ok, act_roundtrip,
                off_deact_small, off_deact_ok, deact_prefix, deact_rc);

    TajimariEnd();
    return 0;
}
