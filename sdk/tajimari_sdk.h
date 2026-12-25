// Tajimari SDK: VMProtect-compatible runtime API and SDK protection markers.
//
// SDK functions are compiled into a dedicated (non-virtualized) code section
// and forward to the protected shell's runtime when the image is running
// under Tajimari's target VM. In an unprotected build they remain safe no-op
// / local implementations.
#pragma once

#include <stddef.h>
#include <stdint.h>

#if defined(__APPLE__)
#define TAJIMARI_SDK_SECTION \
    __attribute__((section("__TEXT,__tajimari_sdk,regular,pure_instructions"), used, noinline))
#elif defined(_WIN32)
#define TAJIMARI_SDK_SECTION
#else
#define TAJIMARI_SDK_SECTION \
    __attribute__((section(".tajimari_sdk"), used, noinline))
#endif

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__APPLE__) || defined(__unix__)
#define TAJIMARI_SDK_WCHAR unsigned short
#else
#define TAJIMARI_SDK_WCHAR wchar_t
#endif

// Internal dispatch opcodes shared with the shell runtime.
enum TajimariSdkOpcode {
    TAJIMARI_SDK_OP_IS_PROTECTED = 1,
    TAJIMARI_SDK_OP_IS_DEBUGGER = 2,
    TAJIMARI_SDK_OP_IS_VM = 3,
    TAJIMARI_SDK_OP_IS_VALID_CRC = 4,
    TAJIMARI_SDK_OP_MARKER = 5,
    TAJIMARI_SDK_OP_DECRYPT_STRING = 6,
    TAJIMARI_SDK_OP_FREE_STRING = 7,
    TAJIMARI_SDK_OP_SET_SERIAL = 10,
    TAJIMARI_SDK_OP_GET_SERIAL_STATE = 11,
    TAJIMARI_SDK_OP_GET_SERIAL_DATA = 12,
    TAJIMARI_SDK_OP_GET_HWID = 13,
    TAJIMARI_SDK_OP_ACTIVATE_LICENSE = 14,
    TAJIMARI_SDK_OP_DEACTIVATE_LICENSE = 15,
    TAJIMARI_SDK_OP_OFFLINE_ACTIVATION = 16,
    TAJIMARI_SDK_OP_OFFLINE_DEACTIVATION = 17,
    TAJIMARI_SDK_OP_VFILE_COUNT = 20,
    TAJIMARI_SDK_OP_VFILE_NAME = 21,
    TAJIMARI_SDK_OP_VFILE_GET = 22
};

// Protection markers -------------------------------------------------------
void VMProtectBegin(const char* name);
void VMProtectBeginVirtualization(const char* name);
void VMProtectBeginMutation(const char* name);
void VMProtectBeginUltra(const char* name);
void VMProtectBeginVirtualizationLockByKey(const char* name);
void VMProtectBeginUltraLockByKey(const char* name);
void VMProtectEnd(void);

// Utility API --------------------------------------------------------------
int VMProtectIsProtected(void);
int VMProtectIsDebuggerPresent(int check_kernel);
int VMProtectIsVirtualMachinePresent(void);
int VMProtectIsValidImageCRC(void);
const char* VMProtectDecryptStringA(const char* value);
const TAJIMARI_SDK_WCHAR* VMProtectDecryptStringW(const TAJIMARI_SDK_WCHAR* value);
int VMProtectFreeString(void* value);

// Licensing API ------------------------------------------------------------
enum VMProtectSerialStateFlags {
    SERIAL_STATE_SUCCESS = 0,
    SERIAL_STATE_FLAG_CORRUPTED = 0x00000001,
    SERIAL_STATE_FLAG_INVALID = 0x00000002,
    SERIAL_STATE_FLAG_BLACKLISTED = 0x00000004,
    SERIAL_STATE_FLAG_DATE_EXPIRED = 0x00000008,
    SERIAL_STATE_FLAG_RUNNING_TIME_OVER = 0x00000010,
    SERIAL_STATE_FLAG_BAD_HWID = 0x00000020,
    SERIAL_STATE_FLAG_MAX_BUILD_EXPIRED = 0x00000040
};

#pragma pack(push, 1)
typedef struct {
    unsigned short wYear;
    unsigned char bMonth;
    unsigned char bDay;
} VMProtectDate;

typedef struct {
    int nState;
    TAJIMARI_SDK_WCHAR wUserName[256];
    TAJIMARI_SDK_WCHAR wEMail[256];
    VMProtectDate dtExpire;
    VMProtectDate dtMaxBuild;
    int bRunningTime;
    unsigned char nUserDataLength;
    unsigned char bUserData[255];
} VMProtectSerialNumberData;
#pragma pack(pop)

int VMProtectSetSerialNumber(const char* serial);
int VMProtectGetSerialNumberState(void);
int VMProtectGetSerialNumberData(VMProtectSerialNumberData* data, int size);
int VMProtectGetCurrentHWID(char* hwid, int size);

enum VMProtectActivationFlags {
    ACTIVATION_OK = 0,
    ACTIVATION_SMALL_BUFFER = 1,
    ACTIVATION_NO_CONNECTION = 2,
    ACTIVATION_BAD_REPLY = 3,
    ACTIVATION_BANNED = 4,
    ACTIVATION_CORRUPTED = 5,
    ACTIVATION_BAD_CODE = 6,
    ACTIVATION_ALREADY_USED = 7,
    ACTIVATION_SERIAL_UNKNOWN = 8,
    ACTIVATION_EXPIRED = 9,
    ACTIVATION_NOT_AVAILABLE = 10
};

int VMProtectActivateLicense(const char* code, char* serial, int size);
int VMProtectDeactivateLicense(const char* serial);
int VMProtectGetOfflineActivationString(const char* code, char* buf, int size);
int VMProtectGetOfflineDeactivationString(const char* serial, char* buf, int size);

// Virtual files API (Tajimari extension) -----------------------------------
int TajimariGetVirtualFileCount(void);
const char* TajimariGetVirtualFileName(int index);
int TajimariGetVirtualFile(const char* name, const void** data, size_t* size);

// Internal helpers used by the compile-time literal encryption templates.
const char* tajimari_sdk_decrypt_encoded_a(const unsigned char* encrypted,
                                           size_t size);
const TAJIMARI_SDK_WCHAR* tajimari_sdk_decrypt_encoded_w(
    const unsigned char* encrypted, size_t size);

#ifdef __cplusplus
}
#endif

// Compile-time encrypted string literals ----------------------------------
// VMProtectDecryptStringA("literal") / VMProtectDecryptStringW(u"literal")
// encrypt the literal at compile time; only ciphertext is materialized in the
// binary and a heap copy is decrypted on demand. Release it with
// VMProtectFreeString(). For non-literal pointers use
// (VMProtectDecryptStringA)(pointer) to bypass the macro.
#if defined(__cplusplus) &&                                                 \
    (__cplusplus >= 202002L ||                                              \
     (defined(_MSVC_LANG) && _MSVC_LANG >= 202002L)) &&                     \
    !defined(TAJIMARI_SDK_IMPLEMENTATION)
#include <array>
namespace tajimari_sdk_detail {

constexpr unsigned char literal_mask(size_t index, size_t length) {
    return static_cast<unsigned char>(
        0x5AU + static_cast<unsigned char>(index * 0x9DU) +
        static_cast<unsigned char>(length * 0x3DU));
}

template <size_t N>
struct FixedString {
    char data[N];
    consteval explicit FixedString(const char (&literal)[N]) {
        for (size_t i = 0; i < N; ++i) {
            data[i] = literal[i];
        }
    }
};
template <size_t N>
FixedString(const char (&)[N]) -> FixedString<N>;

template <size_t N>
struct FixedWString {
    char16_t data[N];
    consteval explicit FixedWString(const char16_t (&literal)[N]) {
        for (size_t i = 0; i < N; ++i) {
            data[i] = literal[i];
        }
    }
};
template <size_t N>
FixedWString(const char16_t (&)[N]) -> FixedWString<N>;

template <size_t N>
struct ByteBlob {
    unsigned char data[N];
};

template <FixedString S>
constexpr ByteBlob<sizeof(S.data)> encrypt_string_bytes() {
    ByteBlob<sizeof(S.data)> bytes{};
    for (size_t i = 0; i < sizeof(S.data); ++i) {
        bytes.data[i] = static_cast<unsigned char>(
            static_cast<unsigned char>(S.data[i]) ^
            literal_mask(i, sizeof(S.data)));
    }
    return bytes;
}

template <FixedWString S>
constexpr ByteBlob<(sizeof(S.data) / sizeof(S.data[0])) * 2>
encrypt_wide_string_bytes() {
    constexpr size_t count = sizeof(S.data) / sizeof(S.data[0]);
    ByteBlob<count * 2> bytes{};
    for (size_t i = 0; i < count; ++i) {
        uint16_t value = static_cast<uint16_t>(S.data[i]);
        bytes.data[i * 2] = static_cast<unsigned char>(value & 0xFFU);
        bytes.data[i * 2 + 1] = static_cast<unsigned char>(value >> 8);
    }
    for (size_t i = 0; i < count * 2; ++i) {
        bytes.data[i] ^= literal_mask(i, count * 2);
    }
    return bytes;
}

template <FixedString S>
TAJIMARI_SDK_SECTION static const char* decrypt_a_literal() {
    static constexpr auto encrypted = encrypt_string_bytes<S>();
    return tajimari_sdk_decrypt_encoded_a(encrypted.data,
                                          sizeof(encrypted.data));
}

template <FixedWString S>
TAJIMARI_SDK_SECTION static const TAJIMARI_SDK_WCHAR* decrypt_w_literal() {
    static constexpr auto encrypted = encrypt_wide_string_bytes<S>();
    return tajimari_sdk_decrypt_encoded_w(encrypted.data,
                                          sizeof(encrypted.data));
}

}  // namespace tajimari_sdk_detail

#define VMProtectDecryptStringA(value)                                      \
    (::tajimari_sdk_detail::decrypt_a_literal<                              \
        ::tajimari_sdk_detail::FixedString{value}>())
#define VMProtectDecryptStringW(value)                                      \
    (::tajimari_sdk_detail::decrypt_w_literal<                              \
        ::tajimari_sdk_detail::FixedWString{value}>())
#endif
