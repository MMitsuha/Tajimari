// Tajimari SDK: native runtime protection API, markers, licensing, and virtual
// files.
//
// SDK functions are compiled into a dedicated (non-virtualized) code section
// and forward to the protected shell's runtime when the image is running
// under Tajimari's target VM. In an unprotected build they remain safe no-op
// or local fallback implementations.
#pragma once

#include <stddef.h>
#include <stdint.h>

#if defined(__APPLE__)
#define TAJIMARI_SDK_SECTION \
    __attribute__((section("__TEXT,__tajimari_sdk,regular,pure_instructions"), used, noinline))
#elif defined(_WIN32)
#if defined(_MSC_VER)
#pragma section(".tjsdk", read, execute)
#define TAJIMARI_SDK_SECTION __declspec(code_seg(".tjsdk")) __declspec(noinline)
#else
#define TAJIMARI_SDK_SECTION \
    __attribute__((section(".tjsdk"), used, noinline))
#endif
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
void TajimariBegin(const char* name);
void TajimariBeginVirtualization(const char* name);
void TajimariBeginMutation(const char* name);
void TajimariBeginUltra(const char* name);
void TajimariBeginVirtualizationLockByKey(const char* name);
void TajimariBeginUltraLockByKey(const char* name);
void TajimariEnd(void);

// Utility API --------------------------------------------------------------
int TajimariIsProtected(void);
int TajimariIsDebuggerPresent(int check_kernel);
int TajimariIsVirtualMachinePresent(void);
int TajimariIsValidImageCRC(void);
const char* TajimariDecryptStringA(const char* value);
const TAJIMARI_SDK_WCHAR* TajimariDecryptStringW(const TAJIMARI_SDK_WCHAR* value);
int TajimariFreeString(void* value);

// Licensing API ------------------------------------------------------------
enum TajimariSerialState {
    TAJIMARI_SERIAL_OK = 0,
    TAJIMARI_SERIAL_CORRUPTED = 0x00000001,
    TAJIMARI_SERIAL_INVALID = 0x00000002,
    TAJIMARI_SERIAL_REVOKED = 0x00000004,
    TAJIMARI_SERIAL_EXPIRED = 0x00000008,
    TAJIMARI_SERIAL_TIME_LIMIT_EXCEEDED = 0x00000010,
    TAJIMARI_SERIAL_HWID_MISMATCH = 0x00000020,
    TAJIMARI_SERIAL_BUILD_EXPIRED = 0x00000040
};

#pragma pack(push, 1)
typedef struct {
    unsigned short year;
    unsigned char month;
    unsigned char day;
} TajimariDate;

typedef struct {
    int state;
    TAJIMARI_SDK_WCHAR user_name[256];
    TAJIMARI_SDK_WCHAR email[256];
    TajimariDate expire;
    TajimariDate max_build;
    int running_time;
    unsigned char user_data_length;
    unsigned char user_data[255];
} TajimariSerialNumberData;
#pragma pack(pop)

int TajimariSetSerialNumber(const char* serial);
int TajimariGetSerialNumberState(void);
int TajimariGetSerialNumberData(TajimariSerialNumberData* data, int size);
int TajimariGetCurrentHWID(char* hwid, int size);

enum TajimariActivationStatus {
    TAJIMARI_ACTIVATION_OK = 0,
    TAJIMARI_ACTIVATION_SMALL_BUFFER = 1,
    TAJIMARI_ACTIVATION_NO_CONNECTION = 2,
    TAJIMARI_ACTIVATION_BAD_REPLY = 3,
    TAJIMARI_ACTIVATION_BANNED = 4,
    TAJIMARI_ACTIVATION_CORRUPTED = 5,
    TAJIMARI_ACTIVATION_BAD_CODE = 6,
    TAJIMARI_ACTIVATION_ALREADY_USED = 7,
    TAJIMARI_ACTIVATION_SERIAL_UNKNOWN = 8,
    TAJIMARI_ACTIVATION_EXPIRED = 9,
    TAJIMARI_ACTIVATION_NOT_AVAILABLE = 10
};

int TajimariActivateLicense(const char* code, char* serial, int size);
int TajimariDeactivateLicense(const char* serial);
int TajimariGetOfflineActivationString(const char* code, char* buf, int size);
int TajimariGetOfflineDeactivationString(const char* serial, char* buf, int size);

// Virtual files API --------------------------------------------------------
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
// TajimariDecryptStringA("literal") / TajimariDecryptStringW(u"literal")
// encrypt the literal at compile time; only ciphertext is materialized in the
// binary and a heap copy is decrypted on demand. Release it with
// TajimariFreeString(). For non-literal pointers use
// (TajimariDecryptStringA)(pointer) to bypass the macro.
#if defined(__cplusplus) &&                                                 \
    (__cplusplus >= 202002L ||                                              \
     (defined(_MSVC_LANG) && _MSVC_LANG >= 202002L)) &&                     \
    !defined(TAJIMARI_SDK_IMPLEMENTATION)
namespace tajimari_sdk_detail {

constexpr unsigned char literal_mask(size_t index, size_t length) {
    return static_cast<unsigned char>(
        0x5AU + static_cast<unsigned char>(index * 0x9DU) +
        static_cast<unsigned char>(length * 0x3DU));
}

template <typename CharT, size_t N>
struct FixedLiteral {
    CharT data[N];
    consteval explicit FixedLiteral(const CharT (&literal)[N]) {
        for (size_t i = 0; i < N; ++i) {
            data[i] = literal[i];
        }
    }
};
template <typename CharT, size_t N>
FixedLiteral(const CharT (&)[N]) -> FixedLiteral<CharT, N>;

template <size_t N>
struct ByteBlob {
    unsigned char data[N];
};

template <FixedLiteral S>
constexpr auto encrypt_literal_bytes() {
    constexpr size_t elem_size = sizeof(S.data[0]);
    constexpr size_t count = sizeof(S.data) / elem_size;
    constexpr size_t total = count * elem_size;
    ByteBlob<total> bytes{};
    for (size_t i = 0; i < count; ++i) {
        if constexpr (elem_size == 1) {
            bytes.data[i] = static_cast<unsigned char>(S.data[i]);
        } else {
            uint16_t value = static_cast<uint16_t>(S.data[i]);
            bytes.data[i * 2] = static_cast<unsigned char>(value & 0xFFU);
            bytes.data[i * 2 + 1] = static_cast<unsigned char>(value >> 8);
        }
    }
    for (size_t i = 0; i < total; ++i) {
        bytes.data[i] ^= literal_mask(i, total);
    }
    return bytes;
}

template <FixedLiteral S>
TAJIMARI_SDK_SECTION static const char* decrypt_a_literal() {
    static_assert(sizeof(S.data[0]) == 1,
                  "TajimariDecryptStringA requires a narrow string literal");
    static constexpr auto encrypted = encrypt_literal_bytes<S>();
    return tajimari_sdk_decrypt_encoded_a(encrypted.data,
                                          sizeof(encrypted.data));
}

template <FixedLiteral S>
TAJIMARI_SDK_SECTION static const TAJIMARI_SDK_WCHAR* decrypt_w_literal() {
    static_assert(sizeof(S.data[0]) == 2,
                  "TajimariDecryptStringW requires a UTF-16 u\"...\" literal");
    static constexpr auto encrypted = encrypt_literal_bytes<S>();
    return tajimari_sdk_decrypt_encoded_w(encrypted.data,
                                          sizeof(encrypted.data));
}

}  // namespace tajimari_sdk_detail

#define TajimariDecryptStringA(value)                                       \
    (::tajimari_sdk_detail::decrypt_a_literal<                              \
        ::tajimari_sdk_detail::FixedLiteral{value}>())
#define TajimariDecryptStringW(value)                                       \
    (::tajimari_sdk_detail::decrypt_w_literal<                              \
        ::tajimari_sdk_detail::FixedLiteral{value}>())
#endif
