#define TAJIMARI_SDK_IMPLEMENTATION
#include "tajimari_sdk.h"

#include <stdlib.h>
#include <string.h>

#if defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <dlfcn.h>
#endif

namespace {

using DispatchFunction = uint64_t (*)(int, uint64_t, uint64_t, uint64_t,
                                      uint64_t);

TAJIMARI_SDK_SECTION DispatchFunction resolve_dispatch() {
#if defined(_WIN32)
    HMODULE module = GetModuleHandleW(nullptr);
    if (module == nullptr) {
        return nullptr;
    }
    return reinterpret_cast<DispatchFunction>(
        GetProcAddress(module, "tajimari_sdk_dispatch"));
#else
    return reinterpret_cast<DispatchFunction>(
        dlsym(RTLD_DEFAULT, "tajimari_sdk_dispatch"));
#endif
}

TAJIMARI_SDK_SECTION DispatchFunction get_dispatch() {
    static DispatchFunction cached = nullptr;
    if (cached == nullptr) {
        cached = resolve_dispatch();
    }
    return cached;
}

TAJIMARI_SDK_SECTION uint64_t call_host_or(int opcode, uint64_t fallback,
                                           uint64_t a = 0, uint64_t b = 0,
                                           uint64_t c = 0, uint64_t d = 0) {
    DispatchFunction dispatch = get_dispatch();
    return dispatch != nullptr ? dispatch(opcode, a, b, c, d) : fallback;
}

// Local fallback allocation tracking for builds run outside the protected
// shell (for example the original, unprotected SDK executable).
struct LocalAllocation {
    void* pointer = nullptr;
    size_t size = 0;
};
LocalAllocation local_allocations[256] = {};

TAJIMARI_SDK_SECTION void remember_local_allocation(void* pointer,
                                                     size_t size) {
    if (pointer == nullptr) {
        return;
    }
    for (LocalAllocation& slot : local_allocations) {
        if (slot.pointer == nullptr) {
            slot.pointer = pointer;
            slot.size = size;
            return;
        }
    }
}

TAJIMARI_SDK_SECTION bool forget_local_allocation(void* pointer,
                                                   size_t* size_out) {
    for (LocalAllocation& slot : local_allocations) {
        if (slot.pointer == pointer) {
            if (size_out != nullptr) {
                *size_out = slot.size;
            }
            slot.pointer = nullptr;
            slot.size = 0;
            return true;
        }
    }
    return false;
}

TAJIMARI_SDK_SECTION unsigned char literal_mask(size_t index, size_t length) {
    return static_cast<unsigned char>(
        0x5AU + static_cast<unsigned char>(index * 0x9DU) +
        static_cast<unsigned char>(length * 0x3DU));
}

TAJIMARI_SDK_SECTION void* decrypt_encoded(const unsigned char* encrypted,
                                           size_t size, int is_wide) {
    if (encrypted == nullptr || size == 0) {
        return nullptr;
    }
    if (DispatchFunction dispatch = get_dispatch(); dispatch != nullptr) {
        return reinterpret_cast<void*>(dispatch(
            TAJIMARI_SDK_OP_DECRYPT_STRING,
            reinterpret_cast<uint64_t>(encrypted), size,
            static_cast<uint64_t>(is_wide), 0));
    }
    const size_t nul_bytes = is_wide ? 2 : 1;
    unsigned char* plain = static_cast<unsigned char*>(malloc(size + nul_bytes));
    if (plain == nullptr) {
        return nullptr;
    }
    for (size_t i = 0; i < size; ++i) {
        plain[i] =
            static_cast<unsigned char>(encrypted[i] ^ literal_mask(i, size));
    }
    memset(plain + size, 0, nul_bytes);
    remember_local_allocation(plain, size + nul_bytes);
    return plain;
}

}  // namespace

extern "C" {

TAJIMARI_SDK_SECTION void TajimariBegin(const char* name) {
    call_host_or(TAJIMARI_SDK_OP_MARKER, 0, 1, reinterpret_cast<uint64_t>(name));
}

TAJIMARI_SDK_SECTION void TajimariBeginVirtualization(const char* name) {
    call_host_or(TAJIMARI_SDK_OP_MARKER, 0, 2, reinterpret_cast<uint64_t>(name));
}

TAJIMARI_SDK_SECTION void TajimariBeginMutation(const char* name) {
    call_host_or(TAJIMARI_SDK_OP_MARKER, 0, 3, reinterpret_cast<uint64_t>(name));
}

TAJIMARI_SDK_SECTION void TajimariBeginUltra(const char* name) {
    call_host_or(TAJIMARI_SDK_OP_MARKER, 0, 4, reinterpret_cast<uint64_t>(name));
}

TAJIMARI_SDK_SECTION void TajimariBeginVirtualizationLockByKey(
    const char* name) {
    call_host_or(TAJIMARI_SDK_OP_MARKER, 0, 5, reinterpret_cast<uint64_t>(name));
}

TAJIMARI_SDK_SECTION void TajimariBeginUltraLockByKey(const char* name) {
    call_host_or(TAJIMARI_SDK_OP_MARKER, 0, 6, reinterpret_cast<uint64_t>(name));
}

TAJIMARI_SDK_SECTION void TajimariEnd(void) {
    call_host_or(TAJIMARI_SDK_OP_MARKER, 0, 0, 0);
}

TAJIMARI_SDK_SECTION int TajimariIsProtected(void) {
    return static_cast<int>(call_host_or(TAJIMARI_SDK_OP_IS_PROTECTED, 0));
}

TAJIMARI_SDK_SECTION int TajimariIsDebuggerPresent(int check_kernel) {
    return static_cast<int>(call_host_or(
        TAJIMARI_SDK_OP_IS_DEBUGGER, 0,
        static_cast<uint64_t>(check_kernel != 0)));
}

TAJIMARI_SDK_SECTION int TajimariIsVirtualMachinePresent(void) {
    return static_cast<int>(call_host_or(TAJIMARI_SDK_OP_IS_VM, 0));
}

TAJIMARI_SDK_SECTION int TajimariIsValidImageCRC(void) {
    return static_cast<int>(call_host_or(TAJIMARI_SDK_OP_IS_VALID_CRC, 0));
}

TAJIMARI_SDK_SECTION const char* TajimariDecryptStringA(const char* value) {
    return value;
}

TAJIMARI_SDK_SECTION const TAJIMARI_SDK_WCHAR* TajimariDecryptStringW(
    const TAJIMARI_SDK_WCHAR* value) {
    return value;
}

TAJIMARI_SDK_SECTION int TajimariFreeString(void* value) {
    if (value == nullptr) {
        return 1;
    }
    if (DispatchFunction dispatch = get_dispatch(); dispatch != nullptr) {
        return static_cast<int>(dispatch(
            TAJIMARI_SDK_OP_FREE_STRING, reinterpret_cast<uint64_t>(value), 0,
            0, 0));
    }
    size_t size = 0;
    if (!forget_local_allocation(value, &size)) {
        return 0;
    }
    volatile unsigned char* bytes = static_cast<volatile unsigned char*>(value);
    for (size_t i = 0; i < size; ++i) {
        bytes[i] = 0;
    }
    free(value);
    return 1;
}

TAJIMARI_SDK_SECTION const char* tajimari_sdk_decrypt_encoded_a(
    const unsigned char* encrypted, size_t size) {
    return static_cast<const char*>(decrypt_encoded(encrypted, size, 0));
}

TAJIMARI_SDK_SECTION const TAJIMARI_SDK_WCHAR* tajimari_sdk_decrypt_encoded_w(
    const unsigned char* encrypted, size_t size) {
    return static_cast<const TAJIMARI_SDK_WCHAR*>(
        decrypt_encoded(encrypted, size, 1));
}

TAJIMARI_SDK_SECTION int TajimariSetSerialNumber(const char* serial) {
    return static_cast<int>(call_host_or(
        TAJIMARI_SDK_OP_SET_SERIAL, TAJIMARI_SERIAL_INVALID,
        reinterpret_cast<uint64_t>(serial)));
}

TAJIMARI_SDK_SECTION int TajimariGetSerialNumberState(void) {
    return static_cast<int>(call_host_or(TAJIMARI_SDK_OP_GET_SERIAL_STATE,
                                         TAJIMARI_SERIAL_INVALID));
}

TAJIMARI_SDK_SECTION int TajimariGetSerialNumberData(
    TajimariSerialNumberData* data, int size) {
    if (data == nullptr || size != static_cast<int>(sizeof(*data))) {
        return 0;
    }
    if (DispatchFunction dispatch = get_dispatch(); dispatch != nullptr) {
        return static_cast<int>(dispatch(
            TAJIMARI_SDK_OP_GET_SERIAL_DATA, reinterpret_cast<uint64_t>(data),
            static_cast<uint64_t>(size), 0, 0));
    }
    memset(data, 0, sizeof(*data));
    data->state = TAJIMARI_SERIAL_INVALID;
    return 1;
}

TAJIMARI_SDK_SECTION int TajimariGetCurrentHWID(char* hwid, int size) {
    if (DispatchFunction dispatch = get_dispatch(); dispatch != nullptr) {
        return static_cast<int>(dispatch(
            TAJIMARI_SDK_OP_GET_HWID, reinterpret_cast<uint64_t>(hwid),
            static_cast<uint64_t>(size), 0, 0));
    }
    static const char kUnprotectedHwid[] = "tajimari-unprotected";
    const int length = static_cast<int>(sizeof(kUnprotectedHwid) - 1);
    if (hwid != nullptr && size > 0) {
        const int copy = length < size - 1 ? length : size - 1;
        memcpy(hwid, kUnprotectedHwid, static_cast<size_t>(copy));
        hwid[copy] = 0;
    }
    return length + 1;
}

TAJIMARI_SDK_SECTION int TajimariActivateLicense(const char* code, char* serial,
                                                 int size) {
    return static_cast<int>(call_host_or(
        TAJIMARI_SDK_OP_ACTIVATE_LICENSE, TAJIMARI_ACTIVATION_NOT_AVAILABLE,
        reinterpret_cast<uint64_t>(code), reinterpret_cast<uint64_t>(serial),
        static_cast<uint64_t>(size)));
}

TAJIMARI_SDK_SECTION int TajimariDeactivateLicense(const char* serial) {
    return static_cast<int>(call_host_or(
        TAJIMARI_SDK_OP_DEACTIVATE_LICENSE, TAJIMARI_ACTIVATION_NOT_AVAILABLE,
        reinterpret_cast<uint64_t>(serial)));
}

TAJIMARI_SDK_SECTION int TajimariGetOfflineActivationString(const char* code,
                                                            char* buf,
                                                            int size) {
    return static_cast<int>(call_host_or(
        TAJIMARI_SDK_OP_OFFLINE_ACTIVATION, TAJIMARI_ACTIVATION_NOT_AVAILABLE,
        reinterpret_cast<uint64_t>(code), reinterpret_cast<uint64_t>(buf),
        static_cast<uint64_t>(size)));
}

TAJIMARI_SDK_SECTION int TajimariGetOfflineDeactivationString(
    const char* serial, char* buf, int size) {
    return static_cast<int>(call_host_or(
        TAJIMARI_SDK_OP_OFFLINE_DEACTIVATION, TAJIMARI_ACTIVATION_NOT_AVAILABLE,
        reinterpret_cast<uint64_t>(serial), reinterpret_cast<uint64_t>(buf),
        static_cast<uint64_t>(size)));
}

TAJIMARI_SDK_SECTION int TajimariGetVirtualFileCount(void) {
    return static_cast<int>(call_host_or(TAJIMARI_SDK_OP_VFILE_COUNT, 0));
}

TAJIMARI_SDK_SECTION const char* TajimariGetVirtualFileName(int index) {
    return reinterpret_cast<const char*>(call_host_or(
        TAJIMARI_SDK_OP_VFILE_NAME, 0, static_cast<uint64_t>(index)));
}

TAJIMARI_SDK_SECTION int TajimariGetVirtualFile(const char* name,
                                                const void** data,
                                                size_t* size) {
    if (name == nullptr || data == nullptr || size == nullptr) {
        return 0;
    }
    return static_cast<int>(call_host_or(
        TAJIMARI_SDK_OP_VFILE_GET, 0, reinterpret_cast<uint64_t>(name),
        reinterpret_cast<uint64_t>(data), reinterpret_cast<uint64_t>(size)));
}

}  // extern "C"
