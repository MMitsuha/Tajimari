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
    DispatchFunction function = cached;
    if (function == nullptr) {
        function = resolve_dispatch();
        cached = function;
    }
    return function;
}

TAJIMARI_SDK_SECTION uint64_t call_host(int opcode, uint64_t a = 0,
                                        uint64_t b = 0, uint64_t c = 0,
                                        uint64_t d = 0) {
    DispatchFunction dispatch = get_dispatch();
    if (dispatch == nullptr) {
        return 0;
    }
    return dispatch(opcode, a, b, c, d);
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

}  // namespace

extern "C" {

TAJIMARI_SDK_SECTION void VMProtectBegin(const char* name) {
    call_host(TAJIMARI_SDK_OP_MARKER, 1, reinterpret_cast<uint64_t>(name));
}

TAJIMARI_SDK_SECTION void VMProtectBeginVirtualization(const char* name) {
    call_host(TAJIMARI_SDK_OP_MARKER, 2, reinterpret_cast<uint64_t>(name));
}

TAJIMARI_SDK_SECTION void VMProtectBeginMutation(const char* name) {
    call_host(TAJIMARI_SDK_OP_MARKER, 3, reinterpret_cast<uint64_t>(name));
}

TAJIMARI_SDK_SECTION void VMProtectBeginUltra(const char* name) {
    call_host(TAJIMARI_SDK_OP_MARKER, 4, reinterpret_cast<uint64_t>(name));
}

TAJIMARI_SDK_SECTION void VMProtectBeginVirtualizationLockByKey(const char* name) {
    call_host(TAJIMARI_SDK_OP_MARKER, 5, reinterpret_cast<uint64_t>(name));
}

TAJIMARI_SDK_SECTION void VMProtectBeginUltraLockByKey(const char* name) {
    call_host(TAJIMARI_SDK_OP_MARKER, 6, reinterpret_cast<uint64_t>(name));
}

TAJIMARI_SDK_SECTION void VMProtectEnd(void) {
    call_host(TAJIMARI_SDK_OP_MARKER, 0, 0);
}

TAJIMARI_SDK_SECTION int VMProtectIsProtected(void) {
    return static_cast<int>(call_host(TAJIMARI_SDK_OP_IS_PROTECTED));
}

TAJIMARI_SDK_SECTION int VMProtectIsDebuggerPresent(int check_kernel) {
    return static_cast<int>(
        call_host(TAJIMARI_SDK_OP_IS_DEBUGGER,
                  static_cast<uint64_t>(check_kernel != 0)));
}

TAJIMARI_SDK_SECTION int VMProtectIsVirtualMachinePresent(void) {
    return static_cast<int>(call_host(TAJIMARI_SDK_OP_IS_VM));
}

TAJIMARI_SDK_SECTION int VMProtectIsValidImageCRC(void) {
    return static_cast<int>(call_host(TAJIMARI_SDK_OP_IS_VALID_CRC));
}

TAJIMARI_SDK_SECTION const char* VMProtectDecryptStringA(const char* value) {
    return value;
}

TAJIMARI_SDK_SECTION const TAJIMARI_SDK_WCHAR* VMProtectDecryptStringW(
    const TAJIMARI_SDK_WCHAR* value) {
    return value;
}

TAJIMARI_SDK_SECTION int VMProtectFreeString(void* value) {
    if (value == nullptr) {
        return 1;
    }
    DispatchFunction dispatch = get_dispatch();
    if (dispatch != nullptr) {
        return static_cast<int>(
            dispatch(TAJIMARI_SDK_OP_FREE_STRING,
                     reinterpret_cast<uint64_t>(value), 0, 0, 0));
    }
    size_t size = 0;
    if (forget_local_allocation(value, &size)) {
        volatile unsigned char* bytes =
            static_cast<volatile unsigned char*>(value);
        for (size_t i = 0; i < size; ++i) {
            bytes[i] = 0;
        }
        free(value);
        return 1;
    }
    return 0;
}

TAJIMARI_SDK_SECTION const char* tajimari_sdk_decrypt_encoded_a(
    const unsigned char* encrypted, size_t size) {
    if (encrypted == nullptr || size == 0) {
        return nullptr;
    }
    DispatchFunction dispatch = get_dispatch();
    if (dispatch != nullptr) {
        return reinterpret_cast<const char*>(dispatch(
            TAJIMARI_SDK_OP_DECRYPT_STRING,
            reinterpret_cast<uint64_t>(encrypted), size, 0, 0));
    }
    unsigned char* plain = static_cast<unsigned char*>(malloc(size + 1));
    if (plain == nullptr) {
        return nullptr;
    }
    for (size_t i = 0; i < size; ++i) {
        plain[i] = static_cast<unsigned char>(encrypted[i] ^
                                              literal_mask(i, size));
    }
    plain[size] = 0;
    remember_local_allocation(plain, size + 1);
    return reinterpret_cast<const char*>(plain);
}

TAJIMARI_SDK_SECTION const TAJIMARI_SDK_WCHAR* tajimari_sdk_decrypt_encoded_w(
    const unsigned char* encrypted, size_t size) {
    if (encrypted == nullptr || size == 0) {
        return nullptr;
    }
    DispatchFunction dispatch = get_dispatch();
    if (dispatch != nullptr) {
        return reinterpret_cast<const TAJIMARI_SDK_WCHAR*>(dispatch(
            TAJIMARI_SDK_OP_DECRYPT_STRING,
            reinterpret_cast<uint64_t>(encrypted), size, 1, 0));
    }
    unsigned char* plain = static_cast<unsigned char*>(malloc(size + 2));
    if (plain == nullptr) {
        return nullptr;
    }
    for (size_t i = 0; i < size; ++i) {
        plain[i] = static_cast<unsigned char>(encrypted[i] ^
                                              literal_mask(i, size));
    }
    plain[size] = 0;
    plain[size + 1] = 0;
    remember_local_allocation(plain, size + 2);
    return reinterpret_cast<const TAJIMARI_SDK_WCHAR*>(plain);
}

TAJIMARI_SDK_SECTION int VMProtectSetSerialNumber(const char* serial) {
    DispatchFunction dispatch = get_dispatch();
    if (dispatch == nullptr) {
        return SERIAL_STATE_FLAG_INVALID;
    }
    return static_cast<int>(dispatch(
        TAJIMARI_SDK_OP_SET_SERIAL, reinterpret_cast<uint64_t>(serial), 0, 0,
        0));
}

TAJIMARI_SDK_SECTION int VMProtectGetSerialNumberState(void) {
    uint64_t state = call_host(TAJIMARI_SDK_OP_GET_SERIAL_STATE);
    if (state == 0 && get_dispatch() == nullptr) {
        return SERIAL_STATE_FLAG_INVALID;
    }
    return static_cast<int>(state);
}

TAJIMARI_SDK_SECTION int VMProtectGetSerialNumberData(
    VMProtectSerialNumberData* data, int size) {
    if (data == nullptr || size != static_cast<int>(sizeof(*data))) {
        return 0;
    }
    DispatchFunction dispatch = get_dispatch();
    if (dispatch == nullptr) {
        memset(data, 0, sizeof(*data));
        data->nState = SERIAL_STATE_FLAG_INVALID;
        return 1;
    }
    return static_cast<int>(dispatch(
        TAJIMARI_SDK_OP_GET_SERIAL_DATA, reinterpret_cast<uint64_t>(data),
        static_cast<uint64_t>(size), 0, 0));
}

TAJIMARI_SDK_SECTION int VMProtectGetCurrentHWID(char* hwid, int size) {
    DispatchFunction dispatch = get_dispatch();
    if (dispatch == nullptr) {
        static const char kUnprotectedHwid[] = "tajimari-unprotected";
        int length = static_cast<int>(strlen(kUnprotectedHwid));
        if (hwid != nullptr && size > 0) {
            int copy = length < size - 1 ? length : size - 1;
            memcpy(hwid, kUnprotectedHwid, static_cast<size_t>(copy));
            hwid[copy] = 0;
        }
        return length + 1;
    }
    return static_cast<int>(dispatch(
        TAJIMARI_SDK_OP_GET_HWID, reinterpret_cast<uint64_t>(hwid),
        static_cast<uint64_t>(size), 0, 0));
}

TAJIMARI_SDK_SECTION int VMProtectActivateLicense(const char* code,
                                                   char* serial, int size) {
    DispatchFunction dispatch = get_dispatch();
    if (dispatch == nullptr) {
        return ACTIVATION_NOT_AVAILABLE;
    }
    return static_cast<int>(dispatch(
        TAJIMARI_SDK_OP_ACTIVATE_LICENSE, reinterpret_cast<uint64_t>(code),
        reinterpret_cast<uint64_t>(serial), static_cast<uint64_t>(size), 0));
}

TAJIMARI_SDK_SECTION int VMProtectDeactivateLicense(const char* serial) {
    DispatchFunction dispatch = get_dispatch();
    if (dispatch == nullptr) {
        return ACTIVATION_NOT_AVAILABLE;
    }
    return static_cast<int>(dispatch(
        TAJIMARI_SDK_OP_DEACTIVATE_LICENSE,
        reinterpret_cast<uint64_t>(serial), 0, 0, 0));
}

TAJIMARI_SDK_SECTION int VMProtectGetOfflineActivationString(
    const char* code, char* buf, int size) {
    DispatchFunction dispatch = get_dispatch();
    if (dispatch == nullptr) {
        return ACTIVATION_NOT_AVAILABLE;
    }
    return static_cast<int>(dispatch(
        TAJIMARI_SDK_OP_OFFLINE_ACTIVATION, reinterpret_cast<uint64_t>(code),
        reinterpret_cast<uint64_t>(buf), static_cast<uint64_t>(size), 0));
}

TAJIMARI_SDK_SECTION int VMProtectGetOfflineDeactivationString(
    const char* serial, char* buf, int size) {
    DispatchFunction dispatch = get_dispatch();
    if (dispatch == nullptr) {
        return ACTIVATION_NOT_AVAILABLE;
    }
    return static_cast<int>(dispatch(
        TAJIMARI_SDK_OP_OFFLINE_DEACTIVATION,
        reinterpret_cast<uint64_t>(serial), reinterpret_cast<uint64_t>(buf),
        static_cast<uint64_t>(size), 0));
}

TAJIMARI_SDK_SECTION int TajimariGetVirtualFileCount(void) {
    return static_cast<int>(call_host(TAJIMARI_SDK_OP_VFILE_COUNT));
}

TAJIMARI_SDK_SECTION const char* TajimariGetVirtualFileName(int index) {
    return reinterpret_cast<const char*>(call_host(
        TAJIMARI_SDK_OP_VFILE_NAME, static_cast<uint64_t>(index), 0, 0, 0));
}

TAJIMARI_SDK_SECTION int TajimariGetVirtualFile(const char* name,
                                                const void** data,
                                                size_t* size) {
    if (name == nullptr || data == nullptr || size == nullptr) {
        return 0;
    }
    return static_cast<int>(call_host(
        TAJIMARI_SDK_OP_VFILE_GET, reinterpret_cast<uint64_t>(name),
        reinterpret_cast<uint64_t>(data), reinterpret_cast<uint64_t>(size), 0));
}

}  // extern "C"
