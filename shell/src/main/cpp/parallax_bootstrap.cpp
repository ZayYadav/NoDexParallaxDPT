#include "parallax.h"
#include "parallax_hook.h"
#include "parallax_util.h"
#include "parallax_crypto.h"

#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <sys/mman.h>

extern uint8_t PARALLAX_UNKNOWN_DATA[];
extern "C" {
extern const uint8_t __parallax_bitcode_start[];
extern const uint8_t __parallax_bitcode_end[];
}

namespace {

bool decryptRuntimeBitcode() {
#ifdef DECRYPT_BITCODE
    // Native libraries may be mapped directly from base.apk!/lib/.
    // Never depend on resolving a physical installed .so pathname.
    const uintptr_t begin = reinterpret_cast<uintptr_t>(__parallax_bitcode_start);
    const uintptr_t end = reinterpret_cast<uintptr_t>(__parallax_bitcode_end);
    if (end <= begin) return false;
    auto *target = reinterpret_cast<uint8_t *>(begin);
    const size_t size = static_cast<size_t>(end - begin);

    const uintptr_t pageSize = static_cast<uintptr_t>(get_cache_page_size());
    // Never overlap neighboring executable pages on 4 KiB or 16 KiB devices.
    if (begin % pageSize != 0 || end % pageSize != 0) return false;
    const uintptr_t mapStart = PARALLAX_PAGE_START(reinterpret_cast<uintptr_t>(target));
    const uintptr_t mapEnd = PARALLAX_PAGE_START(
            reinterpret_cast<uintptr_t>(target) + size - 1) + pageSize;
    const size_t mapSize = mapEnd - mapStart;

    auto *original = static_cast<uint8_t *>(malloc(mapSize));
    if (original == nullptr) {
        return false;
    }
    memcpy(original, reinterpret_cast<const void *>(mapStart), mapSize);

    auto *replacement = static_cast<uint8_t *>(mmap(
            reinterpret_cast<void *>(mapStart), mapSize, PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
    if (replacement == MAP_FAILED) {
        free(original);
        return false;
    }
    memcpy(replacement, original, mapSize);
    secure_zero(original, mapSize);
    free(original);

    auto *plain = static_cast<uint8_t *>(malloc(size));
    if (plain == nullptr) {
        return false;
    }

    rc4_state state{};
    rc4_init(&state, reinterpret_cast<const u_char *>(PARALLAX_UNKNOWN_DATA), 16);
    rc4_crypt(&state, reinterpret_cast<const u_char *>(target),
              reinterpret_cast<u_char *>(plain), size);
    memcpy(target, plain, size);
    secure_zero(plain, size);
    free(plain);

    if (mprotect(reinterpret_cast<void *>(mapStart), mapSize,
                 PROT_READ | PROT_EXEC) != 0) {
        return false;
    }

    // ARM has separate data/instruction caches. Explicitly invalidate the instruction
    // cache after rewriting executable bytes, before the section can be executed.
    __builtin___clear_cache(reinterpret_cast<char *>(target),
                            reinterpret_cast<char *>(target + size));
#endif
    return true;
}

// Priority 101 is the earliest application-defined constructor priority. Decrypt before
// the default-priority hardening/runtime constructors can enter protected helper code.
__attribute__((constructor(101))) void parallaxBootstrapInit() {
    // JNI_OnLoad and the DEX restoration routines live in the encrypted .bitcode section,
    // so decryption must complete before the dynamic linker can enter JNI_OnLoad.
    if (!decryptRuntimeBitcode()) {
        abort();
    }
    parallax_hook();
}

} // namespace
