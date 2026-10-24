#include "parallax.h"
#include "parallax_hook.h"
#include "parallax_util.h"

#include <cstdlib>
#include <cstring>
#include <dlfcn.h>
#include <sys/mman.h>

extern uint8_t PARALLAX_UNKNOWN_DATA[];

namespace {

bool decryptRuntimeBitcode() {
#ifdef DECRYPT_BITCODE
    Dl_info info{};
    if (dladdr(reinterpret_cast<const void *>(&decryptRuntimeBitcode), &info) == 0
            || info.dli_fbase == nullptr) {
        return false;
    }

    std::string soPath;
    if (info.dli_fname != nullptr && info.dli_fname[0] != '\0') {
        if (info.dli_fname[0] == '/') {
            soPath.assign(info.dli_fname);
        } else {
            soPath = find_so_path(info.dli_fname);
        }
    }
    if (soPath.empty()) {
        soPath = find_so_path(SO_NAME);
    }
    if (soPath.empty()) {
        return false;
    }

    Elf_Shdr section{};
    get_elf_section(&section, soPath.c_str(), SECTION_NAME_BITCODE);
    if (section.sh_size == 0) {
        return false;
    }

    // sh_addr is the runtime virtual offset for an ET_DYN shared object. sh_offset is
    // only a file offset and is not guaranteed to remain equal after linker/layout changes.
    auto *target = reinterpret_cast<uint8_t *>(info.dli_fbase) + section.sh_addr;
    const size_t size = static_cast<size_t>(section.sh_size);
    if (size == 0) {
        return false;
    }

    const uintptr_t pageSize = static_cast<uintptr_t>(get_cache_page_size());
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
    free(plain);

    bool executable = mprotect(reinterpret_cast<void *>(mapStart), mapSize,
                               PROT_READ | PROT_EXEC) == 0;
    if (!executable) {
        auto *decrypted = static_cast<uint8_t *>(malloc(mapSize));
        if (decrypted == nullptr) {
            return false;
        }
        memcpy(decrypted, reinterpret_cast<const void *>(mapStart), mapSize);
        auto *rwx = static_cast<uint8_t *>(mmap(
                reinterpret_cast<void *>(mapStart), mapSize,
                PROT_READ | PROT_WRITE | PROT_EXEC,
                MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0));
        if (rwx != MAP_FAILED) {
            memcpy(rwx, decrypted, mapSize);
            executable = true;
        }
        free(decrypted);
    }
    if (!executable) {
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
