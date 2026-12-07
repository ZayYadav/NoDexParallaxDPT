//
// Created by parallax on 2025/11/26.
//

#include "parallax_crypto.h"
#include <algorithm>
#include <cstring>
#include <mbedtls/platform_util.h>

bool constant_time_equal(const uint8_t *left, const uint8_t *right, size_t length) {
    if (left == nullptr || right == nullptr) return false;
    uint8_t difference = 0;
    for (size_t i = 0; i < length; ++i) difference |= left[i] ^ right[i];
    return difference == 0;
}

void secure_zero(void *data, size_t length) {
    if (data != nullptr && length != 0) {
        mbedtls_platform_zeroize(data, length);
    }
}

std::vector<uint8_t> hmac_sha256(const uint8_t *key,
                                 size_t key_len,
                                 const uint8_t *input,
                                 size_t input_len) {
    if (key == nullptr || key_len == 0 || input == nullptr || input_len == 0) {
        DLOGE("invalid hmac input");
        return {};
    }

    const mbedtls_md_info_t *md_info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md_info == nullptr) {
        DLOGE("mbedtls sha256 unavailable");
        return {};
    }

    std::vector<uint8_t> out(32);
    int ret = mbedtls_md_hmac(md_info, key, key_len, input, input_len, out.data());
    if (ret != 0) {
        DLOGE("hmac-sha256 failed: %d", ret);
        return {};
    }
    return out;
}

std::vector<uint8_t> hkdf_sha256(const uint8_t *ikm,
                                 size_t ikm_len,
                                 const uint8_t *salt,
                                 size_t salt_len,
                                 const uint8_t *info,
                                 size_t info_len,
                                 size_t output_len) {
    if (ikm == nullptr || ikm_len == 0 || output_len == 0 || output_len > 255 * 32) {
        DLOGE("invalid hkdf input");
        return {};
    }
    uint8_t default_salt[32] = {0};
    const uint8_t *effective_salt = salt;
    size_t effective_salt_len = salt_len;
    if (effective_salt == nullptr || effective_salt_len == 0) {
        effective_salt = default_salt;
        effective_salt_len = sizeof(default_salt);
    }
    std::vector<uint8_t> prk = hmac_sha256(effective_salt, effective_salt_len, ikm, ikm_len);
    if (prk.size() != 32) {
        return {};
    }

    std::vector<uint8_t> out(output_len);
    std::vector<uint8_t> block;
    size_t written = 0;
    uint8_t counter = 1;
    while (written < output_len) {
        std::vector<uint8_t> input;
        input.reserve(block.size() + info_len + 1);
        input.insert(input.end(), block.begin(), block.end());
        if (info != nullptr && info_len != 0) {
            input.insert(input.end(), info, info + info_len);
        }
        input.push_back(counter);
        block = hmac_sha256(prk.data(), prk.size(), input.data(), input.size());
        if (block.size() != 32) {
            secure_zero(prk.data(), prk.size());
            return {};
        }
        const size_t take = std::min(block.size(), output_len - written);
        memcpy(out.data() + written, block.data(), take);
        written += take;
        ++counter;
    }
    secure_zero(prk.data(), prk.size());
    secure_zero(block.data(), block.size());
    return out;
}

std::vector<uint8_t> aes_cbc_decrypt(const uint8_t *key,
                                     size_t key_bits,
                                     const uint8_t *iv,
                                     const uint8_t *in,
                                     size_t inlen) {
    if (key == nullptr || iv == nullptr || in == nullptr || inlen == 0 || (inlen % 16) != 0) {
        DLOGE("invalid aes cbc input");
        return {};
    }
    if (key_bits != 128 && key_bits != 192 && key_bits != 256) {
        DLOGE("unsupported aes key bits: %zu", key_bits);
        return {};
    }

    std::vector<uint8_t> out_vec(inlen);

    mbedtls_aes_context ctx;
    mbedtls_aes_init(&ctx);

    int setkey_ret = mbedtls_aes_setkey_dec(&ctx, key, static_cast<unsigned int>(key_bits));

    if(setkey_ret == 0) {
        DLOGD("set key success");
    }
    else {
        DLOGE("set key fail");
        mbedtls_aes_free(&ctx);
        return {};
    }

    uint8_t new_iv[16] = {0};
    memcpy(new_iv, iv, 16);

    int ret = mbedtls_aes_crypt_cbc(&ctx, MBEDTLS_AES_DECRYPT, inlen, new_iv, in, out_vec.data());

    if(ret == 0) {
        DLOGD("decrypt ret: %d", ret);
    }
    else {
        DLOGE("decrypt fail");
        mbedtls_aes_free(&ctx);
        return {};
    }

    if (!out_vec.empty()) {
        const uint8_t pad = out_vec.back();
        bool valid = pad > 0 && pad <= 16 && pad <= out_vec.size();
        // Constant-time PKCS#7 byte validation: all removed bytes must equal pad.
        uint8_t diff = 0;
        for (size_t i = 0; i < out_vec.size() && i < 16; ++i) {
            const uint8_t expected = (i < static_cast<size_t>(pad)) ? pad : 0;
            const uint8_t mask = static_cast<uint8_t>(-(static_cast<int>(i < static_cast<size_t>(pad))));
            diff |= (out_vec[out_vec.size() - 1 - i] ^ expected) & mask;
        }
        valid = valid && (diff == 0);
        if (valid) {
            out_vec.resize(out_vec.size() - pad);
        } else {
            DLOGE("invalid padding");
            secure_zero(out_vec.data(), out_vec.size());
            mbedtls_aes_free(&ctx);
            secure_zero(new_iv, sizeof(new_iv));
            return {};
        }
    }

    mbedtls_aes_free(&ctx);
    secure_zero(new_iv, sizeof(new_iv));

    return out_vec;
}

std::vector<uint8_t> aes_gcm_decrypt(const uint8_t *key,
                                     size_t key_bits,
                                     const uint8_t *nonce,
                                     size_t nonce_len,
                                     const uint8_t *aad,
                                     size_t aad_len,
                                     const uint8_t *in,
                                     size_t inlen) {
    constexpr size_t kTagSize = 16;
    if (key == nullptr || nonce == nullptr || nonce_len == 0 || in == nullptr || inlen <= kTagSize) {
        DLOGE("invalid aes gcm input");
        return {};
    }
    if (key_bits != 128 && key_bits != 192 && key_bits != 256) {
        DLOGE("unsupported aes gcm key bits: %zu", key_bits);
        return {};
    }
    if (aad_len != 0 && aad == nullptr) {
        DLOGE("invalid aes gcm aad");
        return {};
    }

    const size_t ciphertext_len = inlen - kTagSize;
    const uint8_t *tag = in + ciphertext_len;
    std::vector<uint8_t> out(ciphertext_len);

    mbedtls_gcm_context ctx;
    mbedtls_gcm_init(&ctx);
    int ret = mbedtls_gcm_setkey(&ctx, MBEDTLS_CIPHER_ID_AES,
                                 key, static_cast<unsigned int>(key_bits));
    if (ret == 0) {
        ret = mbedtls_gcm_auth_decrypt(&ctx,
                                       ciphertext_len,
                                       nonce,
                                       nonce_len,
                                       aad,
                                       aad_len,
                                       tag,
                                       kTagSize,
                                       in,
                                       out.data());
    }
    mbedtls_gcm_free(&ctx);

    if (ret != 0) {
        DLOGE("aes-gcm authentication/decryption failed: %d", ret);
        secure_zero(out.data(), out.size());
        return {};
    }
    return out;
}
