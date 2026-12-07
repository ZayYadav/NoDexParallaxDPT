//
// Created by parallax
//
#include "dex_file.h"

#include <limits>

namespace {
// ULEB128 values in class_data are field/method indices and access flags; 32 bits
// is sufficient and prevents 64-bit shifts on a promoted 8-bit value (UB).
constexpr uint64_t kMaxUlebValue = std::numeric_limits<uint32_t>::max();
}

size_t parallax::DexFileUtils::readUleb128(uint8_t const *const data, uint64_t *const val,
                                           size_t available) {
    if (data == nullptr || val == nullptr) return 0;
    uint64_t result = 0;
    size_t read = 0;
    for (unsigned i = 0; i < 5; ++i) {
        if (read >= available) return 0; // truncated input
        const uint8_t byte = data[read++];
        const uint64_t value = byte & 0x7fu;
        if (i == 4 && (byte & 0x80u) != 0) return 0; // malformed 6th continuation
        if (value > (kMaxUlebValue >> (i * 7))) return 0; // overflow
        result |= value << (i * 7);
        if ((byte & 0x80u) == 0) {
            *val = result;
            return read;
        }
    }
    return 0;
}

size_t parallax::DexFileUtils::readUleb128(uint8_t const *const data, uint64_t *const val) {
    return readUleb128(data, val, std::numeric_limits<size_t>::max());
}

size_t parallax::DexFileUtils::readFields(uint8_t *data, parallax::dex::ClassDataField *fields,
                                          uint64_t count) {
    return readFields(data, fields, count, std::numeric_limits<size_t>::max());
}

size_t parallax::DexFileUtils::readFields(uint8_t *data, parallax::dex::ClassDataField *fields,
                                          uint64_t count, size_t available) {
    if (data == nullptr || fields == nullptr) return 0;
    size_t read = 0;
    uint32_t fieldIndexDelta = 0;
    for (uint64_t i = 0; i < count; ++i) {
        uint64_t fieldIndex = 0;
        uint64_t accessFlags = 0;
        size_t used = readUleb128(data + read, &fieldIndex, available - read);
        if (used == 0) return 0;
        read += used;
        used = readUleb128(data + read, &accessFlags, available - read);
        if (used == 0) return 0;
        read += used;
        fieldIndexDelta += static_cast<uint32_t>(fieldIndex);
        fields[i].field_idx_delta_ = fieldIndexDelta;
        fields[i].access_flags_ = static_cast<uint32_t>(accessFlags);
    }
    return read;
}

size_t parallax::DexFileUtils::getFieldsSize(uint8_t *data, uint64_t count) {
    return getFieldsSize(data, count, std::numeric_limits<size_t>::max());
}

size_t parallax::DexFileUtils::getFieldsSize(uint8_t *data, uint64_t count, size_t available) {
    if (data == nullptr) return 0;
    size_t read = 0;
    for (uint64_t i = 0; i < count; ++i) {
        uint64_t ignored = 0;
        size_t used = readUleb128(data + read, &ignored, available - read);
        if (used == 0) return 0;
        read += used;
        used = readUleb128(data + read, &ignored, available - read);
        if (used == 0) return 0;
        read += used;
    }
    return read;
}

size_t parallax::DexFileUtils::readMethods(uint8_t *data, parallax::dex::ClassDataMethod *method,
                                           uint64_t count) {
    return readMethods(data, method, count, std::numeric_limits<size_t>::max());
}

size_t parallax::DexFileUtils::readMethods(uint8_t *data, parallax::dex::ClassDataMethod *method,
                                           uint64_t count, size_t available) {
    if (data == nullptr || method == nullptr) return 0;
    size_t read = 0;
    uint32_t methodIndexDelta = 0;
    for (uint64_t i = 0; i < count; ++i) {
        uint64_t methodIndex = 0;
        uint64_t accessFlags = 0;
        uint64_t codeOff = 0;
        size_t used = readUleb128(data + read, &methodIndex, available - read);
        if (used == 0) return 0;
        read += used;
        used = readUleb128(data + read, &accessFlags, available - read);
        if (used == 0) return 0;
        read += used;
        used = readUleb128(data + read, &codeOff, available - read);
        if (used == 0) return 0;
        read += used;
        methodIndexDelta += static_cast<uint32_t>(methodIndex);
        method[i].method_idx_delta_ = methodIndexDelta;
        method[i].access_flags_ = static_cast<uint32_t>(accessFlags);
        method[i].code_off_ = static_cast<uint32_t>(codeOff);
    }
    return read;
}
