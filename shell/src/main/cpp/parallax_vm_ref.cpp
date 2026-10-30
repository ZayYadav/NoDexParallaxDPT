#include "parallax_vm_ref.h"

#include "parallax.h"
#include "parallax_crypto.h"
#include "parallax_risk.h"
#include "parallax_util.h"

#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <limits>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

extern uint8_t PARALLAX_UNKNOWN_DATA[];

namespace {

constexpr size_t kEnvelopeHeader = 20; // PVM5 + raw size + 12-byte nonce
constexpr size_t kMaxPayload = 16u * 1024u * 1024u;
constexpr uint32_t kMaxPrograms = 4096;
constexpr uint32_t kMaxOps = 65536;
constexpr uint32_t kMaxSteps = 20000000;

enum : uint8_t {
    RET_VOID = 0, RET_INT = 1, RET_LONG = 2, RET_FLOAT = 3, RET_DOUBLE = 4, RET_REF = 5,
    K_NUM = 0, K_REF = 1, K_PENDING = 2
};

// Mirror of RefVmProgram.R_*.
enum : uint8_t {
    R_NOP = 0, R_MOVE = 1, R_MOVE_WIDE = 2, R_MOVE_OBJECT = 3,
    R_CONST = 4, R_CONST_WIDE = 5, R_CONST_STRING = 6, R_CONST_CLASS = 7,
    R_RETURN_VOID = 8, R_RETURN = 9, R_RETURN_WIDE = 10, R_RETURN_OBJECT = 11,
    R_MOVE_RESULT = 12, R_MOVE_RESULT_WIDE = 13, R_MOVE_RESULT_OBJECT = 14,
    R_MONITOR_ENTER = 15, R_MONITOR_EXIT = 16, R_THROW = 17,
    R_NEG = 20, R_NOT = 21, R_INT_TO_BYTE = 22, R_INT_TO_CHAR = 23, R_INT_TO_SHORT = 24,
    R_ADD = 30, R_SUB = 31, R_MUL = 32, R_DIV = 33, R_REM = 34,
    R_AND = 35, R_OR = 36, R_XOR = 37, R_SHL = 38, R_SHR = 39, R_USHR = 40,
    R_ADD_LIT = 41, R_RSUB_LIT = 42, R_MUL_LIT = 43, R_DIV_LIT = 44, R_REM_LIT = 45,
    R_AND_LIT = 46, R_OR_LIT = 47, R_XOR_LIT = 48, R_SHL_LIT = 49, R_SHR_LIT = 50,
    R_USHR_LIT = 51,
    R_NEG_LONG = 60, R_NOT_LONG = 61, R_ADD_LONG = 62, R_SUB_LONG = 63, R_MUL_LONG = 64,
    R_DIV_LONG = 65, R_REM_LONG = 66, R_AND_LONG = 67, R_OR_LONG = 68, R_XOR_LONG = 69,
    R_SHL_LONG = 70, R_SHR_LONG = 71, R_USHR_LONG = 72, R_CMP_LONG = 73,
    R_INT_TO_LONG = 74, R_LONG_TO_INT = 75,
    R_NEG_FLOAT = 80, R_ADD_FLOAT = 81, R_SUB_FLOAT = 82, R_MUL_FLOAT = 83,
    R_DIV_FLOAT = 84, R_REM_FLOAT = 85, R_CMPL_FLOAT = 86, R_CMPG_FLOAT = 87,
    R_INT_TO_FLOAT = 88, R_LONG_TO_FLOAT = 89, R_FLOAT_TO_INT = 90, R_FLOAT_TO_LONG = 91,
    R_FLOAT_TO_DOUBLE = 92,
    R_NEG_DOUBLE = 100, R_ADD_DOUBLE = 101, R_SUB_DOUBLE = 102, R_MUL_DOUBLE = 103,
    R_DIV_DOUBLE = 104, R_REM_DOUBLE = 105, R_CMPL_DOUBLE = 106, R_CMPG_DOUBLE = 107,
    R_INT_TO_DOUBLE = 108, R_LONG_TO_DOUBLE = 109, R_DOUBLE_TO_INT = 110,
    R_DOUBLE_TO_LONG = 111, R_DOUBLE_TO_FLOAT = 112,
    R_GOTO = 120, R_IF_EQZ = 121, R_IF_NEZ = 122, R_IF_LTZ = 123, R_IF_GEZ = 124,
    R_IF_GTZ = 125, R_IF_LEZ = 126, R_IF_EQ = 127, R_IF_NE = 128, R_IF_LT = 129,
    R_IF_GE = 130, R_IF_GT = 131, R_IF_LE = 132,
    R_CHECK_CAST = 140, R_INSTANCE_OF = 141, R_NEW_INSTANCE = 142, R_NEW_ARRAY = 143,
    R_ARRAY_LENGTH = 144, R_AGET = 145, R_APUT = 146, R_IGET = 147, R_IPUT = 148,
    R_SGET = 149, R_SPUT = 150,
    R_INVOKE_STATIC = 151, R_INVOKE_DIRECT = 152, R_INVOKE_VIRTUAL = 153,
    R_INVOKE_SUPER = 154, R_INVOKE_INTERFACE = 155,
    R_INVOKE_STATIC_RANGE = 156, R_INVOKE_DIRECT_RANGE = 157, R_INVOKE_VIRTUAL_RANGE = 158,
    R_INVOKE_SUPER_RANGE = 159, R_INVOKE_INTERFACE_RANGE = 160
};

struct RefOp {
    uint8_t opcode = 0, a = 0, b = 0, c = 0, d = 0, e = 0;
    int32_t imm = 0;
    uint32_t target = 0;
};

struct FieldRef {
    std::string cls, name, type;
};

struct MethodRef {
    std::string cls, name, params, ret;
    std::vector<std::string> args;
};

struct RefProgram {
    uint32_t id = 0;
    uint16_t registers = 0;
    bool instance = false;
    uint8_t returnType = RET_VOID;
    std::vector<uint8_t> paramKinds;
    uint16_t parameterRegisters = 0;
    uint32_t plainSize = 0;
    std::array<uint8_t, 8> nonce{};
    std::array<uint8_t, 16> tag{};
    std::vector<uint8_t> cipher;
};

std::unordered_map<uint32_t, RefProgram> g_ref_programs;
std::mutex g_ref_load_mutex;
bool g_ref_load_attempted = false;
bool g_ref_payload_present = false;

std::mutex g_loader_mutex;
jobject g_app_loader = nullptr;

struct JniCache {
    jclass integerClass = nullptr;
    jclass longClass = nullptr;
    jclass floatClass = nullptr;
    jclass doubleClass = nullptr;
    jclass classClass = nullptr;
    jmethodID intValue = nullptr;
    jmethodID longValue = nullptr;
    jmethodID floatValue = nullptr;
    jmethodID doubleValue = nullptr;
    jmethodID intValueOf = nullptr;
    jmethodID longValueOf = nullptr;
    jmethodID floatValueOf = nullptr;
    jmethodID doubleValueOf = nullptr;
    jmethodID classForName = nullptr;
    bool ready = false;
};

std::mutex g_cache_mutex;
JniCache g_cache;

static uint16_t be16(const uint8_t *p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8u) | p[1]);
}

static uint32_t be32(const uint8_t *p) {
    return (static_cast<uint32_t>(p[0]) << 24u)
           | (static_cast<uint32_t>(p[1]) << 16u)
           | (static_cast<uint32_t>(p[2]) << 8u)
           | static_cast<uint32_t>(p[3]);
}

static void putBe32(uint8_t *p, uint32_t value) {
    p[0] = static_cast<uint8_t>(value >> 24u);
    p[1] = static_cast<uint8_t>(value >> 16u);
    p[2] = static_cast<uint8_t>(value >> 8u);
    p[3] = static_cast<uint8_t>(value);
}

static bool hasBytes(size_t cursor, size_t amount, size_t total) {
    return cursor <= total && amount <= total - cursor;
}

static float floatFromBits(uint32_t bits) {
    float value;
    std::memcpy(&value, &bits, sizeof value);
    return value;
}

static uint32_t bitsFromFloat(float value) {
    uint32_t bits;
    std::memcpy(&bits, &value, sizeof bits);
    return bits;
}

static double doubleFromBits(uint64_t bits) {
    double value;
    std::memcpy(&value, &bits, sizeof value);
    return value;
}

static uint64_t bitsFromDouble(double value) {
    uint64_t bits;
    std::memcpy(&bits, &value, sizeof bits);
    return bits;
}

static int32_t javaFloatToInt(float value) {
    if (std::isnan(value)) return 0;
    if (value >= 2147483647.0f) return std::numeric_limits<int32_t>::max();
    if (value <= -2147483648.0f) return std::numeric_limits<int32_t>::min();
    return static_cast<int32_t>(value);
}

static int64_t javaFloatToLong(float value) {
    if (std::isnan(value)) return 0;
    if (value >= 9223372036854775808.0f) return std::numeric_limits<int64_t>::max();
    if (value <= -9223372036854775808.0f) return std::numeric_limits<int64_t>::min();
    return static_cast<int64_t>(value);
}

static int32_t javaDoubleToInt(double value) {
    if (std::isnan(value)) return 0;
    if (value >= 2147483647.0) return std::numeric_limits<int32_t>::max();
    if (value <= -2147483648.0) return std::numeric_limits<int32_t>::min();
    return static_cast<int32_t>(value);
}

static int64_t javaDoubleToLong(double value) {
    if (std::isnan(value)) return 0;
    if (value >= 9223372036854775808.0) return std::numeric_limits<int64_t>::max();
    if (value <= -9223372036854775808.0) return std::numeric_limits<int64_t>::min();
    return static_cast<int64_t>(value);
}

static int32_t compareFloat(float lhs, float rhs, bool nanIsGreater) {
    if (std::isnan(lhs) || std::isnan(rhs)) return nanIsGreater ? 1 : -1;
    return lhs > rhs ? 1 : (lhs < rhs ? -1 : 0);
}

static int32_t compareDouble(double lhs, double rhs, bool nanIsGreater) {
    if (std::isnan(lhs) || std::isnan(rhs)) return nanIsGreater ? 1 : -1;
    return lhs > rhs ? 1 : (lhs < rhs ? -1 : 0);
}

static bool readText(const uint8_t *data, size_t total, size_t &cursor, std::string &out) {
    if (!hasBytes(cursor, 2, total)) return false;
    uint16_t length = be16(data + cursor);
    cursor += 2;
    if (!hasBytes(cursor, length, total)) return false;
    out.assign(reinterpret_cast<const char *>(data + cursor), length);
    cursor += length;
    return true;
}

// Decodes standard UTF-8 into UTF-16 so NewString does not depend on the
// modified-UTF-8 quirks of NewStringUTF (NUL and supplementary characters).
static jstring newStringUtf8(JNIEnv *env, const std::string &text) {
    std::u16string utf16;
    utf16.reserve(text.size());
    size_t i = 0;
    while (i < text.size()) {
        unsigned char c = static_cast<unsigned char>(text[i]);
        uint32_t codePoint;
        size_t extra;
        if (c < 0x80) { codePoint = c; extra = 0; }
        else if ((c & 0xE0) == 0xC0) { codePoint = c & 0x1Fu; extra = 1; }
        else if ((c & 0xF0) == 0xE0) { codePoint = c & 0x0Fu; extra = 2; }
        else if ((c & 0xF8) == 0xF0) { codePoint = c & 0x07u; extra = 3; }
        else return nullptr;
        if (i + extra >= text.size()) return nullptr;
        for (size_t k = 1; k <= extra; ++k) {
            unsigned char next = static_cast<unsigned char>(text[i + k]);
            if ((next & 0xC0) != 0x80) return nullptr;
            codePoint = (codePoint << 6u) | (next & 0x3Fu);
        }
        i += extra + 1;
        if (codePoint > 0x10FFFF) return nullptr;
        if (codePoint >= 0x10000) {
            codePoint -= 0x10000;
            utf16.push_back(static_cast<char16_t>(0xD800 + (codePoint >> 10u)));
            utf16.push_back(static_cast<char16_t>(0xDC00 + (codePoint & 0x3FFu)));
        } else {
            utf16.push_back(static_cast<char16_t>(codePoint));
        }
    }
    return env->NewString(reinterpret_cast<const jchar *>(utf16.data()),
            static_cast<jsize>(utf16.size()));
}

static std::vector<std::string> splitParams(const std::string &params) {
    std::vector<std::string> out;
    size_t i = 0;
    while (i < params.size()) {
        size_t start = i;
        while (i < params.size() && params[i] == '[') i++;
        if (i >= params.size()) break;
        if (params[i] == 'L') {
            size_t end = params.find(';', i);
            if (end == std::string::npos) break;
            i = end + 1;
        } else {
            i++;
        }
        out.push_back(params.substr(start, i - start));
    }
    return out;
}

static int registerWidth(const std::string &type) {
    if (type == "J" || type == "D") return 2;
    return 1;
}

static bool isReference(const std::string &type) {
    return !type.empty() && (type[0] == 'L' || type[0] == '[');
}

static std::string binaryName(const std::string &descriptor) {
    if (descriptor.empty()) return descriptor;
    if (descriptor[0] == '[') {
        std::string out = descriptor;
        for (char &ch : out) if (ch == '/') ch = '.';
        return out;
    }
    if (descriptor.size() >= 2 && descriptor.front() == 'L' && descriptor.back() == ';') {
        std::string out = descriptor.substr(1, descriptor.size() - 2);
        for (char &ch : out) if (ch == '/') ch = '.';
        return out;
    }
    return descriptor;
}

static void initCache(JNIEnv *env) {
    std::lock_guard<std::mutex> guard(g_cache_mutex);
    if (g_cache.ready) return;
    jclass integerClass = env->FindClass("java/lang/Integer");
    jclass longClass = env->FindClass("java/lang/Long");
    jclass floatClass = env->FindClass("java/lang/Float");
    jclass doubleClass = env->FindClass("java/lang/Double");
    jclass classClass = env->FindClass("java/lang/Class");
    if (!integerClass || !longClass || !floatClass || !doubleClass || !classClass) {
        env->ExceptionClear();
        return;
    }
    g_cache.integerClass = static_cast<jclass>(env->NewGlobalRef(integerClass));
    g_cache.longClass = static_cast<jclass>(env->NewGlobalRef(longClass));
    g_cache.floatClass = static_cast<jclass>(env->NewGlobalRef(floatClass));
    g_cache.doubleClass = static_cast<jclass>(env->NewGlobalRef(doubleClass));
    g_cache.classClass = static_cast<jclass>(env->NewGlobalRef(classClass));
    g_cache.intValue = env->GetMethodID(integerClass, "intValue", "()I");
    g_cache.longValue = env->GetMethodID(longClass, "longValue", "()J");
    g_cache.floatValue = env->GetMethodID(floatClass, "floatValue", "()F");
    g_cache.doubleValue = env->GetMethodID(doubleClass, "doubleValue", "()D");
    g_cache.intValueOf = env->GetStaticMethodID(integerClass, "valueOf", "(I)Ljava/lang/Integer;");
    g_cache.longValueOf = env->GetStaticMethodID(longClass, "valueOf", "(J)Ljava/lang/Long;");
    g_cache.floatValueOf = env->GetStaticMethodID(floatClass, "valueOf", "(F)Ljava/lang/Float;");
    g_cache.doubleValueOf = env->GetStaticMethodID(doubleClass, "valueOf", "(D)Ljava/lang/Double;");
    g_cache.classForName = env->GetStaticMethodID(classClass, "forName",
            "(Ljava/lang/String;ZLjava/lang/Class;)Ljava/lang/Class;");
    env->DeleteLocalRef(integerClass);
    env->DeleteLocalRef(longClass);
    env->DeleteLocalRef(floatClass);
    env->DeleteLocalRef(doubleClass);
    env->DeleteLocalRef(classClass);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        g_cache.ready = false;
        return;
    }
    g_cache.ready = true;
}

static jclass findClass(JNIEnv *env, const std::string &descriptor) {
    if (descriptor.empty()) return nullptr;
    std::string findName = descriptor;
    if (findName.size() >= 2 && findName.front() == 'L' && findName.back() == ';') {
        findName = findName.substr(1, findName.size() - 2);
    }
    jclass direct = env->FindClass(findName.c_str());
    if (direct != nullptr) return direct;
    env->ExceptionClear();

    jobject loader = nullptr;
    {
        std::lock_guard<std::mutex> guard(g_loader_mutex);
        loader = g_app_loader;
    }
    if (loader == nullptr || !g_cache.ready) return nullptr;
    std::string name = binaryName(descriptor);
    jstring jname = env->NewStringUTF(name.c_str());
    if (jname == nullptr) return nullptr;
    jobject cls = env->CallStaticObjectMethod(g_cache.classClass, g_cache.classForName,
            jname, JNI_FALSE, loader);
    env->DeleteLocalRef(jname);
    if (env->ExceptionCheck()) {
        env->ExceptionClear();
        return nullptr;
    }
    return static_cast<jclass>(cls);
}

static jobject boxInt(JNIEnv *env, jint value) {
    return env->CallStaticObjectMethod(g_cache.integerClass, g_cache.intValueOf, value);
}

static jobject boxLong(JNIEnv *env, jlong value) {
    return env->CallStaticObjectMethod(g_cache.longClass, g_cache.longValueOf, value);
}

static jobject boxFloat(JNIEnv *env, jfloat value) {
    return env->CallStaticObjectMethod(g_cache.floatClass, g_cache.floatValueOf, value);
}

static jobject boxDouble(JNIEnv *env, jdouble value) {
    return env->CallStaticObjectMethod(g_cache.doubleClass, g_cache.doubleValueOf, value);
}

static void throwByName(JNIEnv *env, const char *name, const char *message) {
    jclass cls = env->FindClass(name);
    if (cls != nullptr) {
        env->ThrowNew(cls, message);
        env->DeleteLocalRef(cls);
    }
}

static std::vector<uint8_t> deriveProgramKey(uint32_t id) {
    const char *buildKey = AY_OBFUSCATE(PARALLAX_BUILD_KEY);
    std::string baseLabel = std::string(AY_OBFUSCATE("Parallax/refvm/ops/v1/")) + buildKey;
    std::vector<uint8_t> baseKey = hmac_sha256(PARALLAX_UNKNOWN_DATA, 16,
            reinterpret_cast<const uint8_t *>(baseLabel.data()), baseLabel.size());
    if (baseKey.size() != 32) {
        secure_zero(baseKey.data(), baseKey.size());
        return {};
    }
    std::string programLabel = std::string(AY_OBFUSCATE("Parallax/refvm/program/v1/"))
            + std::to_string(id);
    std::vector<uint8_t> programKey = hmac_sha256(baseKey.data(), baseKey.size(),
            reinterpret_cast<const uint8_t *>(programLabel.data()), programLabel.size());
    secure_zero(baseKey.data(), baseKey.size());
    if (programKey.size() != 32) secure_zero(programKey.data(), programKey.size());
    return programKey;
}

static bool verifyTag(const RefProgram &program, const std::vector<uint8_t> &key) {
    std::string label = AY_OBFUSCATE("Parallax/refvm/tag/v1/");
    std::vector<uint8_t> material;
    material.reserve(label.size() + program.nonce.size() + program.cipher.size());
    material.insert(material.end(), label.begin(), label.end());
    material.insert(material.end(), program.nonce.begin(), program.nonce.end());
    material.insert(material.end(), program.cipher.begin(), program.cipher.end());
    std::vector<uint8_t> expected = hmac_sha256(key.data(), key.size(),
            material.data(), material.size());
    bool ok = expected.size() >= program.tag.size()
            && constant_time_equal(expected.data(), program.tag.data(), program.tag.size());
    secure_zero(material.data(), material.size());
    secure_zero(expected.data(), expected.size());
    return ok;
}

static void decodePlain(const RefProgram &program, const std::vector<uint8_t> &key,
                        std::vector<uint8_t> &plain) {
    plain.assign(program.plainSize, 0);
    for (size_t done = 0; done < plain.size();) {
        size_t absolute = done;
        uint32_t counter = static_cast<uint32_t>(absolute / 32u);
        size_t inBlock = absolute % 32u;
        std::array<uint8_t, 12> blockInput{};
        std::copy(program.nonce.begin(), program.nonce.end(), blockInput.begin());
        putBe32(blockInput.data() + 8, counter);
        std::vector<uint8_t> block = hmac_sha256(key.data(), key.size(),
                blockInput.data(), blockInput.size());
        size_t take = std::min(plain.size() - done, block.size() - inBlock);
        for (size_t i = 0; i < take; ++i) {
            plain[done + i] = static_cast<uint8_t>(program.cipher[done + i] ^ block[inBlock + i]);
        }
        secure_zero(block.data(), block.size());
        done += take;
    }
}

struct Parsed {
    std::vector<std::string> strings;
    std::vector<std::string> types;
    std::vector<FieldRef> fields;
    std::vector<MethodRef> methods;
    std::vector<RefOp> ops;
};

static bool parsePlain(const uint8_t *data, size_t size, Parsed &out) {
    size_t cursor = 0;
    if (!hasBytes(cursor, 2, size)) return false;
    uint16_t stringCount = be16(data + cursor); cursor += 2;
    out.strings.reserve(stringCount);
    for (uint16_t i = 0; i < stringCount; ++i) {
        std::string value;
        if (!readText(data, size, cursor, value)) return false;
        out.strings.push_back(std::move(value));
    }
    if (!hasBytes(cursor, 2, size)) return false;
    uint16_t typeCount = be16(data + cursor); cursor += 2;
    out.types.reserve(typeCount);
    for (uint16_t i = 0; i < typeCount; ++i) {
        std::string value;
        if (!readText(data, size, cursor, value)) return false;
        out.types.push_back(std::move(value));
    }
    if (!hasBytes(cursor, 2, size)) return false;
    uint16_t fieldCount = be16(data + cursor); cursor += 2;
    out.fields.reserve(fieldCount);
    for (uint16_t i = 0; i < fieldCount; ++i) {
        FieldRef field;
        if (!readText(data, size, cursor, field.cls)
                || !readText(data, size, cursor, field.name)
                || !readText(data, size, cursor, field.type)) return false;
        out.fields.push_back(std::move(field));
    }
    if (!hasBytes(cursor, 2, size)) return false;
    uint16_t methodCount = be16(data + cursor); cursor += 2;
    out.methods.reserve(methodCount);
    for (uint16_t i = 0; i < methodCount; ++i) {
        MethodRef method;
        if (!readText(data, size, cursor, method.cls)
                || !readText(data, size, cursor, method.name)
                || !readText(data, size, cursor, method.params)
                || !readText(data, size, cursor, method.ret)) return false;
        method.args = splitParams(method.params);
        out.methods.push_back(std::move(method));
    }
    if (!hasBytes(cursor, 4, size)) return false;
    uint32_t opCount = be32(data + cursor); cursor += 4;
    if (opCount == 0 || opCount > kMaxOps) return false;
    if (!hasBytes(cursor, static_cast<size_t>(opCount) * 16u, size)) return false;
    out.ops.resize(opCount);
    for (uint32_t i = 0; i < opCount; ++i) {
        RefOp op;
        op.opcode = data[cursor + 0]; op.a = data[cursor + 1];
        op.b = data[cursor + 2]; op.c = data[cursor + 3];
        op.d = data[cursor + 4]; op.e = data[cursor + 5];
        op.imm = static_cast<int32_t>(be32(data + cursor + 8));
        op.target = be32(data + cursor + 12);
        out.ops[i] = op;
        cursor += 16;
    }
    return cursor == size;
}

static bool parsePayload(const std::vector<uint8_t> &raw) {
    if (raw.size() < 8 || std::memcmp(raw.data(), "PVR5", 4) != 0) return false;
    size_t cursor = 4;
    uint32_t count = be32(raw.data() + cursor); cursor += 4;
    if (count == 0 || count > kMaxPrograms) return false;

    std::unordered_map<uint32_t, RefProgram> parsed;
    parsed.reserve(count);
    for (uint32_t n = 0; n < count; ++n) {
        if (!hasBytes(cursor, 12, raw.size())) return false;
        RefProgram program;
        program.id = be32(raw.data() + cursor); cursor += 4;
        program.registers = be16(raw.data() + cursor); cursor += 2;
        uint8_t flags = raw[cursor++];
        program.instance = (flags & 1u) != 0;
        program.returnType = raw[cursor++];
        uint16_t parameterCount = be16(raw.data() + cursor); cursor += 2;
        program.parameterRegisters = be16(raw.data() + cursor); cursor += 2;
        if (program.id == 0 || program.registers == 0 || program.registers > 255
                || program.returnType > RET_REF || parameterCount > 16
                || program.parameterRegisters > program.registers
                || parsed.find(program.id) != parsed.end()) return false;
        if (!hasBytes(cursor, parameterCount, raw.size())) return false;
        program.paramKinds.assign(raw.begin() + cursor, raw.begin() + cursor + parameterCount);
        cursor += parameterCount;
        int width = program.instance ? 1 : 0;
        for (uint8_t kind : program.paramKinds) {
            if (kind == 0 || kind == 2) width += 1;
            else if (kind == 1 || kind == 3) width += 2;
            else if (kind == 4) width += 1;
            else return false;
        }
        if (width != program.parameterRegisters) return false;

        if (!hasBytes(cursor, 4, raw.size())) return false;
        program.plainSize = be32(raw.data() + cursor); cursor += 4;
        if (program.plainSize < 10 || program.plainSize > kMaxPayload) return false;
        if (!hasBytes(cursor, program.nonce.size() + program.tag.size(), raw.size())) return false;
        std::copy(raw.begin() + cursor, raw.begin() + cursor + program.nonce.size(),
                program.nonce.begin());
        cursor += program.nonce.size();
        std::copy(raw.begin() + cursor, raw.begin() + cursor + program.tag.size(),
                program.tag.begin());
        cursor += program.tag.size();
        if (!hasBytes(cursor, program.plainSize, raw.size())) return false;
        program.cipher.assign(raw.begin() + cursor, raw.begin() + cursor + program.plainSize);
        cursor += program.plainSize;

        std::vector<uint8_t> key = deriveProgramKey(program.id);
        bool ok = key.size() == 32 && verifyTag(program, key);
        secure_zero(key.data(), key.size());
        if (!ok) return false;
        parsed.emplace(program.id, std::move(program));
    }
    if (cursor != raw.size()) return false;
    g_ref_programs.swap(parsed);
    return true;
}

static void refTamper() {
    g_ref_programs.clear();
    reportSecurityRisk(PARALLAX_SECURITY_PAYLOAD_TAMPER_BIT);
}

struct Slot {
    uint64_t bits = 0;
    jobject ref = nullptr;
    uint8_t kind = K_NUM;
};

struct ExecResult {
    bool isRef = false;
    jobject ref = nullptr;
    uint64_t bits = 0;
};

static int32_t javaDivInt(int32_t a, int32_t b) {
    if (a == std::numeric_limits<int32_t>::min() && b == -1) return a;
    return a / b;
}

static int32_t javaRemInt(int32_t a, int32_t b) {
    if (a == std::numeric_limits<int32_t>::min() && b == -1) return 0;
    return a % b;
}

static int64_t javaDivLong(int64_t a, int64_t b) {
    if (a == std::numeric_limits<int64_t>::min() && b == -1) return a;
    return a / b;
}

static int64_t javaRemLong(int64_t a, int64_t b) {
    if (a == std::numeric_limits<int64_t>::min() && b == -1) return 0;
    return a % b;
}

static bool arrayIndex(JNIEnv *env, jarray array, uint64_t index) {
    if (array == nullptr) {
        throwByName(env, "java/lang/NullPointerException", nullptr);
        return false;
    }
    jsize length = env->GetArrayLength(array);
    jint at = static_cast<jint>(static_cast<uint32_t>(index));
    if (at < 0 || at >= length) {
        throwByName(env, "java/lang/ArrayIndexOutOfBoundsException", nullptr);
        return false;
    }
    return true;
}

static bool fieldAccess(JNIEnv *env, const FieldRef &field, bool isStatic, bool isPut,
                        jobject object, Slot &slot) {
    jclass cls = findClass(env, field.cls);
    if (cls == nullptr) {
        throwByName(env, "java/lang/NoClassDefFoundError", field.cls.c_str());
        return false;
    }
    jfieldID id = isStatic ? env->GetStaticFieldID(cls, field.name.c_str(), field.type.c_str())
                           : env->GetFieldID(cls, field.name.c_str(), field.type.c_str());
    env->DeleteLocalRef(cls);
    if (env->ExceptionCheck() || id == nullptr) return false;

    const std::string &type = field.type;
    if (type == "J") {
        if (isPut) { if (isStatic) env->SetStaticLongField(cls, id, (jlong) slot.bits);
                     else env->SetLongField(object, id, (jlong) slot.bits); }
        else { slot.bits = (uint64_t)(isStatic ? env->GetStaticLongField(cls, id)
                                               : env->GetLongField(object, id)); }
        slot.kind = K_NUM;
    } else if (type == "F") {
        if (isPut) { jfloat v = floatFromBits((uint32_t) slot.bits);
                     if (isStatic) env->SetStaticFloatField(cls, id, v);
                     else env->SetFloatField(object, id, v); }
        else { slot.bits = bitsFromFloat(isStatic ? env->GetStaticFloatField(cls, id)
                                                  : env->GetFloatField(object, id)); }
        slot.kind = K_NUM;
    } else if (type == "D") {
        if (isPut) { jdouble v = doubleFromBits(slot.bits);
                     if (isStatic) env->SetStaticDoubleField(cls, id, v);
                     else env->SetDoubleField(object, id, v); }
        else { slot.bits = bitsFromDouble(isStatic ? env->GetStaticDoubleField(cls, id)
                                                   : env->GetDoubleField(object, id)); }
        slot.kind = K_NUM;
    } else if (type == "Z" || type == "B" || type == "C" || type == "S" || type == "I") {
        if (isPut) {
            jint v = (jint) static_cast<uint32_t>(slot.bits);
            if (isStatic) {
                if (type == "Z") env->SetStaticBooleanField(cls, id, v != 0);
                else if (type == "B") env->SetStaticByteField(cls, id, (jbyte) v);
                else if (type == "C") env->SetStaticCharField(cls, id, (jchar) v);
                else if (type == "S") env->SetStaticShortField(cls, id, (jshort) v);
                else env->SetStaticIntField(cls, id, v);
            } else {
                if (type == "Z") env->SetBooleanField(object, id, v != 0);
                else if (type == "B") env->SetByteField(object, id, (jbyte) v);
                else if (type == "C") env->SetCharField(object, id, (jchar) v);
                else if (type == "S") env->SetShortField(object, id, (jshort) v);
                else env->SetIntField(object, id, v);
            }
        } else {
            jint v;
            if (isStatic) {
                if (type == "Z") v = env->GetStaticBooleanField(cls, id);
                else if (type == "B") v = env->GetStaticByteField(cls, id);
                else if (type == "C") v = env->GetStaticCharField(cls, id);
                else if (type == "S") v = env->GetStaticShortField(cls, id);
                else v = env->GetStaticIntField(cls, id);
            } else {
                if (type == "Z") v = env->GetBooleanField(object, id);
                else if (type == "B") v = env->GetByteField(object, id);
                else if (type == "C") v = env->GetCharField(object, id);
                else if (type == "S") v = env->GetShortField(object, id);
                else v = env->GetIntField(object, id);
            }
            slot.bits = (uint64_t) static_cast<uint32_t>(v);
        }
        slot.kind = K_NUM;
    } else {
        if (isPut) {
            if (isStatic) env->SetStaticObjectField(cls, id, slot.ref);
            else env->SetObjectField(object, id, slot.ref);
        } else {
            slot.ref = isStatic ? env->GetStaticObjectField(cls, id)
                                : env->GetObjectField(object, id);
            slot.kind = K_REF;
        }
    }
    return !env->ExceptionCheck();
}

static jobject newArray(JNIEnv *env, const std::string &descriptor, jint length) {
    if (descriptor.size() < 2 || descriptor[0] != '[') {
        throwByName(env, "java/lang/NegativeArraySizeException", nullptr);
        return nullptr;
    }
    char element = descriptor[1];
    switch (element) {
        case 'Z': return env->NewBooleanArray(length);
        case 'B': return env->NewByteArray(length);
        case 'C': return env->NewCharArray(length);
        case 'S': return env->NewShortArray(length);
        case 'I': return env->NewIntArray(length);
        case 'J': return env->NewLongArray(length);
        case 'F': return env->NewFloatArray(length);
        case 'D': return env->NewDoubleArray(length);
        default: break;
    }
    jclass component = findClass(env, descriptor.substr(1));
    if (component == nullptr) {
        throwByName(env, "java/lang/NoClassDefFoundError", descriptor.c_str());
        return nullptr;
    }
    jobject array = env->NewObjectArray(length, component, nullptr);
    env->DeleteLocalRef(component);
    return array;
}

static bool getArray(JNIEnv *env, Parsed &parsed, const RefOp &op, Slot *slots, Slot &out) {
    jarray array = reinterpret_cast<jarray>(slots[op.b].ref);
    if (!arrayIndex(env, array, slots[op.c].bits)) return false;
    jint index = (jint) static_cast<uint32_t>(slots[op.c].bits);
    switch (op.imm) {
        case 0: { jint v = 0; env->GetIntArrayRegion((jintArray) array, index, 1, &v);
                  out.bits = (uint32_t) v; out.kind = K_NUM; break; }
        case 1: { jlong v = 0; env->GetLongArrayRegion((jlongArray) array, index, 1, &v);
                  out.bits = (uint64_t) v; out.kind = K_NUM; break; }
        case 2: { out.ref = env->GetObjectArrayElement((jobjectArray) array, index);
                  out.kind = K_REF; break; }
        case 3: { jboolean v = 0; env->GetBooleanArrayRegion((jbooleanArray) array, index, 1, &v);
                  out.bits = (uint32_t) v; out.kind = K_NUM; break; }
        case 4: { jbyte v = 0; env->GetByteArrayRegion((jbyteArray) array, index, 1, &v);
                  out.bits = (uint32_t)(uint8_t) v; out.kind = K_NUM; break; }
        case 5: { jchar v = 0; env->GetCharArrayRegion((jcharArray) array, index, 1, &v);
                  out.bits = (uint32_t) v; out.kind = K_NUM; break; }
        case 6: { jshort v = 0; env->GetShortArrayRegion((jshortArray) array, index, 1, &v);
                  out.bits = (uint32_t)(uint16_t) v; out.kind = K_NUM; break; }
        default: return false;
    }
    (void) parsed;
    return !env->ExceptionCheck();
}

static bool putArray(JNIEnv *env, const RefOp &op, Slot *slots) {
    jarray array = reinterpret_cast<jarray>(slots[op.b].ref);
    if (!arrayIndex(env, array, slots[op.c].bits)) return false;
    jint index = (jint) static_cast<uint32_t>(slots[op.c].bits);
    Slot &value = slots[op.a];
    switch (op.imm) {
        case 0: { jint v = (jint) static_cast<uint32_t>(value.bits);
                  env->SetIntArrayRegion((jintArray) array, index, 1, &v); break; }
        case 1: { jlong v = (jlong) value.bits;
                  env->SetLongArrayRegion((jlongArray) array, index, 1, &v); break; }
        case 2: { env->SetObjectArrayElement((jobjectArray) array, index, value.ref); break; }
        case 3: { jboolean v = (jboolean)(value.bits != 0);
                  env->SetBooleanArrayRegion((jbooleanArray) array, index, 1, &v); break; }
        case 4: { jbyte v = (jbyte)(uint8_t) value.bits;
                  env->SetByteArrayRegion((jbyteArray) array, index, 1, &v); break; }
        case 5: { jchar v = (jchar)(uint16_t) value.bits;
                  env->SetCharArrayRegion((jcharArray) array, index, 1, &v); break; }
        case 6: { jshort v = (jshort)(uint16_t) value.bits;
                  env->SetShortArrayRegion((jshortArray) array, index, 1, &v); break; }
        default: return false;
    }
    return !env->ExceptionCheck();
}

static bool isRangeInvoke(uint8_t opcode) {
    return opcode >= R_INVOKE_STATIC_RANGE && opcode <= R_INVOKE_INTERFACE_RANGE;
}

static bool isStaticInvoke(uint8_t opcode) {
    return opcode == R_INVOKE_STATIC || opcode == R_INVOKE_STATIC_RANGE;
}

static bool isDirectInvoke(uint8_t opcode) {
    return opcode == R_INVOKE_DIRECT || opcode == R_INVOKE_DIRECT_RANGE
            || opcode == R_INVOKE_SUPER || opcode == R_INVOKE_SUPER_RANGE;
}

static uint8_t invokeRegister(const RefOp &op, int index) {
    switch (index) {
        case 0: return op.a;
        case 1: return op.b;
        case 2: return op.c;
        case 3: return op.d;
        case 4: return op.e;
        default: return 0xff;
    }
}

static bool execute(JNIEnv *env, const RefProgram &program, Parsed &parsed,
                    jobjectArray args, ExecResult &result) {
    std::vector<Slot> slots(program.registers);
    jsize provided = args == nullptr ? 0 : env->GetArrayLength(args);
    int expected = static_cast<int>(program.paramKinds.size()) + (program.instance ? 1 : 0);
    if (provided < expected) {
        throwByName(env, "java/lang/IllegalArgumentException", "VM argument count");
        return false;
    }

    int base = static_cast<int>(program.registers) - program.parameterRegisters;
    int register = base;
    int slotIndex = 0;
    if (program.instance) {
        jobject self = env->GetObjectArrayElement(args, 0);
        slots[register].ref = self;
        slots[register].kind = K_REF;
        register++;
        slotIndex++;
    }
    for (size_t i = 0; i < program.paramKinds.size(); ++i) {
        jobject value = env->GetObjectArrayElement(args, slotIndex++);
        switch (program.paramKinds[i]) {
            case 0: {
                jint v = value == nullptr ? 0 : env->CallIntMethod(value, g_cache.intValue);
                slots[register].bits = (uint32_t) v;
                slots[register].kind = K_NUM;
                register += 1;
                break;
            }
            case 1: {
                jlong v = value == nullptr ? 0 : env->CallLongMethod(value, g_cache.longValue);
                slots[register].bits = (uint64_t) v;
                slots[register].kind = K_NUM;
                register += 2;
                break;
            }
            case 2: {
                jfloat v = value == nullptr ? 0 : env->CallFloatMethod(value, g_cache.floatValue);
                slots[register].bits = bitsFromFloat(v);
                slots[register].kind = K_NUM;
                register += 1;
                break;
            }
            case 3: {
                jdouble v = value == nullptr ? 0 : env->CallDoubleMethod(value, g_cache.doubleValue);
                slots[register].bits = bitsFromDouble(v);
                slots[register].kind = K_NUM;
                register += 2;
                break;
            }
            default: {
                slots[register].ref = value;
                slots[register].kind = K_REF;
                register += 1;
                break;
            }
        }
        if (env->ExceptionCheck()) return false;
    }

    bool hasResult = false;
    ExecResult pending;
    uint32_t pc = 0;
    uint32_t steps = 0;
    while (pc < parsed.ops.size()) {
        if (++steps > kMaxSteps) {
            throwByName(env, "java/lang/IllegalStateException", "VM step limit");
            return false;
        }
        const RefOp op = parsed.ops[pc];
        switch (op.opcode) {
            case R_NOP: pc++; break;
            case R_MOVE: slots[op.a].bits = (uint32_t) slots[op.b].bits;
                slots[op.a].kind = K_NUM; pc++; break;
            case R_MOVE_WIDE: slots[op.a].bits = slots[op.b].bits;
                slots[op.a].kind = K_NUM; pc++; break;
            case R_MOVE_OBJECT: slots[op.a].ref = slots[op.b].ref;
                slots[op.a].kind = K_REF; pc++; break;
            case R_CONST: slots[op.a].bits = (uint32_t) op.imm;
                slots[op.a].kind = K_NUM; pc++; break;
            case R_CONST_WIDE: slots[op.a].bits = (uint64_t)(uint32_t) op.imm
                    | ((uint64_t)(uint32_t) op.target << 32u);
                slots[op.a].kind = K_NUM; pc++; break;
            case R_CONST_STRING: {
                if (op.imm < 0 || (size_t) op.imm >= parsed.strings.size()) return false;
                slots[op.a].ref = newStringUtf8(env, parsed.strings[(size_t) op.imm]);
                slots[op.a].kind = K_REF;
                if (env->ExceptionCheck()) return false;
                pc++; break;
            }
            case R_CONST_CLASS: {
                if (op.imm < 0 || (size_t) op.imm >= parsed.types.size()) return false;
                slots[op.a].ref = findClass(env, parsed.types[(size_t) op.imm]);
                slots[op.a].kind = K_REF;
                if (slots[op.a].ref == nullptr) return false;
                pc++; break;
            }
            case R_RETURN_VOID: result.isRef = false; result.bits = 0;
                result.ref = nullptr; return true;
            case R_RETURN: result.isRef = false;
                result.bits = (uint32_t) slots[op.a].bits; return true;
            case R_RETURN_WIDE: result.isRef = false;
                result.bits = slots[op.a].bits; return true;
            case R_RETURN_OBJECT: result.isRef = true;
                result.ref = slots[op.a].ref; return true;
            case R_MOVE_RESULT: slots[op.a].bits = (uint32_t) pending.bits;
                slots[op.a].kind = K_NUM; hasResult = false; pc++; break;
            case R_MOVE_RESULT_WIDE: slots[op.a].bits = pending.bits;
                slots[op.a].kind = K_NUM; hasResult = false; pc++; break;
            case R_MOVE_RESULT_OBJECT: slots[op.a].ref = pending.ref;
                slots[op.a].kind = K_REF; hasResult = false; pc++; break;
            case R_MONITOR_ENTER:
                if (env->MonitorEnter(slots[op.a].ref) != JNI_OK) return false;
                pc++; break;
            case R_MONITOR_EXIT:
                if (env->MonitorExit(slots[op.a].ref) != JNI_OK) return false;
                pc++; break;
            case R_THROW: {
                jobject throwable = slots[op.a].ref;
                if (throwable == nullptr) throwByName(env, "java/lang/NullPointerException", nullptr);
                else env->Throw(static_cast<jthrowable>(throwable));
                return false;
            }
            case R_NEG: slots[op.a].bits = (uint32_t)(0u - (uint32_t) slots[op.b].bits); pc++; break;
            case R_NOT: slots[op.a].bits = (uint32_t) ~(uint32_t) slots[op.b].bits; pc++; break;
            case R_INT_TO_BYTE: slots[op.a].bits = (uint32_t)(int32_t)(int8_t) slots[op.b].bits; pc++; break;
            case R_INT_TO_CHAR: slots[op.a].bits = (uint32_t)(uint16_t) slots[op.b].bits; pc++; break;
            case R_INT_TO_SHORT: slots[op.a].bits = (uint32_t)(int32_t)(int16_t) slots[op.b].bits; pc++; break;
            case R_ADD: slots[op.a].bits = (uint32_t) slots[op.b].bits + (uint32_t) slots[op.c].bits; pc++; break;
            case R_SUB: slots[op.a].bits = (uint32_t) slots[op.b].bits - (uint32_t) slots[op.c].bits; pc++; break;
            case R_MUL: slots[op.a].bits = (uint32_t) slots[op.b].bits * (uint32_t) slots[op.c].bits; pc++; break;
            case R_DIV: {
                int32_t divisor = (int32_t) slots[op.c].bits;
                if (divisor == 0) { throwByName(env, "java/lang/ArithmeticException", "/ by zero"); return false; }
                slots[op.a].bits = (uint32_t) javaDivInt((int32_t) slots[op.b].bits, divisor);
                pc++; break;
            }
            case R_REM: {
                int32_t divisor = (int32_t) slots[op.c].bits;
                if (divisor == 0) { throwByName(env, "java/lang/ArithmeticException", "/ by zero"); return false; }
                slots[op.a].bits = (uint32_t) javaRemInt((int32_t) slots[op.b].bits, divisor);
                pc++; break;
            }
            case R_AND: slots[op.a].bits = slots[op.b].bits & slots[op.c].bits; pc++; break;
            case R_OR: slots[op.a].bits = slots[op.b].bits | slots[op.c].bits; pc++; break;
            case R_XOR: slots[op.a].bits = slots[op.b].bits ^ slots[op.c].bits; pc++; break;
            case R_SHL: slots[op.a].bits = (uint32_t)((uint32_t) slots[op.b].bits << ((uint32_t) slots[op.c].bits & 31u)); pc++; break;
            case R_SHR: slots[op.a].bits = (uint32_t)((int32_t) slots[op.b].bits >> ((uint32_t) slots[op.c].bits & 31u)); pc++; break;
            case R_USHR: slots[op.a].bits = (uint32_t)((uint32_t) slots[op.b].bits >> ((uint32_t) slots[op.c].bits & 31u)); pc++; break;
            case R_ADD_LIT: slots[op.a].bits = (uint32_t) slots[op.b].bits + (uint32_t) op.imm; pc++; break;
            case R_RSUB_LIT: slots[op.a].bits = (uint32_t) op.imm - (uint32_t) slots[op.b].bits; pc++; break;
            case R_MUL_LIT: slots[op.a].bits = (uint32_t) slots[op.b].bits * (uint32_t) op.imm; pc++; break;
            case R_DIV_LIT: {
                int32_t divisor = op.imm;
                if (divisor == 0) { throwByName(env, "java/lang/ArithmeticException", "/ by zero"); return false; }
                slots[op.a].bits = (uint32_t) javaDivInt((int32_t) slots[op.b].bits, divisor);
                pc++; break;
            }
            case R_REM_LIT: {
                int32_t divisor = op.imm;
                if (divisor == 0) { throwByName(env, "java/lang/ArithmeticException", "/ by zero"); return false; }
                slots[op.a].bits = (uint32_t) javaRemInt((int32_t) slots[op.b].bits, divisor);
                pc++; break;
            }
            case R_AND_LIT: slots[op.a].bits = slots[op.b].bits & (uint32_t) op.imm; pc++; break;
            case R_OR_LIT: slots[op.a].bits = slots[op.b].bits | (uint32_t) op.imm; pc++; break;
            case R_XOR_LIT: slots[op.a].bits = slots[op.b].bits ^ (uint32_t) op.imm; pc++; break;
            case R_SHL_LIT: slots[op.a].bits = (uint32_t)((uint32_t) slots[op.b].bits << ((uint32_t) op.imm & 31u)); pc++; break;
            case R_SHR_LIT: slots[op.a].bits = (uint32_t)((int32_t) slots[op.b].bits >> ((uint32_t) op.imm & 31u)); pc++; break;
            case R_USHR_LIT: slots[op.a].bits = (uint32_t)((uint32_t) slots[op.b].bits >> ((uint32_t) op.imm & 31u)); pc++; break;
            case R_NEG_LONG: slots[op.a].bits = 0u - slots[op.b].bits; pc++; break;
            case R_NOT_LONG: slots[op.a].bits = ~slots[op.b].bits; pc++; break;
            case R_ADD_LONG: slots[op.a].bits = slots[op.b].bits + slots[op.c].bits; pc++; break;
            case R_SUB_LONG: slots[op.a].bits = slots[op.b].bits - slots[op.c].bits; pc++; break;
            case R_MUL_LONG: slots[op.a].bits = slots[op.b].bits * slots[op.c].bits; pc++; break;
            case R_DIV_LONG: {
                int64_t divisor = (int64_t) slots[op.c].bits;
                if (divisor == 0) { throwByName(env, "java/lang/ArithmeticException", "/ by zero"); return false; }
                slots[op.a].bits = (uint64_t) javaDivLong((int64_t) slots[op.b].bits, divisor);
                pc++; break;
            }
            case R_REM_LONG: {
                int64_t divisor = (int64_t) slots[op.c].bits;
                if (divisor == 0) { throwByName(env, "java/lang/ArithmeticException", "/ by zero"); return false; }
                slots[op.a].bits = (uint64_t) javaRemLong((int64_t) slots[op.b].bits, divisor);
                pc++; break;
            }
            case R_AND_LONG: slots[op.a].bits = slots[op.b].bits & slots[op.c].bits; pc++; break;
            case R_OR_LONG: slots[op.a].bits = slots[op.b].bits | slots[op.c].bits; pc++; break;
            case R_XOR_LONG: slots[op.a].bits = slots[op.b].bits ^ slots[op.c].bits; pc++; break;
            case R_SHL_LONG: slots[op.a].bits = slots[op.b].bits << ((uint32_t) slots[op.c].bits & 63u); pc++; break;
            case R_SHR_LONG: slots[op.a].bits = (uint64_t)((int64_t) slots[op.b].bits >> ((uint32_t) slots[op.c].bits & 63u)); pc++; break;
            case R_USHR_LONG: slots[op.a].bits = slots[op.b].bits >> ((uint32_t) slots[op.c].bits & 63u); pc++; break;
            case R_CMP_LONG: {
                int64_t lhs = (int64_t) slots[op.b].bits, rhs = (int64_t) slots[op.c].bits;
                slots[op.a].bits = (uint32_t)((lhs > rhs) - (lhs < rhs)); pc++; break;
            }
            case R_INT_TO_LONG: slots[op.a].bits = (uint64_t)(int64_t)(int32_t) slots[op.b].bits; pc++; break;
            case R_LONG_TO_INT: slots[op.a].bits = (uint32_t) slots[op.b].bits; pc++; break;
            case R_NEG_FLOAT: slots[op.a].bits = bitsFromFloat(-floatFromBits((uint32_t) slots[op.b].bits)); pc++; break;
            case R_ADD_FLOAT: slots[op.a].bits = bitsFromFloat(floatFromBits((uint32_t) slots[op.b].bits) + floatFromBits((uint32_t) slots[op.c].bits)); pc++; break;
            case R_SUB_FLOAT: slots[op.a].bits = bitsFromFloat(floatFromBits((uint32_t) slots[op.b].bits) - floatFromBits((uint32_t) slots[op.c].bits)); pc++; break;
            case R_MUL_FLOAT: slots[op.a].bits = bitsFromFloat(floatFromBits((uint32_t) slots[op.b].bits) * floatFromBits((uint32_t) slots[op.c].bits)); pc++; break;
            case R_DIV_FLOAT: slots[op.a].bits = bitsFromFloat(floatFromBits((uint32_t) slots[op.b].bits) / floatFromBits((uint32_t) slots[op.c].bits)); pc++; break;
            case R_REM_FLOAT: slots[op.a].bits = bitsFromFloat(std::fmod(floatFromBits((uint32_t) slots[op.b].bits), floatFromBits((uint32_t) slots[op.c].bits))); pc++; break;
            case R_CMPL_FLOAT: slots[op.a].bits = (uint32_t) compareFloat(floatFromBits((uint32_t) slots[op.b].bits), floatFromBits((uint32_t) slots[op.c].bits), false); pc++; break;
            case R_CMPG_FLOAT: slots[op.a].bits = (uint32_t) compareFloat(floatFromBits((uint32_t) slots[op.b].bits), floatFromBits((uint32_t) slots[op.c].bits), true); pc++; break;
            case R_INT_TO_FLOAT: slots[op.a].bits = bitsFromFloat((float)(int32_t) slots[op.b].bits); pc++; break;
            case R_LONG_TO_FLOAT: slots[op.a].bits = bitsFromFloat((float)(int64_t) slots[op.b].bits); pc++; break;
            case R_FLOAT_TO_INT: slots[op.a].bits = (uint32_t) javaFloatToInt(floatFromBits((uint32_t) slots[op.b].bits)); pc++; break;
            case R_FLOAT_TO_LONG: slots[op.a].bits = (uint64_t) javaFloatToLong(floatFromBits((uint32_t) slots[op.b].bits)); pc++; break;
            case R_FLOAT_TO_DOUBLE: slots[op.a].bits = bitsFromDouble((double) floatFromBits((uint32_t) slots[op.b].bits)); pc++; break;
            case R_NEG_DOUBLE: slots[op.a].bits = bitsFromDouble(-doubleFromBits(slots[op.b].bits)); pc++; break;
            case R_ADD_DOUBLE: slots[op.a].bits = bitsFromDouble(doubleFromBits(slots[op.b].bits) + doubleFromBits(slots[op.c].bits)); pc++; break;
            case R_SUB_DOUBLE: slots[op.a].bits = bitsFromDouble(doubleFromBits(slots[op.b].bits) - doubleFromBits(slots[op.c].bits)); pc++; break;
            case R_MUL_DOUBLE: slots[op.a].bits = bitsFromDouble(doubleFromBits(slots[op.b].bits) * doubleFromBits(slots[op.c].bits)); pc++; break;
            case R_DIV_DOUBLE: slots[op.a].bits = bitsFromDouble(doubleFromBits(slots[op.b].bits) / doubleFromBits(slots[op.c].bits)); pc++; break;
            case R_REM_DOUBLE: slots[op.a].bits = bitsFromDouble(std::fmod(doubleFromBits(slots[op.b].bits), doubleFromBits(slots[op.c].bits))); pc++; break;
            case R_CMPL_DOUBLE: slots[op.a].bits = (uint32_t) compareDouble(doubleFromBits(slots[op.b].bits), doubleFromBits(slots[op.c].bits), false); pc++; break;
            case R_CMPG_DOUBLE: slots[op.a].bits = (uint32_t) compareDouble(doubleFromBits(slots[op.b].bits), doubleFromBits(slots[op.c].bits), true); pc++; break;
            case R_INT_TO_DOUBLE: slots[op.a].bits = bitsFromDouble((double)(int32_t) slots[op.b].bits); pc++; break;
            case R_LONG_TO_DOUBLE: slots[op.a].bits = bitsFromDouble((double)(int64_t) slots[op.b].bits); pc++; break;
            case R_DOUBLE_TO_INT: slots[op.a].bits = (uint32_t) javaDoubleToInt(doubleFromBits(slots[op.b].bits)); pc++; break;
            case R_DOUBLE_TO_LONG: slots[op.a].bits = (uint64_t) javaDoubleToLong(doubleFromBits(slots[op.b].bits)); pc++; break;
            case R_DOUBLE_TO_FLOAT: slots[op.a].bits = bitsFromFloat((float) doubleFromBits(slots[op.b].bits)); pc++; break;
            case R_GOTO: pc = op.target; break;
            case R_IF_EQZ: case R_IF_NEZ: case R_IF_LTZ: case R_IF_GEZ:
            case R_IF_GTZ: case R_IF_LEZ: {
                bool zero = slots[op.a].kind == K_REF ? slots[op.a].ref == nullptr
                                                      : (uint32_t) slots[op.a].bits == 0;
                int32_t value = (int32_t) slots[op.a].bits;
                bool take;
                if (op.opcode == R_IF_EQZ) take = zero;
                else if (op.opcode == R_IF_NEZ) take = !zero;
                else if (op.opcode == R_IF_LTZ) take = value < 0;
                else if (op.opcode == R_IF_GEZ) take = value >= 0;
                else if (op.opcode == R_IF_GTZ) take = value > 0;
                else take = value <= 0;
                pc = take ? op.target : pc + 1;
                break;
            }
            case R_IF_EQ: case R_IF_NE: case R_IF_LT: case R_IF_GE: case R_IF_GT: case R_IF_LE: {
                bool take;
                if (slots[op.a].kind == K_REF && slots[op.b].kind == K_REF) {
                    bool same = env->IsSameObject(slots[op.a].ref, slots[op.b].ref);
                    take = (op.opcode == R_IF_EQ) ? same : !same;
                } else {
                    int32_t lhs = (int32_t) slots[op.a].bits, rhs = (int32_t) slots[op.b].bits;
                    if (op.opcode == R_IF_EQ) take = lhs == rhs;
                    else if (op.opcode == R_IF_NE) take = lhs != rhs;
                    else if (op.opcode == R_IF_LT) take = lhs < rhs;
                    else if (op.opcode == R_IF_GE) take = lhs >= rhs;
                    else if (op.opcode == R_IF_GT) take = lhs > rhs;
                    else take = lhs <= rhs;
                }
                pc = take ? op.target : pc + 1;
                break;
            }
            case R_CHECK_CAST: {
                if (slots[op.a].ref == nullptr) { pc++; break; }
                if (op.imm < 0 || (size_t) op.imm >= parsed.types.size()) return false;
                jclass cls = findClass(env, parsed.types[(size_t) op.imm]);
                if (cls == nullptr) return false;
                if (!env->IsInstanceOf(slots[op.a].ref, cls)) {
                    env->DeleteLocalRef(cls);
                    throwByName(env, "java/lang/ClassCastException", parsed.types[(size_t) op.imm].c_str());
                    return false;
                }
                env->DeleteLocalRef(cls);
                pc++; break;
            }
            case R_INSTANCE_OF: {
                if (op.imm < 0 || (size_t) op.imm >= parsed.types.size()) return false;
                jclass cls = findClass(env, parsed.types[(size_t) op.imm]);
                if (cls == nullptr) return false;
                slots[op.a].bits = env->IsInstanceOf(slots[op.b].ref, cls) ? 1u : 0u;
                slots[op.a].kind = K_NUM;
                env->DeleteLocalRef(cls);
                pc++; break;
            }
            case R_NEW_INSTANCE: {
                if (op.imm < 0 || (size_t) op.imm >= parsed.types.size()) return false;
                jclass cls = findClass(env, parsed.types[(size_t) op.imm]);
                if (cls == nullptr) return false;
                slots[op.a].ref = cls;
                slots[op.a].kind = K_PENDING;
                pc++; break;
            }
            case R_NEW_ARRAY: {
                if (op.imm < 0 || (size_t) op.imm >= parsed.types.size()) return false;
                jint length = (jint) static_cast<uint32_t>(slots[op.b].bits);
                if (length < 0) {
                    throwByName(env, "java/lang/NegativeArraySizeException", nullptr);
                    return false;
                }
                slots[op.a].ref = newArray(env, parsed.types[(size_t) op.imm], length);
                slots[op.a].kind = K_REF;
                if (env->ExceptionCheck() || slots[op.a].ref == nullptr) return false;
                pc++; break;
            }
            case R_ARRAY_LENGTH: {
                if (slots[op.b].ref == nullptr) {
                    throwByName(env, "java/lang/NullPointerException", nullptr);
                    return false;
                }
                slots[op.a].bits = (uint32_t) env->GetArrayLength(
                        reinterpret_cast<jarray>(slots[op.b].ref));
                slots[op.a].kind = K_NUM;
                pc++; break;
            }
            case R_AGET: {
                Slot value;
                if (!getArray(env, parsed, op, slots.data(), value)) return false;
                slots[op.a] = value;
                pc++; break;
            }
            case R_APUT:
                if (!putArray(env, op, slots.data())) return false;
                pc++; break;
            case R_IGET: case R_IPUT: case R_SGET: case R_SPUT: {
                if (op.imm < 0 || (size_t) op.imm >= parsed.fields.size()) return false;
                const FieldRef &field = parsed.fields[(size_t) op.imm];
                bool isStatic = op.opcode == R_SGET || op.opcode == R_SPUT;
                bool isPut = op.opcode == R_IPUT || op.opcode == R_SPUT;
                jobject object = isStatic ? nullptr : slots[op.b].ref;
                Slot value;
                if (isPut) {
                    value = slots[op.a];
                    if (!fieldAccess(env, field, isStatic, true, object, value)) return false;
                } else {
                    if (!fieldAccess(env, field, isStatic, false, object, value)) return false;
                    slots[op.a] = value;
                }
                pc++; break;
            }
            case R_INVOKE_STATIC: case R_INVOKE_DIRECT: case R_INVOKE_VIRTUAL:
            case R_INVOKE_SUPER: case R_INVOKE_INTERFACE:
            case R_INVOKE_STATIC_RANGE: case R_INVOKE_DIRECT_RANGE:
            case R_INVOKE_VIRTUAL_RANGE: case R_INVOKE_SUPER_RANGE:
            case R_INVOKE_INTERFACE_RANGE: {
                if (op.imm < 0 || (size_t) op.imm >= parsed.methods.size()) return false;
                MethodRef &method = parsed.methods[(size_t) op.imm];
                bool isStatic = isStaticInvoke(op.opcode);
                bool range = isRangeInvoke(op.opcode);
                int total = 0;
                for (const std::string &arg : method.args) total += registerWidth(arg);
                if (!isStatic) total += 1;
                uint8_t regs[5] = {op.a, op.b, op.c, op.d, op.e};
                if (!range && total > 5) return false;
                auto regAt = [&](int index) -> uint8_t {
                    return range ? static_cast<uint8_t>(op.a + index) : regs[index];
                };
                jclass cls = findClass(env, method.cls);
                if (cls == nullptr) return false;
                std::string descriptor = "(" + method.params + ")" + method.ret;
                jmethodID mid = isStatic
                        ? env->GetStaticMethodID(cls, method.name.c_str(), descriptor.c_str())
                        : env->GetMethodID(cls, method.name.c_str(), descriptor.c_str());
                if (env->ExceptionCheck() || mid == nullptr) {
                    env->DeleteLocalRef(cls);
                    return false;
                }
                std::vector<jvalue> jargs(method.args.size());
                int index = isStatic ? 0 : 1;
                int firstParam = regAt(index);
                (void) firstParam;
                for (size_t i = 0; i < method.args.size(); ++i) {
                    const std::string &type = method.args[i];
                    uint8_t r = regAt(index);
                    if (isReference(type)) {
                        jargs[i].l = slots[r].ref;
                        index += 1;
                    } else if (type == "J") {
                        jargs[i].j = (jlong) slots[r].bits;
                        index += 2;
                    } else if (type == "D") {
                        jargs[i].d = doubleFromBits(slots[r].bits);
                        index += 2;
                    } else if (type == "F") {
                        jargs[i].f = floatFromBits((uint32_t) slots[r].bits);
                        index += 1;
                    } else {
                        jargs[i].i = (jint) static_cast<uint32_t>(slots[r].bits);
                        index += 1;
                    }
                }
                jobject receiver = isStatic ? nullptr : slots[regAt(0)].ref;

                if (op.opcode == R_INVOKE_DIRECT && method.name == "<init>"
                        && slots[regAt(0)].kind == K_PENDING) {
                    jclass pending = static_cast<jclass>(slots[regAt(0)].ref);
                    jobject created = env->NewObjectA(pending, mid, jargs.data());
                    env->DeleteLocalRef(cls);
                    if (env->ExceptionCheck()) return false;
                    slots[regAt(0)].ref = created;
                    slots[regAt(0)].kind = K_REF;
                    hasResult = false;
                    pc++; break;
                }

                switch (program.returnType == RET_VOID ? RET_VOID : 0) {
                    default: break;
                }
                if (method.ret == "V") {
                    if (isStatic) env->CallStaticVoidMethodA(cls, mid, jargs.data());
                    else if (isDirectInvoke(op.opcode)) env->CallNonvirtualVoidMethodA(receiver, cls, mid, jargs.data());
                    else env->CallVoidMethodA(receiver, mid, jargs.data());
                    hasResult = false;
                } else if (method.ret == "J") {
                    jlong value;
                    if (isStatic) value = env->CallStaticLongMethodA(cls, mid, jargs.data());
                    else if (isDirectInvoke(op.opcode)) value = env->CallNonvirtualLongMethodA(receiver, cls, mid, jargs.data());
                    else value = env->CallLongMethodA(receiver, mid, jargs.data());
                    pending.bits = (uint64_t) value; pending.isRef = false; hasResult = true;
                } else if (method.ret == "D") {
                    jdouble value;
                    if (isStatic) value = env->CallStaticDoubleMethodA(cls, mid, jargs.data());
                    else if (isDirectInvoke(op.opcode)) value = env->CallNonvirtualDoubleMethodA(receiver, cls, mid, jargs.data());
                    else value = env->CallDoubleMethodA(receiver, mid, jargs.data());
                    pending.bits = bitsFromDouble(value); pending.isRef = false; hasResult = true;
                } else if (method.ret == "F") {
                    jfloat value;
                    if (isStatic) value = env->CallStaticFloatMethodA(cls, mid, jargs.data());
                    else if (isDirectInvoke(op.opcode)) value = env->CallNonvirtualFloatMethodA(receiver, cls, mid, jargs.data());
                    else value = env->CallFloatMethodA(receiver, mid, jargs.data());
                    pending.bits = bitsFromFloat(value); pending.isRef = false; hasResult = true;
                } else if (method.ret == "I" || method.ret == "Z" || method.ret == "B"
                        || method.ret == "C" || method.ret == "S") {
                    jint value;
                    if (isStatic) value = env->CallStaticIntMethodA(cls, mid, jargs.data());
                    else if (isDirectInvoke(op.opcode)) value = env->CallNonvirtualIntMethodA(receiver, cls, mid, jargs.data());
                    else value = env->CallIntMethodA(receiver, mid, jargs.data());
                    pending.bits = (uint32_t) value; pending.isRef = false; hasResult = true;
                } else {
                    jobject value;
                    if (isStatic) value = env->CallStaticObjectMethodA(cls, mid, jargs.data());
                    else if (isDirectInvoke(op.opcode)) value = env->CallNonvirtualObjectMethodA(receiver, cls, mid, jargs.data());
                    else value = env->CallObjectMethodA(receiver, mid, jargs.data());
                    pending.ref = value; pending.isRef = true; hasResult = true;
                }
                env->DeleteLocalRef(cls);
                if (env->ExceptionCheck()) return false;
                (void) hasResult;
                pc++; break;
            }
            default:
                return false;
        }
    }
    throwByName(env, "java/lang/IllegalStateException", "VM fell off program");
    return false;
}

} // namespace

void refVmSetClassLoader(JNIEnv *env, jobject loader) {
    if (env == nullptr || loader == nullptr) return;
    std::lock_guard<std::mutex> guard(g_loader_mutex);
    jobject global = env->NewGlobalRef(loader);
    if (global == nullptr) return;
    if (g_app_loader != nullptr) env->DeleteGlobalRef(g_app_loader);
    g_app_loader = global;
}

void loadRefVm(JNIEnv *env) {
    std::lock_guard<std::mutex> guard(g_ref_load_mutex);
    if (g_ref_load_attempted) return;
    g_ref_load_attempted = true;
    initCache(env);

    void *apk = nullptr;
    size_t apkSize = 0;
    load_package(env, &apk, &apkSize);
    if (apk == nullptr || apkSize == 0) return;

    auto entry = read_zip_file_entry(apk, apkSize, AY_OBFUSCATE("assets/Parallax.vmr"));
    if (!entry.has_value()) {
        unload_package(apk, apkSize);
        return;
    }
    g_ref_payload_present = true;
    auto [entryData, entrySize] = entry.value();
    std::unique_ptr<uint8_t[]> entryOwner(entryData);

    bool ok = false;
    do {
        if (entrySize <= kEnvelopeHeader + 16 || entrySize > kMaxPayload) break;
        if (std::memcmp(entryData, "PVM5", 4) != 0) break;
        uint32_t rawSize = be32(entryData + 4);
        if (rawSize == 0 || rawSize > kMaxPayload) break;
        const char *buildKey = AY_OBFUSCATE(PARALLAX_BUILD_KEY);
        std::string label = std::string(AY_OBFUSCATE("Parallax/refvm/encryption/v1/")) + buildKey;
        std::vector<uint8_t> key = hmac_sha256(PARALLAX_UNKNOWN_DATA, 16,
                reinterpret_cast<const uint8_t *>(label.data()), label.size());
        if (key.size() != 32) break;
        std::string aadText = std::string(AY_OBFUSCATE("Parallax/refvm/payload/v1/"))
                + std::to_string(rawSize);
        std::vector<uint8_t> raw = aes_gcm_decrypt(key.data(), 256, entryData + 8, 12,
                reinterpret_cast<const uint8_t *>(aadText.data()), aadText.size(),
                entryData + kEnvelopeHeader, entrySize - kEnvelopeHeader);
        secure_zero(key.data(), key.size());
        if (raw.size() != rawSize) {
            secure_zero(raw.data(), raw.size());
            break;
        }
        ok = parsePayload(raw);
        secure_zero(raw.data(), raw.size());
    } while (false);

    unload_package(apk, apkSize);
    if (!ok) refTamper();
}

jobject highValueVmRefHvu(JNIEnv *env, jclass, jint methodId, jobjectArray args) {
    loadRefVm(env);
    if (!g_ref_payload_present) return nullptr;
    auto it = g_ref_programs.find(static_cast<uint32_t>(methodId));
    if (it == g_ref_programs.end()) {
        refTamper();
        return nullptr;
    }
    RefProgram &program = it->second;
    std::vector<uint8_t> key = deriveProgramKey(program.id);
    if (key.size() != 32) {
        secure_zero(key.data(), key.size());
        return nullptr;
    }
    std::vector<uint8_t> plain(program.plainSize);
    decodePlain(program, key, plain);
    secure_zero(key.data(), key.size());

    Parsed parsed;
    if (!parsePlain(plain.data(), plain.size(), parsed)) {
        secure_zero(plain.data(), plain.size());
        refTamper();
        return nullptr;
    }
    secure_zero(plain.data(), plain.size());

    if (env->PushLocalFrame(1024) != 0) return nullptr;
    ExecResult result;
    bool ok = execute(env, program, parsed, args, result);
    if (!ok) {
        env->PopLocalFrame(nullptr);
        return nullptr;
    }
    if (result.isRef) {
        return env->PopLocalFrame(result.ref);
    }
    uint64_t bits = result.bits;
    uint8_t returnType = program.returnType;
    env->PopLocalFrame(nullptr);
    if (returnType == RET_VOID) return nullptr;
    if (returnType == RET_INT) return boxInt(env, (jint) static_cast<uint32_t>(bits));
    if (returnType == RET_LONG) return boxLong(env, (jlong) bits);
    if (returnType == RET_FLOAT) return boxFloat(env, floatFromBits((uint32_t) bits));
    if (returnType == RET_DOUBLE) return boxDouble(env, doubleFromBits(bits));
    return nullptr;
}

extern "C" JNIEXPORT jobject JNICALL
Java_Parallax_Enc_CrackWarTeamMC_hvu(JNIEnv *env, jclass cls, jint methodId, jobjectArray args) {
    return highValueVmRefHvu(env, cls, methodId, args);
}
