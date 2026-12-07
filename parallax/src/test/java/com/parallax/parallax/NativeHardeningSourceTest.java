package com.parallax.parallax;

import org.junit.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/** Source-level regression checks for native memory-safety and crypto patches. */
public class NativeHardeningSourceTest {

    private static Path root() {
        Path current = Paths.get(System.getProperty("user.dir")).toAbsolutePath();
        while (current != null && !Files.isRegularFile(current.resolve("settings.gradle"))) {
            current = current.getParent();
        }
        if (current == null) {
            throw new AssertionError("cannot locate repository root");
        }
        return current;
    }

    private static String read(String path) throws IOException {
        return new String(Files.readAllBytes(root().resolve(path)), StandardCharsets.UTF_8);
    }

    @Test
    public void configReaderUnderstandsVersionedPar2AndLegacyPar1() throws IOException {
        String cpp = read("shell/src/main/cpp/parallax.cpp");
        assertTrue(cpp.contains("decrypt_config_entry"));
        assertTrue(cpp.contains("magic_v2"));
        assertTrue(cpp.contains("hkdf_sha256"));
        assertTrue(cpp.contains("aes_gcm_decrypt"));
        assertTrue(cpp.contains("magic_v1"));
        assertTrue(cpp.contains("authorized_sign_sha256"));
        assertFalse("key material must not be logged", cpp.contains("key material for config key"));
    }

    @Test
    public void mapsParsingUsesBoundedFormat() throws IOException {
        String util = read("shell/src/main/cpp/parallax_util.cpp");
        assertFalse(util.contains("%s %*llx") || util.contains("%*s %s\""));
        assertTrue(util.contains("%127s"));
        assertTrue(util.contains("load_validated_elf"));
        assertTrue(util.contains("short zip entry read"));
    }

    @Test
    public void classNameParsingIsCapacityAware() throws IOException {
        String util = read("shell/src/main/cpp/parallax_util.cpp");
        String header = read("shell/src/main/cpp/parallax_util.h");
        assertTrue(util.contains("dest_len"));
        assertTrue(header.contains("parseClassName(const char *src, char *dest, size_t dest_len)"));
    }

    @Test
    public void signatureVerificationUsesConstantTimeComparisonAndReleasesRefs() throws IOException {
        String risk = read("shell/src/main/cpp/parallax_risk.cpp");
        assertTrue(risk.contains("constant_time_equal"));
        assertTrue(risk.contains("struct LocalRefs"));
        assertTrue(risk.contains("g_signature_mutex"));
        assertTrue(risk.contains("certData == nullptr"));
    }

    @Test
    public void bootstrapRejectsTruncatedLengthAndWipesPlaintext() throws IOException {
        String bootstrap = read("shell/src/main/cpp/parallax_bootstrap.cpp");
        assertTrue(bootstrap.contains("size > INT32_MAX"));
        assertTrue(bootstrap.contains("memset(plain, 0, size)"));
        assertTrue(bootstrap.contains("memset(&state, 0, sizeof(state))"));
    }

    @Test
    public void toolchainHardeningOptionsAreGuardedAndNonDestructive() throws IOException {
        String cmake = read("shell/src/main/cpp/CMakeLists.txt");
        assertTrue(cmake.contains("PARALLAX_ENABLE_BRANCH_PROTECTION"));
        assertTrue(cmake.contains("-mbranch-protection=standard"));
        assertTrue(cmake.contains("PARALLAX_ENABLE_SANITIZERS"));
        assertTrue(cmake.contains("PARALLAX_ENABLE_CFI"));
        assertTrue(cmake.contains("-z,relro"));
        assertTrue(cmake.contains("-z,now"));
        assertTrue(cmake.contains("-z,noexecstack"));
        assertTrue(cmake.contains("-z,max-page-size=16384"));
    }

    @Test
    public void vmProgramsArePublishedOnlyAfterAuthentication() throws IOException {
        String classic = read("shell/src/main/cpp/parallax_vm.cpp");
        String vm4 = read("shell/src/main/cpp/parallax_vm4.cpp");
        assertTrue(classic.contains("std::shared_ptr<VmProgram>"));
        assertTrue(vm4.contains("std::shared_ptr<VmProgram>"));
        assertTrue(classic.contains("Only a fully authenticated"));
        assertTrue(vm4.contains("Published only after GCM authentication"));
        assertTrue(classic.contains("tamperLocked"));
        assertTrue(vm4.contains("tamperLocked"));
        assertFalse(classic.contains("g_payload_present = true;\n    auto"));
    }

    @Test
    public void nativeUleb128ParsingIsBounded() throws IOException {
        String util = read("shell/src/main/cpp/dex/dex_file.cpp");
        String hook = read("shell/src/main/cpp/parallax_hook.cpp");
        assertTrue(util.contains("available - read"));
        assertTrue(util.contains("malformed 6th continuation"));
        assertTrue(hook.contains("DexFileUtils::getFieldsSize(class_data + read, static_fields_size, available - read)"));
        String header = read("shell/src/main/cpp/dex/dex_file.h");
        assertTrue(header.contains("readFields(uint8_t *data, parallax::dex::ClassDataField *fields, uint64_t count)"));
        assertTrue(header.contains("getFieldsSize(uint8_t *data, uint64_t count)"));
        assertTrue(header.contains("readMethods(uint8_t *data, parallax::dex::ClassDataMethod *method, uint64_t count)"));
    }

    @Test
    public void watchdogAndSentinelCannotBeDuplicatedOrReadOutOfBounds() throws IOException {
        String hardening = read("shell/src/main/cpp/parallax_hardening.cpp");
        String guard = read("shell/src/main/cpp/parallax_runtime_guard.cpp");
        assertTrue(hardening.contains("started.compare_exchange_strong"));
        assertTrue(guard.contains("kSentinelBytes[64]"));
        assertFalse(guard.contains("reinterpret_cast<const uint8_t *>(address)"));
    }

    @Test
    public void runtimeSecurityStateIsActuallyRegistered() throws IOException {
        String cpp = read("shell/src/main/cpp/parallax.cpp");
        assertTrue(cpp.contains("{\"runtimeSecurityState\", \"()I\""));
    }
}
