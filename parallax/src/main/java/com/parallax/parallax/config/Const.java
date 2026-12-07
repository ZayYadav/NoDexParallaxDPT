package com.parallax.parallax.config;

import com.parallax.parallax.util.StringUtils;

/**
 * @author parallax
 */
public class Const {

    public static final String OPTION_OPEN_NOISY_LOG_LONG = "noisy-log";

    public static final String OPTION_NO_SIGN_PACKAGE_LONG = "no-sign";
    public static final String OPTION_NO_SIGN_PACKAGE = "x";

    public static final String OPTION_DUMP_CODE_LONG = "dump-code";

    public static final String OPTION_INPUT_FILE = "f";
    public static final String OPTION_INPUT_FILE_LONG = "package-file";

    public static final String OPTION_DEBUGGABLE_LONG = "debug";

    public static final String OPTION_DISABLE_APP_COMPONENT_FACTORY_LONG = "disable-acf";

    public static final String OPTION_OUTPUT_PATH = "o";
    public static final String OPTION_OUTPUT_PATH_LONG = "output";

    public static final String OPTION_EXCLUDE_ABI = "e";
    public static final String OPTION_EXCLUDE_ABI_LONG = "exclude-abi";

    public static final String OPTION_VERSION = "v";
    public static final String OPTION_VERSION_LONG = "version";

    public static final String OPTION_DO_NOT_PROTECT_CLASSES_RULES = "r";
    public static final String OPTION_DO_NOT_PROTECT_CLASSES_RULES_LONG = "rules-file";

    public static final String OPTION_KEEP_CLASSES = "K";
    public static final String OPTION_KEEP_CLASSES_LONG = "keep-classes";

    public static final String OPTION_SMALLER = "S";
    public static final String OPTION_SMALLER_LONG = "smaller";

    public static final String OPTION_PROTECT_CONFIG = "c";
    public static final String OPTION_PROTECT_CONFIG_LONG = "protect-config";

    public static final String OPTION_VERIFY_SIGN = "vs";
    public static final String OPTION_VERIFY_SIGN_LONG = "verify-sign";

    // Optional signature locking. Default is false; the bundled debug keystore is never
    // used as a production signing identity or as an implicit lock source.
    public static final String OPTION_KEYSTORE_LOCK_LONG = "keystore-lock";
    public static final String OPTION_KEYSTORE_PATH_LONG = "keystore";
    public static final String OPTION_KEY_ALIAS_LONG = "key-alias";
    public static final String OPTION_PROTECTION_PROFILE_LONG = "protection-profile";
    public static final String OPTION_AUTHORIZED_SIGN_LONG = "authorized-sign";

    public static final String OPTION_DISABLE_FRIDA_DETECT_LONG = "disable-frida-detect";
    public static final String OPTION_DISABLE_CRC_DETECT_LONG = "disable-crc-detect";
    public static final String OPTION_DISABLE_ANTI_DEBUG_LONG = "disable-anti-debug";

    public static final int FLAG_DISABLE_FRIDA_DETECT = 1;
    public static final int FLAG_DISABLE_CRC_DETECT = 1 << 1;
    public static final int FLAG_DISABLE_ANTI_DEBUG = 1 << 2;

    public static final String KEY_STORE_ASSET_NAME = "parallax.jks";
    public static final String KEY_STORE_ASSET_PATH = "assets/" + KEY_STORE_ASSET_NAME;
    public static final String STORE_PASSWORD = "android";
    public static final String KEY_PASSWORD = "android";
    public static final String KEY_ALIAS = "key0";
    public static final String DEFAULT_THREAD_NAME = "parallax";

    public static final String ROOT_OF_OUT_DIR = System.getProperty("java.io.tmpdir");

    public static final short MULTI_DEX_CODE_VERSION = 2;
    public static final String RC4_KEY_SYMBOL = "PARALLAX_UNKNOWN_DATA";

    public static final String KEY_SHELL_CONFIG_STORE_NAME = "ItsParallaxBaby";
    public static final String KEY_BUILD_KEY_FILE_NAME = "build-key";
    public static final String KEY_DEXES_STORE_NAME = "i11111i111.zip";
    public static final String KEY_DEXES_STORE_UNALIGNED_NAME = "i11111i111_unaligned.zip";
    public static final String KEY_CODE_ITEM_STORE_NAME = "Parallax.love";
    public static final String KEY_LIBS_DIR_NAME = "ParallaxLoveU";

    // These are RELEASE DEX names. The shell source intentionally keeps descriptive
    // names so compile-time Java/JNI references stay type-safe; R8 emits the compact ABI.
    public static final String KEY_JNI_BASE_CLASS_NAME = "Parallax1";
    public static final String KEY_COMPONENT_FACTORY_BASE_CLASS_NAME = "Parallax2";
    public static final String KEY_GATE_BASE_CLASS_NAME = "Parallax3";

    // Source package compiled into the shell before the release rename/repackage pass.
    public static final String DEFAULT_SHELL_PACKAGE_NAME = "com/parallax/shell";
    // One canonical runtime namespace. Protected manifests, JNI descriptors, mapped shell
    // classes and the high-value VM bridge must all resolve here.
    public static final String BRANDED_SHELL_PACKAGE_NAME = "Parallax.Enc";
    public static final String SHELL_PACKAGE_NAME_AUTO = "<random>";
    public static final String RANDOM_DIR_NAME = StringUtils.generateIdentifier(16);
}
