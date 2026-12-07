# NoDexParallaxDPT — ParallaxDPT Ultra Security Engine

Android DEX/native protection processor. It hollows out DEX method bodies, seals them
in an authenticated payload, and restores them at runtime through the packaged native
shell. APK and AAB inputs are supported.

This repository is the processor (`parallax`) plus the runtime shell (`shell`). It does
not bundle or integrate any other packing framework.

## Defaults (non-negotiable)

| Setting | Default |
|---|---|
| Protection profile | `ULTRA` |
| Application protection | enabled |
| Existing DEX protection | enabled |
| Existing native VM protection | enabled |
| Cryptographic integrity | enabled |
| Application payload integrity | enabled |
| Native security hardening | enabled |
| Sensitive-data protection | enabled |
| Secure memory management | enabled |
| Keystore.jks signature lock | **disabled** |
| Backend integration | disabled (optional) |
| Google Play Integrity | disabled (optional) |
| Offline operation | supported |
| Destructive security responses | prohibited |

Every independent protection mechanism works with signature locking off. Keystore.jks is
never required by default, and the bundled debug keystore is never used as a trusted
production signing identity.

## Quick start

```shell
./gradlew :shell:assembleRelease :parallax:jar
cd executable
java -jar parallax.jar -f /path/to/app.apk -o /path/to/output
```

The output is signed with the supplied protect-config keystore when configured; otherwise
the bundled **debug** key is used for convenience only. Use `-x` to emit an unsigned APK
and sign it yourself.

## Protection profiles

| Profile | Meaning |
|---|---|
| `STANDARD` | Production-safe, lowest overhead. Payload authentication and DEX/VM protection stay on. |
| `ADVANCED` | Existing DEX/VM protection, authenticated payloads, enhanced integrity validation, native hardening. |
| `ULTRA` (default) | All supported production controls, strict payload validation, sensitive-data minimization. |

Select with `--protection-profile ULTRA|ADVANCED|STANDARD`. Unknown values fall back to
`ULTRA`. Destructive responses cannot be enabled in any profile.

## Two signature modes

### Mode A — no keystore lock (default)

```
java -jar parallax.jar -f app.apk -o out            # --keystore-lock=false is implicit
```

- No Keystore.jks requirement. No certificate is embedded in protection metadata.
- Sign the result with any credentials you choose (or with `-x`, then sign externally).
- All DEX/VM/hardening/integrity protections remain active.
- `--verify-sign` alone does not enable verification in this mode; it needs Mode B.

### Mode B — optional keystore lock

```
java -jar parallax.jar -f app.apk -o out \
  --keystore-lock=true \
  --keystore /secure/path/release.jks \
  --key-alias release \
  --authorized-sign <sha256-of-play-distribution-cert>
```

Credentials (`storepass`, `keypass`) come from the protect-config file, never from the
command line, and are never written into the protected application. The certificate
SHA-256 is placed inside the authenticated protection config and verified at runtime.

- Missing/invalid keystore, bad alias or unreadable certificate **aborts protection** —
  locked mode never silently downgrades to unlocked mode.
- `--authorized-sign` accepts additional 64-hex digests for certificate rotation or
  Google Play App Signing distribution certificates. Repeatable as a comma-separated list.
- Leave a locked-mode final artifact signed by the locked certificate (or an authorized
  rotation/distribution certificate). Signing with an unrelated certificate will trip
  runtime signature verification.

## Protect config

```json
{
  "shellPkgName": "<random>",
  "keystoreLock": false,
  "protection": { "profile": "ULTRA" },
  "signature": {
    "keystore": "/secure/path/release.jks",
    "alias": "release",
    "storepass": "<from secret store>",
    "keypass": "<from secret store>"
  },
  "authorized_sign_sha256": []
}
```

Pass with `-c config.json`. Protect-config files contain secrets; keep them out of source
control and restrict filesystem permissions.

## CLI options

```
 -f, --package-file <arg>        APK or AAB to protect
 -o, --output <arg>              Output directory
 -c, --protect-config <arg>      Protect config JSON
 -r, --rules-file <arg>          Classes to leave unprotected
 -e, --exclude-abi <arg>         Comma-separated ABI exclusions
 -K, --keep-classes              Keep matching classes in place
 -S, --smaller                   Smaller output, slightly slower startup
 -x, --no-sign                   Emit unsigned package
 -v, --version                   Version
     --debug                     Make package debuggable
     --disable-acf               Disable App Component Factory (debug only)
     --high-value-methods <arg>  Explicit VM routing rules (APK only)
     --dump-code                 Dump code items to JSON
     --noisy-log                 Verbose diagnostics
     --disable-frida-detect      Disable Frida detection at runtime
     --disable-crc-detect        Disable libc .text CRC detection
     --disable-anti-debug        Disable anti-debug detection
     --verify-sign               Legacy flag; only effective with --keystore-lock=true
     --keystore-lock <bool>      true|false, default false
     --keystore <arg>            Explicit keystore path for locked mode
     --key-alias <arg>           Keystore alias override
     --protection-profile <arg>  STANDARD|ADVANCED|ULTRA, default ULTRA
     --authorized-sign <arg>     Extra accepted certificate SHA-256 digests
```

Existing short options and behavior are preserved.

## Build and test

```shell
# Full build (requires Android SDK 36, NDK 27.0.12077973, CMake 3.31.1):
./gradlew :shell:assembleRelease :parallax:jar

# SDK-free CLI security tests and SBOM (crypto, profiles, lock config, native source invariants):
./gradlew -c settings-cli.gradle :parallax:test :parallax:generateSbom
```

The CLI harness excludes `:shell`; it never reads production keystores and never builds
native code. CI runs it before the SDK-dependent build.

## Compatibility

Verified/declared by the existing build and CI configuration:

- APK and AAB protection; multi-DEX inputs
- `armeabi-v7a` and `arm64-v8a` native shell only (x86/x86_64 excluded)
- `minSdk 21`, `compileSdk/targetSdk 36`, Android 16 / 16 KB page layout
- Custom Application classes, ComponentFactory, JNI libraries, resources

Unsupported or not guaranteed: x86/x86_64 shell binaries, dynamic-feature/split APK
delivery, and application types whose framework cannot tolerate DEX hollowing. Test your
specific app before release.

## Security limitations

- A device owner can inspect and modify anything running on their own device. Client keys,
  decrypted code and runtime checks are observable by a privileged attacker; this engine
  raises cost, it does not make analysis impossible.
- The native `.bitcode` section still uses RC4 as a legacy obfuscation cipher shared with
  the native loader. Payload and config authentication use AES-256-GCM/HMAC-SHA256. A
  future release should migrate bitcode encryption to AEAD in lockstep on both sides.
- Backend authorization and Play Integrity are optional and are **not implemented** in this
  standalone engine. Do not treat local state as a source of server-controlled privileges.
- Anti-analysis detections are non-destructive: findings latch a runtime security state and
  the Java layer warns/blocks the session. They do not delete data or damage the device.

Protection runs write `executable/vm-coverage.json`. Unsupported methods are reported with
reasons and are never counted as virtualized.

Additional reports:

- [SECURITY.md](SECURITY.md) — cryptographic report, verification status, limitations
- [VM_ARCHITECTURE.md](VM_ARCHITECTURE.md) — before/after VM and VM4 architecture
- [VM_COVERAGE.md](VM_COVERAGE.md) — coverage JSON schema and supported subset
- [ANDROID_COMPATIBILITY.md](ANDROID_COMPATIBILITY.md) — declared vs verified compatibility
- [PERFORMANCE.md](PERFORMANCE.md) — benchmark protocol (no numbers fabricated)
- [IMPLEMENTATION_CHANGELOG.md](IMPLEMENTATION_CHANGELOG.md) — file-by-file change index
