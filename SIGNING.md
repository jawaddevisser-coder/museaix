# MuseAIX Android release signing

The release keystore is **not** in this repository and must never be
committed. Only the logic that reads local signing configuration is
committed (`scripts/sync-android-resources.mjs`, which patches the
generated `src-tauri/gen/android/app/build.gradle.kts` on every build,
including after a fresh `tauri android init`).

## Local layout (outside the repo)

Create a `signing/` folder **next to** the `app/` working tree (or point
the `MUSEAIX_SIGNING_PROPERTIES` environment variable at a properties
file anywhere else):

```text
signing/                        (chmod 700, outside the repo)
  museaix-release.keystore      (chmod 600)
  keystore-password.txt         (chmod 600, password only)
  keystore.properties           (chmod 600, no password inside)
```

`keystore.properties` (see `keystore.properties.example`):

```properties
storeFile=museaix-release.keystore
storePasswordFile=keystore-password.txt
keyAlias=museaix
keyPasswordFile=keystore-password.txt
```

Paths in the properties file are resolved relative to that file.
Plain `storePassword` / `keyPassword` properties are also accepted by
the build logic, but keeping passwords only in separate chmod-600
files is the documented setup.

Generate a keystore (example; use a strong random password stored
only in `keystore-password.txt`):

```bash
keytool -genkeypair -keystore signing/museaix-release.keystore \
  -storetype PKCS12 -alias museaix -keyalg RSA -keysize 4096 \
  -validity 10000 -dname "CN=MuseAIX, O=MuseAIX" \
  -storepass:file signing/keystore-password.txt \
  -keypass:file signing/keystore-password.txt
```

## Build a signed release APK (arm64)

```bash
npm run tauri -- android build --apk --ci --target aarch64
```

(no `--debug`). If no signing properties file is found, Gradle logs a
warning and the release APK is unsigned — check the signer with
`apksigner verify --print-certs <apk>` before distributing anything;
it must not be the Android Debug certificate.

## Backup warning

Back up the whole `signing/` folder to a safe place outside the build
machine. Once a build signed with this keystore has been distributed,
losing the keystore or its password means installed users can never
update to a newer build signed with a different key. Before the first
distribution the keystore can still be regenerated.
