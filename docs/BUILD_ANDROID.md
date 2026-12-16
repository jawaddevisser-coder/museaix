# BUILD_ANDROID — Build Baseline APK (Teruji 14 Desember 2026)

**Upstream:** `ldjx7/multi-agent-account-manager` 0.8.0, commit baseline `86049d670bdad731fc23c75c91815340e1fcc2c0`
**Tanggal build:** 14 Desember 2026 (selesai 16:18 UTC / 23:18 WIB)
**Persetujuan:** Jawwad, 14 Desember 2026 21:53 WIB (setelah risiko eksekusi kode build upstream dijelaskan)

> **Status: build debug APK baseline BERHASIL dari commit baseline apa adanya, tanpa mengubah source code fitur.** Yang teruji: instalasi toolchain, `npm ci`, `tauri android init`, build APK debug universal (Rust 4 ABI + sing-box Go 4 ABI + Kotlin + packaging), dan verifikasi APK dengan `aapt2`/`apksigner`. Yang **belum** teruji: install dan smoke test di emulator/perangkat (tidak ada perangkat di VM ini) — exit criteria Phase 0 PRD belum tertutup sampai smoke test dua akun (PRD Bagian 12) dilakukan di perangkat nyata.

## Hasil build

| Item | Nilai |
|---|---|
| APK | `musex-baseline-debug.apk` (salinan dari `upstream/src-tauri/gen/android/app/build/outputs/apk/universal/debug/app-universal-debug.apk`) |
| Ukuran | 1.403.747.987 byte (±1,4 GB — debug universal 4 ABI, simbol debug dipertahankan, tanpa minify) |
| SHA-256 | `68a520c3e6cb1da41870b1e8b9ce617f914b17f89514ca2189828610449cbcbe` |
| Package | `com.ldjx.accountmanager` |
| versionCode / versionName | `8000` / `0.8.0` |
| minSdk / targetSdk / compileSdk | 24 / 37 / 37 |
| Label aplikasi | `Diehao` |
| Native code | `arm64-v8a`, `armeabi-v7a`, `x86`, `x86_64` — tiap ABI berisi `libmulti_agent_account_manager_lib.so` (Rust) dan `libdiehao_sing_box.so` (Go sing-box) |
| Signing | Android Debug (skema v2 terverifikasi `apksigner`; sertifikat `CN=Android Debug`) — bukan signing rilis |
| Manifest final | `debuggable=true` (build debug), `usesCleartextTraffic=true`, `extractNativeLibs=false`, `networkSecurityConfig` terpasang; **tidak ada** `allowBackup` (default true), tidak ada `dataExtractionRules`/`fullBackupContent` |
| Izin (manifest final) | `INTERNET`, `ACCESS_NETWORK_STATE`, `REQUEST_INSTALL_PACKAGES`, `CAMERA`, `RECORD_AUDIO`, `MODIFY_AUDIO_SETTINGS`, `WRITE_EXTERNAL_STORAGE` (maxSdk 28), `READ_EXTERNAL_STORAGE`, `RECEIVE_BOOT_COMPLETED`, `WAKE_LOCK`, `POST_NOTIFICATIONS`, `com.ldjx.accountmanager.DYNAMIC_RECEIVER_NOT_EXPORTED_PERMISSION` |

Catatan: ukuran 1,4 GB adalah konsekuensi build debug universal upstream (`keepDebugSymbols` semua ABI, `isJniDebuggable=true`, minify mati). Bukan ukuran rilis; build rilis per-ABI/AAB akan jauh lebih kecil.

## Toolchain yang terinstal dan teruji

Semua di bawah `~/workspace/telegram-markas/musex/toolchain/` (persisten, bukan `/usr/local`). Instalasi: `toolchain/install.sh`; environment: `source toolchain/env.sh`.

| Komponen | Versi persis | Catatan |
|---|---|---|
| Node.js / npm | v24.22.1 / 10.9.4 | Sudah ada di VM; CI upstream memakai Node 22, README mensyaratkan 22+ |
| JDK | Temurin 17.0.21.1+2 (`openjdk 17.0.21.1 2026-11-17`) | Sama mayor dengan CI (Temurin 17) |
| Go | 1.25.14 linux/amd64 | Sengaja seri 1.25.x seperti CI, bukan Go terbaru |
| Rust / Cargo | rustc 1.100.1, cargo 1.100.1 (stable, via rustup) | CI tidak mempin Rust; versi ini yang terbukti berhasil — pin untuk fork |
| Target Rust | `aarch64-linux-android`, `armv7-linux-androideabi`, `i686-linux-android`, `x86_64-linux-android`, `x86_64-unknown-linux-gnu` | |
| Android cmdline-tools | 11076708 (`sdkmanager` 12.0) | |
| Android SDK | `platforms;android-36` rev 2, `platforms;android-37.0` rev 2, `build-tools;37.0.0`, `platform-tools 37.0.3`, `ndk;28.2.13676358` | AGP juga mengunduh sendiri `build-tools;36.0.0` saat build |
| Gradle (wrapper hasil generate) | 9.6.1 | Kotlin 2.3.21, Groovy 4.0.32 |
| AGP / Kotlin Gradle plugin | 9.3.1 / 2.2.10 (classpath `gen/android/build.gradle.kts`) | Plugin `compileSdk 36`, aplikasi `compileSdk 37` |

## Perintah yang benar-benar dijalankan

Skrip reproduksi: `~/workspace/telegram-markas/musex/build-baseline.sh` (log di `logs/build-baseline-*.log`; percobaan sukses = `build-baseline-6.log`, total ±33 menit termasuk unduhan dependency; Rust aarch64 saja 6m51s pada percobaan pertama, x86_64 12m00s).

```bash
source ~/workspace/telegram-markas/musex/toolchain/env.sh
cd ~/workspace/telegram-markas/musex/upstream

# A. Dependency frontend dari lockfile
npm ci

# B. Unduh crate Rust lebih dulu (lewat proxy VM)
(cd src-tauri && cargo fetch)

# C. Unduh modul Go sing-box lebih dulu (lewat proxy VM)
(cd src-tauri/mobile-sing-box && go mod download)

# D. Generate proyek Android (src-tauri/gen/android, tidak ter-commit upstream)
npm run tauri -- android init --ci --skip-targets-install

# E. Cek Gradle wrapper
(cd src-tauri/gen/android && ./gradlew --version)   # tanpa env proxy, lihat catatan VM

# F. Build APK debug universal (tanpa env proxy; cargo/go offline dari cache B/C)
CARGO_NET_OFFLINE=true GOPROXY=off \
  npm run tauri -- android build --debug --apk --ci
# Hasil: src-tauri/gen/android/app/build/outputs/apk/universal/debug/app-universal-debug.apk
```

`CARGO_BUILD_JOBS=2` dan `org.gradle.workers.max=2` dipakai karena RAM VM 7,8 GB sebagian besar terpakai (tersedia sering <1 GB selama build); heap Gradle 2 GB. Build tetap selesai tanpa OOM.

Tidak ada source code upstream yang diubah, tidak ada commit/push/fork, tidak ada keystore rilis. Yang berubah hanya file hasil generate (`src-tauri/gen/android`, `src-tauri/target`, `node_modules`) dan konfigurasi environment di `toolchain/` (lihat catatan VM).

## Error yang ditemui dan cara mengatasinya (khusus VM Muse)

Semua error berikut adalah kekhasan jaringan VM ini (egress terintersepsi proxy + CA khusus), **bukan** cacat upstream. Di mesin/CI normal, langkah A–F di atas seharusnya berjalan tanpa workaround ini.

1. **Java tidak percaya CA egress** → dibuat `toolchain/java-truststore.jks` (salinan cacerts JDK + CA egress) dan dipakai lewat `-Djavax.net.ssl.trustStore=...` di `JAVA_OPTS`/`GRADLE_OPTS`. Sengaja bukan `JAVA_TOOL_OPTIONS` karena JVM mencetak isinya (akan membocorkan kredensial proxy).
2. **Proxy HTTP dari Java selalu reset** (`SocketException: Connection reset` saat tunneling, termasuk dengan autentikasi) → proses Java (sdkmanager, Gradle) dijalankan **tanpa** env `*_proxy` dan koneksi langsung + truststore di atas; itu berhasil untuk dl.google.com, repo.maven.apache.org, maven.google.com, services.gradle.org. Unduhan npm/cargo/go tetap lewat proxy (tahap A–C), lalu tahap F `CARGO_NET_OFFLINE=true GOPROXY=off`.
3. **Distribusi Gradle wrapper gagal unduh dari Java** (SSL handshake reset) → `gradle-9.6.1-bin.zip` diunduh via curl (proxy) dan disemai ke cache wrapper `$GRADLE_USER_HOME/wrapper/dists/...` (dilakukan otomatis `build-baseline.sh`).
4. **Daemon Gradle tidak bisa dihubungi** (koneksi loopback dari klien Java ditutup lapisan egress; daemon jalan tapi klien tidak pernah tersambung) → Gradle dijalankan **in-process**: `org.gradle.daemon=false` di `$GRADLE_USER_HOME/gradle.properties`, dengan `org.gradle.jvmargs` persis sama dengan argumen JVM klien gradlew (termasuk `--add-opens`/`--add-exports` yang biasa ditambahkan launcher daemon dan `-javaagent` instrumentation agent). Tanpa `--add-opens`, configuration cache gagal serialisasi (`SerializedLambda.capturedArgs`); tanpa agent, Gradle menolak mode in-process ("Agent status is different"). Kotlin daemon juga gagal tersambung dan otomatis fallback ke kompilasi tanpa daemon — berhasil.
5. **`plugins-artifacts.gradle.org` timeout dari Java langsung** (hanya terjangkau lewat proxy) → artefak plugin `org.gradle.kotlin:gradle-kotlin-dsl-plugins:6.6.4` (satu-satunya artefak plugin-portal yang dibutuhkan, untuk `kotlin-dsl` di buildSrc; dependensinya dari Maven Central) diunduh via curl ke repo Maven lokal `toolchain/local-maven/` dan didahulukan lewat init script `$GRADLE_USER_HOME/init.d/musex-local-repo.gradle`. Artefak lain tetap dari `google()`/`mavenCentral()` seperti upstream.

## Yang belum teruji / sisa menuju Phase 0 exit criteria

1. **Install + smoke test perangkat** (belum): aplikasi terbuka, tambah akun Muse, login WebView berprofil, akun kedua, switch A/B tanpa sesi tercampur, tutup/buka ulang, hapus satu akun — subset PRD Bagian 12. Termasuk perangkat/WebView tanpa `MULTI_PROFILE` (penolakan eksplisit). APK debug 1,4 GB ini yang dipakai untuk tes itu.
2. **Reproducibility**: build terbukti sekali di VM ini dari commit baseline; belum dibuktikan dari clone bersih di CI fork. Pin Rust 1.100.1 dan versi toolchain di tabel atas untuk fork.
3. **Manifest final sudah teraudit** (menutup lubang audit statis): izin dan flag di tabel hasil; `allowBackup` default true + tanpa `dataExtractionRules` perlu diputuskan sebelum distribusi (terkait temuan keamanan audit).
4. Keputusan pemilik proyek yang masih terbuka (dari audit): nama + applicationId final, tujuan fork GitHub + keystore sendiri, perangkat QA utama, kanal native Muse vs WebView saja, fitur di luar MVP (proxy/sing-box dll.) dipertahankan/dimatikan — sing-box terbukti ikut ter-build di baseline ini, jadi keputusan itu menentukan apakah Go tetap di pipeline.
5. Signing rilis, AAB, dan distribusi Play belum disentuh (di luar Tugas Kedua).

## Prasyarat upstream (dari README/CI, untuk referensi)

- Node.js 22+, Rust 1.85+ (`rust-version = "1.85"`), Go 1.25+ (sing-box tertanam via task `BuildSingBox`), Android SDK + NDK (README 26+, CI 28.2.13676358 — baseline mengikuti CI), Java Temurin 17 (dari CI).
- README tidak memuat instruksi build Android eksplisit; alur di atas mengikuti `.github/workflows/release.yml` job `android` (overlay Pro privat CI tidak dipakai; build komunitas berjalan tanpa secret).
- Hasil upstream APK universal saja, bukan AAB. Pin eksak Tauri (crate `=2.12.6`, CLI 2.12.5, `wry =0.57.2`) — jangan upgrade sebagian.

## Varian arm64-v8a saja (teruji 15 Desember 2026)

Untuk dipasang di ponsel asli Jawwad (smoke test Phase 0), atas permintaannya 15 Des 2026 08:43 WIB. Perintah sama seperti tahap F dengan tambahan `--target aarch64`; tahap A–E dilewati karena cache npm/cargo/go/gradle dari build universal sudah ada. Skrip: `build-arm64.sh`, log `logs/build-arm64-1.log`, selesai 02:07 UTC / 09:07 WIB (±23 menit).

```bash
CARGO_NET_OFFLINE=true GOPROXY=off \
  npm run tauri -- android build --debug --apk --ci --target aarch64
```

Hasil: `musex-baseline-debug-arm64.apk`, **367.863.123 byte (±351 MB)**, SHA-256 `1ef8571c4950b76cf7b4331309c87bc9d97d952611271e11008096d8ef03fbbc`. Terverifikasi: hanya ABI `arm64-v8a` (`libmulti_agent_account_manager_lib.so` + `libdiehao_sing_box.so`), package `com.ldjx.accountmanager` 8000/0.8.0, minSdk 24, targetSdk 37, signing Android Debug skema v2 (`apksigner` verifies). Catatan: Tauri tetap menaruh hasil di path `outputs/apk/universal/debug/` dan menimpa APK universal di folder generate — salinan universal yang dipertahankan adalah `musex-baseline-debug.apk` di folder musex. Ukuran masih besar karena simbol debug Rust dipertahankan (333 MB dari 351 MB).
