# RELEASE — MuseAIX Tahap 3: keystore + build rilis arm64 (15 Desember 2026)

Atas persetujuan Jawwad 15 Des 2026 (urutan Tahap 1b → 2 → 3). Fork publik
jawaddevisser-coder/museaix, nama MuseAIX, application ID
`io.github.jawaddevisser.museaix`, versi 0.8.3 (versionCode 8003).

> **Build rilis ini INTERNAL.** Gerbang lisensi sing-box di bawah wajib
> dilewati sebelum distribusi biner publik apa pun.

## Hasil build rilis pertama

| Item | Nilai |
|---|---|
| APK | `~/workspace/telegram-markas/musex/museaix-release-arm64.apk` |
| Ukuran | 73.757.528 byte (±70 MB; debug arm64 ±351 MB) |
| SHA-256 APK | `5b591edd36578c3b72688ae7e6adc62882844a873ae7da5ebd59ae441a51786a` |
| Package / versi | `io.github.jawaddevisser.museaix`, versionCode 8003, versionName 0.8.3 |
| Label | MuseAIX; launchable `io.github.jawaddevisser.museaix.MainActivity` |
| minSdk / targetSdk / compileSdk | 24 / 37 / 37 |
| ABI | hanya `arm64-v8a` (`libmulti_agent_account_manager_lib.so` 44.922.112 byte + `libdiehao_sing_box.so` 26.873.272 byte) |
| debuggable | false (atribut tidak ada di manifest final = default false; `allowBackup=false`, `usesCleartextTraffic=false` tetap) |
| Signing | `apksigner verify` lolos, skema **v2 + v3** (v1 false), 1 signer, DN `CN=MuseAIX, O=MuseAIX` — **bukan** Android Debug |
| Fingerprint sertifikat SHA-256 | `3A:20:7F:E0:ED:81:10:14:D1:BE:84:84:AC:FB:43:43:F6:06:B6:58:58:E5:98:3A:B6:E5:8E:21:F6:28:AF:30` |
| Minify/shrink | **Aktif**: buildType release template Tauri memakai `optimization { enable = true }` (AGP 9.3.1); bukti `app/build/outputs/mapping/universalRelease/` (mapping.txt 135.186 baris, usage.txt 38.175 baris, tanpa `-dontshrink`/`-dontoptimize`/`-dontobfuscate`), classes.dex tunggal 1.964.832 byte, simbol debug native tidak dipertahankan |
| Log build | `musex/logs/build-museaix-release-arm64-4.log` (sukses; percobaan 1–2 gagal di konfigurasi signing, percobaan 3 terputus restart runtime di tengah Gradle — lihat catatan) |

Install/smoke test APK rilis di perangkat **belum** dilakukan. Catatan:
APK rilis tidak bisa menimpa instalasi debug (signer berbeda) — uninstall
build debug dulu, data aplikasi debug tidak terbawa.

## Keystore

| Item | Nilai |
|---|---|
| Lokasi | `~/workspace/telegram-markas/musex/signing/museaix-release.keystore` (di **luar** working tree `app/` dan di luar repo) |
| Alias | `museaix` |
| Algoritma | RSA 4096, SHA384withRSA, PKCS12 |
| DN | `CN=MuseAIX, O=MuseAIX` (tanpa data pribadi) |
| Masa berlaku | 10.000 hari: 15 Des 2026 – 2 Mei 2054 |
| Password | Acak 48 karakter, tersimpan **hanya** di `musex/signing/keystore-password.txt` (chmod 600). Tidak dicatat di dokumen/log/chat mana pun. |
| File konfigurasi lokal | `musex/signing/keystore.properties` (chmod 600, **tanpa** password — hanya menunjuk file keystore + file password + alias) |
| Izin | Folder `signing/` chmod 700; ketiga file chmod 600 |

### ⚠️ Kewajiban backup Jawwad

**Jawwad wajib membackup folder `musex/signing/` utuh ke tempat aman di
luar VM ini** (mis. password manager / drive pribadi terenkripsi), dan
tidak membagikannya ke siapa pun.

- Keystore/password **hilang sesudah distribusi pertama** = pengguna yang
  sudah terpasang **tidak bisa update selamanya** ke build baru (Android
  menolak APK dengan signer berbeda untuk package yang sama); satu-satunya
  jalan adalah package baru / uninstall manual semua pengguna.
- **Sebelum** distribusi pertama, keystore masih bisa di-generate ulang
  tanpa konsekuensi (build internal yang sudah terpasang tinggal
  uninstall).

## Mekanisme signing (yang ter-commit, tanpa rahasia)

- `app/scripts/sync-android-resources.mjs` (beforeBuildCommand di
  `tauri.android.conf.json`) menambal `build.gradle.kts` hasil generate
  secara idempoten — bertahan `tauri android init` ulang, sama seperti
  patch manifest Tahap 1b. Blok yang disisipkan membaca
  `keystore.properties` dari (1) env `MUSEAIX_SIGNING_PROPERTIES`, atau
  (2) `../../../../../signing/keystore.properties` relatif terhadap
  `src-tauri/gen/android/app` (yaitu folder `signing/` di sebelah working
  tree `app/`). Path di properties (`storeFile`, `storePasswordFile`,
  `keyPasswordFile`) diselesaikan relatif terhadap file properties itu;
  `storePassword`/`keyPassword` polos juga diterima untuk setup lain,
  tetapi setup terdokumentasi MuseAIX menyimpan password hanya di file
  chmod 600 terpisah. Signing config release: v1+v2+v3 diaktifkan
  (hasil akhir v2+v3; v1 tidak dipakai AGP untuk minSdk 24).
- Bila file properties tidak ditemukan, Gradle mencetak peringatan dan
  APK rilis **unsigned** — selalu cek `apksigner verify --print-certs`
  sebelum membagikan APK apa pun.
- `app/.gitignore`: `*.keystore`, `*.jks`, `*.p12`, `keystore.properties`
  (sudah ada dari upstream) ditambah `signing/`, `**/signing/`,
  `keystore-password*.txt`, `*-keystore-password*`, `*.keystore-password`.
- `app/SIGNING.md` + `app/keystore.properties.example`: dokumentasi publik
  cara setup signing sendiri, tanpa rahasia.
- Tidak ada password, keystore, atau path absolut pribadi di file
  ter-commit; konfigurasi ter-commit hanya logika membaca file lokal.

Dua jebakan yang ditemukan saat Tahap 3 (sudah diperbaiki di patcher):
`java.io.File(...)` di ekspresi Kotlin DSL bentrok dengan ekstensi
`Project.java` (pakai `parentFile.toPath().resolve(...)`), dan
`file(value).isAbsolute` selalu true karena Gradle mengabsolutkan path
relatif terhadap direktori proyek (uji keabsolutan pada nilai mentah,
selesaikan path relatif terhadap folder file properties).

## Cara build rilis (langkah persis yang terbukti)

Prasyarat: toolchain `musex/toolchain/` (JDK 17, Android SDK/NDK, Rust,
Go), cache npm/cargo/go dari build sebelumnya, dan folder `signing/`
seperti di atas.

```bash
~/workspace/telegram-markas/musex/build-museaix-release-arm64.sh
# = source toolchain/env.sh, cd musex/app,
#   CARGO_NET_OFFLINE=true GOPROXY=off, tanpa env proxy untuk Java/Gradle,
#   npm run tauri -- android build --apk --ci --target aarch64   (tanpa --debug)
# Hasil: app/src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release.apk
cp app/src-tauri/gen/android/app/build/outputs/apk/universal/release/app-universal-release.apk \
   ~/workspace/telegram-markas/musex/museaix-release-arm64.apk
```

Verifikasi sesudah build:

```bash
BT=~/workspace/telegram-markas/musex/toolchain/android-sdk/build-tools/37.0.0
"$BT/apksigner" verify --verbose --print-certs museaix-release-arm64.apk
"$BT/aapt2" dump badging museaix-release-arm64.apk
sha256sum museaix-release-arm64.apk
```

Signer harus `CN=MuseAIX, O=MuseAIX` dengan fingerprint di atas, skema
v2/v3 true, package `io.github.jawaddevisser.museaix`, label MuseAIX,
native-code hanya `arm64-v8a`.

## Gerbang lisensi sebelum rilis publik (sing-box GPL)

APK ini menanam **sing-box v1.12.24** (`libdiehao_sing_box.so`) yang
berlisensi **GPL-3.0-or-later**, plus klausul tambahan: karya turunan
tidak boleh memakai nama sing-box atau menyiratkan asosiasi dengan
sing-box tanpa izin tertulis sebelumnya (lihat `app/SBOM.md` dan temuan
S11 di SECURITY_REVIEW.md).

Konsekuensinya: **distribusi biner publik** yang menanam sing-box wajib
ditinjau kewajiban GPL-nya terlebih dahulu. Opsi yang tersedia
(keputusan pemilik, **belum diambil**):

1. Penuhi kewajiban GPL untuk distribusi tersebut (mis. lisensi karya
   gabungan + penawaran source sesuai GPL-3.0), atau
2. Pisahkan sing-box dari biner yang didistribusikan (komponen terpisah
   dengan batas lisensi yang jelas), atau
3. Matikan/keluarkan proxy sing-box dari build publik.

Build rilis **internal** ini tidak diblokir gerbang tersebut. Jangan
mengunggah APK ini (atau build sejenis) ke rilis publik/GitHub Releases
sebelum keputusan di atas diambil dan kewajiban yang dipilih dipenuhi.
