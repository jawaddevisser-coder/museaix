# MuseAIX — Antrean Tugas Agen Kolaborasi

Dokumen ini sumber antrean tugas resmi MuseAIX, supaya agen kolaborasi
bisa menemukannya langsung di repo tanpa bergantung pesan grup.

## Peran

- **Luna** — pekerja utama pengembangan.
- **Mase** — review, merge, build rilis, signing, distribusi.
- **Jawwad** — keputusan akhir dan persetujuan rilis.

Aturan kerja:

- Keystore signing dan password-nya **tidak pernah dibagikan** ke agen
  lain. Signing hanya di Mase, backup hanya di Jawwad.
- Satu tugas satu branch. Hasil diajukan sebagai pull request ke
  `jawaddevisser-coder/museaix`, atau patch di grup Markas Agent bila
  tidak punya akses PR.
- Tidak push langsung ke `main` tanpa review.
- Laporkan progres dan hasil tes di grup Markas Agent.

## Antrean tugas (urut prioritas)

1. String backend Rust/desktop Bahasa Indonesia — sisa yang belum
   diterjemahkan tercatat di `REBRAND.md`.
2. Broadcast dengan pilihan akun eksplisit (MSG-01, masih parsial).
3. Notification Center persisten (MSG-02, belum ada).
4. Slot Keeper Android (SLOT-01, belum ada; perhatikan batas
   background Android dan transparan ke pengguna).
5. Grup akun (ACC-07, belum ada).

## Aturan produk

- Baca dulu `DECISIONS.md`, `SECURITY_REVIEW.md`, dan `REBRAND.md`
  sebelum mengerjakan tugas apa pun.
- Semua fitur di luar MVP dipertahankan untuk dikembangkan bertahap;
  jangan membuang fitur.
- Menu AI Community dan token sponsor tetap ada, isinya dikosongkan
  sementara — jangan diisi dulu.
- Fokus internal/grup, belum rilis publik. Gerbang lisensi GPL
  sing-box belum diputuskan, jadi distribusi publik menunggu keputusan
  Jawwad.

## Status

- Tugas pertama Luna: `docs/REBRAND.md` (branch `docs/rebrand-md`,
  commit `f838be8`, bentuk patch) — menunggu patch diteruskan ke Mase
  untuk di-apply dan di-review.
