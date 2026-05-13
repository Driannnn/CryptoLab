# KDI Crypto Lab

**Platform Pembelajaran & Implementasi Kriptografi Interaktif**
UNESA 5 Magetan — Mata Kuliah Keamanan Data dan Informasi

Aplikasi web interaktif untuk mensimulasikan algoritma enkripsi AES-128 (step-by-step), AES-GCM, dan RSA-OAEP. Seluruh operasi kriptografi dijalankan di browser melalui **WebCrypto API** — kunci privat mahasiswa tidak pernah menyentuh server (zero-knowledge architecture).

## Fitur

- **AES-128 Visualizer** — animasi per-ronde: SubBytes, ShiftRows, MixColumns, AddRoundKey.
- **AES-GCM Playground** — enkripsi/dekripsi authenticated dengan IV acak.
- **RSA-OAEP Studio** — generate keypair 2048-bit, enkripsi/dekripsi dengan kunci publik/privat.
- **Secure Vault** — simulasi penyimpanan pesan terenkripsi (SessionStorage + AES-GCM).
- **Key Manager** — rotasi kunci sesi tanpa menulis plaintext ke LocalStorage.

## Tech Stack

- **Next.js 16** (App Router, Turbopack)
- **React 19**
- **TypeScript strict**
- **Tailwind CSS v4**
- **WebCrypto API** (native `window.crypto.subtle`)

## Menjalankan Lokal

```bash
cd app_build
npm install
cp .env.example .env.local
npm run dev
```

Buka [http://localhost:3000](http://localhost:3000).

## Struktur Folder

```
app_build/
├── app/                    # App Router (Next.js 16)
│   ├── layout.tsx
│   ├── page.tsx            # Dashboard
│   ├── aes/page.tsx        # AES-128 visualizer + AES-GCM
│   ├── rsa/page.tsx        # RSA-OAEP studio
│   ├── vault/page.tsx      # Secure vault simulator
│   └── api/
│       ├── encrypt/route.ts
│       └── decrypt/route.ts
├── lib/crypto/             # Engine kriptografi (client-side)
│   ├── aes-core.ts         # AES-128 manual step-by-step
│   ├── webcrypto.ts        # WebCrypto AES-GCM & RSA-OAEP wrapper
│   ├── session-keys.ts     # Key manager (SessionStorage)
│   └── utils.ts            # Hex/Base64/UTF-8 helpers
├── components/             # UI components
└── ...
```

## Catatan Keamanan

- Kunci simetris disimpan dalam `SessionStorage`, bukan `LocalStorage`.
- `CryptoKey` dari WebCrypto tidak dapat di-extract jika di-generate dengan `extractable: false`.
- Endpoint `/api/*` hanya untuk simulasi fallback dan **tidak** menyimpan kunci pengguna.
- Nonce/IV di-generate dengan `crypto.getRandomValues` — tidak pernah digunakan ulang.
