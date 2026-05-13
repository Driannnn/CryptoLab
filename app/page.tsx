import Link from "next/link";

const FEATURES = [
  {
    href: "/aes",
    title: "AES-128 Visualizer",
    badge: "FIPS 197",
    tagline: "Bedah ronde-per-ronde",
    description:
      "Substitusi, ShiftRows, MixColumns, AddRoundKey — lihat setiap byte state berubah per ronde. Sempurna untuk validasi perhitungan manual.",
    gradient: "from-violet-500/25 to-fuchsia-500/10",
  },
  {
    href: "/gcm",
    title: "AES-GCM Playground",
    badge: "Authenticated",
    tagline: "Enkripsi modern dengan integritas",
    description:
      "Enkripsi/dekripsi pesan menggunakan WebCrypto API native, dengan IV 96-bit fresh-random dan tag otentikasi 128-bit.",
    gradient: "from-cyan-500/25 to-sky-500/10",
  },
  {
    href: "/rsa",
    title: "RSA-OAEP Studio",
    badge: "2048-bit",
    tagline: "Kunci publik & kunci privat",
    description:
      "Generate keypair RSA, enkripsi dengan kunci publik, dekripsi dengan kunci privat. Ekspor PEM untuk berbagi.",
    gradient: "from-emerald-500/25 to-teal-500/10",
  },
  {
    href: "/keys",
    title: "Session Key Manager",
    badge: "Non-extractable",
    tagline: "Generate, rotasi, destruksi",
    description:
      "Kelola kunci AES sesi pengguna. Material kunci tidak pernah tersentuh JavaScript — hanya handle CryptoKey.",
    gradient: "from-amber-500/25 to-orange-500/10",
  },
  {
    href: "/vault",
    title: "Secure Vault",
    badge: "PBKDF2",
    tagline: "Simulasi brankas pesan",
    description:
      "Simpan pesan terenkripsi pada session storage. Kunci diturunkan dari passphrase via PBKDF2-SHA256 (210k iterasi).",
    gradient: "from-rose-500/25 to-pink-500/10",
  },
] as const;

const PROMISES = [
  {
    title: "Zero-knowledge",
    body: "Operasi kriptografi dilakukan di browser lewat WebCrypto. Kunci privat Anda tidak pernah dikirim ke server.",
  },
  {
    title: "Non-extractable keys",
    body: "CryptoKey di-generate dengan flag extractable: false — bahkan JavaScript pada tab ini tidak bisa membaca raw bytes.",
  },
  {
    title: "No plaintext in LocalStorage",
    body: "Data terenkripsi hidup di sessionStorage, hilang saat tab ditutup. Tidak ada jejak plaintext.",
  },
];

export default function Dashboard() {
  return (
    <div className="flex flex-col gap-10">
      <section className="panel px-6 py-10 sm:px-10 sm:py-14 relative overflow-hidden">
        <div
          aria-hidden
          className="absolute -top-24 -right-24 h-64 w-64 rounded-full bg-gradient-to-br from-[var(--accent)] to-[var(--accent-2)] opacity-25 blur-3xl"
        />
        <div className="relative z-10 flex flex-col gap-5 max-w-3xl">
          <span className="badge self-start">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-400 animate-pulse" />
            Platform Laboratorium Kriptografi
          </span>
          <h1 className="text-3xl sm:text-4xl font-semibold leading-tight tracking-tight">
            Belajar kriptografi dengan{" "}
            <span className="bg-gradient-to-r from-[var(--accent)] to-[var(--accent-2)] bg-clip-text text-transparent">
              melihatnya bekerja
            </span>
            .
          </h1>
          <p className="text-base sm:text-lg opacity-75">
            Lima alat interaktif untuk menguji AES-128, AES-GCM, dan RSA-OAEP
            langsung di browser. Setiap operasi mengungkap langkah-langkah
            internalnya agar Anda bisa memvalidasi kalkulasi — bukan sekadar
            melihat hasil akhir.
          </p>
          <div className="flex flex-wrap gap-3 pt-2">
            <Link href="/aes" className="btn-primary">
              Mulai dari AES-128 →
            </Link>
            <Link href="/keys" className="btn-secondary">
              Generate session key
            </Link>
          </div>
        </div>
      </section>

      <section className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
        {FEATURES.map((f) => (
          <Link
            key={f.href}
            href={f.href}
            className="panel group p-5 flex flex-col gap-3 hover:border-[color-mix(in_srgb,var(--accent)_55%,var(--border)_45%)] transition"
          >
            <div
              aria-hidden
              className={`h-24 w-full rounded-lg bg-gradient-to-br ${f.gradient} border border-[var(--border)]`}
            />
            <div className="flex items-start justify-between gap-2">
              <h2 className="text-lg font-semibold tracking-tight">{f.title}</h2>
              <span className="badge shrink-0">{f.badge}</span>
            </div>
            <p className="text-xs opacity-60 font-mono">{f.tagline}</p>
            <p className="text-sm opacity-80 leading-relaxed">{f.description}</p>
            <span className="mt-auto text-sm text-[var(--accent-2)] group-hover:translate-x-1 transition-transform">
              Buka alat →
            </span>
          </Link>
        ))}
      </section>

      <section className="grid gap-3 sm:grid-cols-3">
        {PROMISES.map((p) => (
          <div key={p.title} className="panel-tight p-4">
            <h3 className="text-sm font-semibold tracking-tight mb-1">
              {p.title}
            </h3>
            <p className="text-xs opacity-70 leading-relaxed">{p.body}</p>
          </div>
        ))}
      </section>
    </div>
  );
}
