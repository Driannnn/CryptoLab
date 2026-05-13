"use client";

import { useEffect, useState } from "react";
import { PageHeader } from "@/components/page-header";
import { CopyButton } from "@/components/copy-button";
import {
  exportRsaKeyPairPem,
  generateRsaKeyPair,
  importRsaPrivateKeyPem,
  importRsaPublicKeyPem,
  isSubtleAvailable,
  rsaOaepDecrypt,
  rsaOaepEncrypt,
  sha256Hex,
  type RsaHash,
  type RsaKeyPairPem,
  type RsaModulus,
} from "@/lib/crypto/webcrypto";
import { useIsClient } from "@/lib/crypto/session-keys";
import {
  base64ToBytes,
  bytesToBase64,
  bytesToUtf8,
  utf8ToBytes,
} from "@/lib/crypto/utils";

const MODULI: RsaModulus[] = [2048, 3072, 4096];
const HASHES: RsaHash[] = ["SHA-256", "SHA-384", "SHA-512"];

export default function RsaPage() {
  const mounted = useIsClient();
  const subtleOk = !mounted || isSubtleAvailable();
  const [modulus, setModulus] = useState<RsaModulus>(2048);
  const [hash, setHash] = useState<RsaHash>("SHA-256");
  const [pair, setPair] = useState<RsaKeyPairPem | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const [publicPemInput, setPublicPemInput] = useState("");
  const [privatePemInput, setPrivatePemInput] = useState("");

  const [plaintext, setPlaintext] = useState("Pesan rahasia untuk RSA-OAEP.");
  const [ciphertextB64, setCiphertextB64] = useState("");
  const [ciphertextInput, setCiphertextInput] = useState("");
  const [decryptedOut, setDecryptedOut] = useState("");

  const [publicFingerprint, setPublicFingerprint] = useState("");
  const [privateFingerprint, setPrivateFingerprint] = useState("");

  async function computeFingerprint(pem: string): Promise<string> {
    // Hash the DER bytes between BEGIN/END as a visual identifier.
    const match = pem.match(/-----BEGIN [^-]+-----([\s\S]+?)-----END [^-]+-----/);
    if (!match) return "";
    const der = base64ToBytes(match[1].replace(/\s+/g, ""));
    const h = await sha256Hex(der);
    return h
      .match(/.{2}/g)!
      .slice(0, 16)
      .join(":");
  }

  async function handleGenerate() {
    setError(null);
    setBusy(true);
    setPair(null);
    setPublicFingerprint("");
    setPrivateFingerprint("");
    try {
      const pk = await generateRsaKeyPair(modulus, hash, true);
      const pem = await exportRsaKeyPairPem(pk, hash, modulus);
      setPair(pem);
      setPublicPemInput(pem.publicPem);
      setPrivatePemInput(pem.privatePem);
      setPublicFingerprint(await computeFingerprint(pem.publicPem));
      setPrivateFingerprint(await computeFingerprint(pem.privatePem));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal generate keypair.");
    } finally {
      setBusy(false);
    }
  }

  async function handleEncrypt() {
    setError(null);
    setCiphertextB64("");
    setBusy(true);
    try {
      if (!publicPemInput.trim())
        throw new Error("Public key PEM kosong. Tempel atau generate dulu.");
      const pub = await importRsaPublicKeyPem(publicPemInput, hash);
      const ct = await rsaOaepEncrypt(pub, utf8ToBytes(plaintext));
      setCiphertextB64(bytesToBase64(ct));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Enkripsi gagal.");
    } finally {
      setBusy(false);
    }
  }

  async function handleDecrypt() {
    setError(null);
    setDecryptedOut("");
    setBusy(true);
    try {
      if (!privatePemInput.trim())
        throw new Error("Private key PEM kosong.");
      const priv = await importRsaPrivateKeyPem(privatePemInput, hash);
      const ctBytes = base64ToBytes(ciphertextInput.replace(/\s+/g, ""));
      const pt = await rsaOaepDecrypt(priv, ctBytes);
      setDecryptedOut(bytesToUtf8(pt));
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Dekripsi gagal.";
      setError(
        /OperationError/.test(msg)
          ? "OAEP padding tidak valid — kemungkinan ciphertext/kunci/hash salah."
          : msg,
      );
    } finally {
      setBusy(false);
    }
  }

  function downloadText(name: string, content: string) {
    const blob = new Blob([content], { type: "application/x-pem-file" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    URL.revokeObjectURL(url);
  }

  // Keep fingerprints fresh if user edits the PEM fields
  useEffect(() => {
    let cancelled = false;
    if (!publicPemInput) {
      Promise.resolve().then(() => {
        if (!cancelled) setPublicFingerprint("");
      });
      return () => {
        cancelled = true;
      };
    }
    computeFingerprint(publicPemInput).then((f) => {
      if (!cancelled) setPublicFingerprint(f);
    });
    return () => {
      cancelled = true;
    };
  }, [publicPemInput]);

  useEffect(() => {
    let cancelled = false;
    if (!privatePemInput) {
      Promise.resolve().then(() => {
        if (!cancelled) setPrivateFingerprint("");
      });
      return () => {
        cancelled = true;
      };
    }
    computeFingerprint(privatePemInput).then((f) => {
      if (!cancelled) setPrivateFingerprint(f);
    });
    return () => {
      cancelled = true;
    };
  }, [privatePemInput]);

  const maxPayload = Math.floor(modulus / 8) - 2 * (hash === "SHA-256" ? 32 : hash === "SHA-384" ? 48 : 64) - 2;

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        eyebrow="RSA-OAEP Studio"
        title="Kunci publik & kunci privat"
        description="Generate pasangan kunci RSA, enkripsi dengan kunci publik, dekripsi dengan kunci privat. Cocok untuk demonstrasi konsep asimetris, pertukaran kunci, dan tanda tangan digital (enkripsi saja di halaman ini)."
      />

      {!subtleOk ? (
        <div className="panel p-4 border-[var(--warning)] text-sm">
          WebCrypto tidak tersedia. Buka via https:// atau localhost.
        </div>
      ) : null}

      <section className="panel p-5 flex flex-col gap-4">
        <div className="flex flex-wrap items-end gap-3">
          <label className="flex flex-col gap-1.5">
            <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
              Modulus
            </span>
            <select
              className="input w-auto"
              value={modulus}
              onChange={(e) => setModulus(Number(e.target.value) as RsaModulus)}
            >
              {MODULI.map((m) => (
                <option key={m} value={m}>
                  {m}-bit
                </option>
              ))}
            </select>
          </label>
          <label className="flex flex-col gap-1.5">
            <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
              Hash
            </span>
            <select
              className="input w-auto"
              value={hash}
              onChange={(e) => setHash(e.target.value as RsaHash)}
            >
              {HASHES.map((h) => (
                <option key={h} value={h}>
                  {h}
                </option>
              ))}
            </select>
          </label>
          <button
            className="btn-primary"
            onClick={handleGenerate}
            disabled={busy || !subtleOk}
          >
            Generate keypair
          </button>
          <span className="text-[0.7rem] opacity-60 font-mono">
            max payload ~{maxPayload} byte (OAEP overhead)
          </span>
        </div>
      </section>

      <section className="grid gap-4 md:grid-cols-2">
        <div className="panel p-5 flex flex-col gap-3">
          <div className="flex items-baseline justify-between gap-2 flex-wrap">
            <h2 className="text-lg font-semibold tracking-tight">Public Key (SPKI)</h2>
            {publicFingerprint ? (
              <span className="badge font-mono">{publicFingerprint}</span>
            ) : null}
          </div>
          <textarea
            className="input font-mono min-h-[180px] resize-y text-[0.72rem] leading-snug"
            value={publicPemInput}
            onChange={(e) => setPublicPemInput(e.target.value)}
            spellCheck={false}
            placeholder="-----BEGIN PUBLIC KEY-----"
          />
          <div className="flex gap-2 flex-wrap">
            <CopyButton value={publicPemInput} label="Salin" />
            <button
              className="btn-ghost text-xs"
              disabled={!pair}
              onClick={() => pair && downloadText("public.pem", pair.publicPem)}
            >
              Unduh public.pem
            </button>
          </div>
        </div>

        <div className="panel p-5 flex flex-col gap-3">
          <div className="flex items-baseline justify-between gap-2 flex-wrap">
            <h2 className="text-lg font-semibold tracking-tight">Private Key (PKCS#8)</h2>
            {privateFingerprint ? (
              <span className="badge font-mono">{privateFingerprint}</span>
            ) : null}
          </div>
          <textarea
            className="input font-mono min-h-[180px] resize-y text-[0.72rem] leading-snug"
            value={privatePemInput}
            onChange={(e) => setPrivatePemInput(e.target.value)}
            spellCheck={false}
            placeholder="-----BEGIN PRIVATE KEY-----"
          />
          <div className="flex gap-2 flex-wrap">
            <CopyButton value={privatePemInput} label="Salin" />
            <button
              className="btn-ghost text-xs"
              disabled={!pair}
              onClick={() =>
                pair && downloadText("private.pem", pair.privatePem)
              }
            >
              Unduh private.pem
            </button>
          </div>
          <p className="text-xs opacity-60">
            Jangan pernah bagikan kunci privat ke pihak lain. Untuk keperluan
            lab, hapus file PEM yang Anda unduh setelah selesai praktikum.
          </p>
        </div>
      </section>

      <section className="grid gap-4 md:grid-cols-2">
        <div className="panel p-5 flex flex-col gap-3">
          <h2 className="text-lg font-semibold tracking-tight">Enkripsi (dengan PK publik)</h2>
          <textarea
            className="input min-h-[110px]"
            value={plaintext}
            onChange={(e) => setPlaintext(e.target.value)}
            placeholder="Pesan untuk dienkripsi"
          />
          <button
            className="btn-primary self-start"
            onClick={handleEncrypt}
            disabled={busy || !subtleOk}
          >
            Enkripsi →
          </button>
          {ciphertextB64 ? (
            <div className="panel-tight p-3 flex flex-col gap-2">
              <div className="flex items-center justify-between">
                <span className="text-xs opacity-60 uppercase tracking-widest font-mono">
                  Ciphertext (base64)
                </span>
                <CopyButton value={ciphertextB64} label="Salin" />
              </div>
              <pre className="text-[0.72rem] font-mono whitespace-pre-wrap break-all opacity-85">
                {ciphertextB64}
              </pre>
            </div>
          ) : null}
        </div>

        <div className="panel p-5 flex flex-col gap-3">
          <h2 className="text-lg font-semibold tracking-tight">Dekripsi (dengan PK privat)</h2>
          <textarea
            className="input font-mono min-h-[110px]"
            value={ciphertextInput}
            onChange={(e) => setCiphertextInput(e.target.value)}
            placeholder="Tempel ciphertext base64"
            spellCheck={false}
          />
          <button
            className="btn-primary self-start"
            onClick={handleDecrypt}
            disabled={busy || !subtleOk}
          >
            Dekripsi ←
          </button>
          {decryptedOut ? (
            <div className="panel-tight p-3">
              <div className="flex items-center justify-between mb-2">
                <span className="text-xs opacity-60 uppercase tracking-widest font-mono">
                  Plaintext
                </span>
                <CopyButton value={decryptedOut} label="Salin" />
              </div>
              <pre className="text-sm whitespace-pre-wrap break-words">
                {decryptedOut}
              </pre>
            </div>
          ) : null}
        </div>
      </section>

      {error ? (
        <div className="panel p-4 text-sm text-[var(--danger)] font-mono">
          {error}
        </div>
      ) : null}

      <section className="panel-tight p-4 text-xs opacity-75 leading-relaxed">
        <b>OAEP (Optimal Asymmetric Encryption Padding):</b> standar padding
        untuk RSA yang menggabungkan fungsi hash dan MGF1 agar tahan chosen-
        ciphertext attacks. Ukuran maksimum payload dibatasi oleh modulus
        dikurangi overhead padding (2·hashLen + 2 byte).
      </section>
    </div>
  );
}
