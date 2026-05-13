"use client";

import { useMemo, useState } from "react";
import { PageHeader } from "@/components/page-header";
import { CopyButton } from "@/components/copy-button";
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  fromEnvelope,
  generateAesKey,
  importAesKey,
  isSubtleAvailable,
  toEnvelope,
  type AesBitLength,
  type AesGcmEnvelope,
} from "@/lib/crypto/webcrypto";
import { useIsClient } from "@/lib/crypto/session-keys";
import {
  base64ToBytes,
  bytesToHex,
  bytesToUtf8,
  hexToBytes,
  randomBytes,
  utf8ToBytes,
} from "@/lib/crypto/utils";

type KeyMode = "generate" | "manual";
type InputMode = "text" | "hex";

const KEY_SIZES: AesBitLength[] = [128, 192, 256];

export default function GcmPage() {
  const mounted = useIsClient();
  const subtleOk = !mounted || isSubtleAvailable();
  const [keyMode, setKeyMode] = useState<KeyMode>("generate");
  const [keyLength, setKeyLength] = useState<AesBitLength>(256);

  const [keyHex, setKeyHex] = useState<string>("");
  const [keyObj, setKeyObj] = useState<CryptoKey | null>(null);

  const [plainMode, setPlainMode] = useState<InputMode>("text");
  const [plainText, setPlainText] = useState("Pesan rahasia untuk lab KDI 🔐");
  const [plainHex, setPlainHex] = useState("");
  const [aad, setAad] = useState("");

  const [envelope, setEnvelope] = useState<AesGcmEnvelope | null>(null);
  const [decryptedOut, setDecryptedOut] = useState<string>("");

  const [envelopeInput, setEnvelopeInput] = useState<string>("");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const currentKeyBytes = useMemo(() => {
    try {
      if (!keyHex) return null;
      const raw = hexToBytes(keyHex);
      const expected = keyLength / 8;
      if (raw.length !== expected) return null;
      return raw;
    } catch {
      return null;
    }
  }, [keyHex, keyLength]);

  async function doGenerateKey() {
    setError(null);
    setBusy(true);
    try {
      const k = await generateAesKey(keyLength, true); // extractable for display
      const raw = await globalThis.crypto.subtle.exportKey("raw", k);
      setKeyHex(bytesToHex(new Uint8Array(raw)));
      setKeyObj(k);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal generate kunci.");
    } finally {
      setBusy(false);
    }
  }

  async function doRandomKeyBytes() {
    const raw = randomBytes(keyLength / 8);
    setKeyHex(bytesToHex(raw));
    try {
      const k = await importAesKey(raw, true);
      setKeyObj(k);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal import kunci.");
    }
  }

  async function ensureImportedKey(): Promise<CryptoKey> {
    if (currentKeyBytes) {
      return importAesKey(currentKeyBytes, true);
    }
    if (keyObj) return keyObj;
    throw new Error("Kunci belum siap. Generate atau isi hex yang valid.");
  }

  async function doEncrypt() {
    setError(null);
    setEnvelope(null);
    setDecryptedOut("");
    setBusy(true);
    try {
      const key = await ensureImportedKey();
      const pt =
        plainMode === "hex" ? hexToBytes(plainHex) : utf8ToBytes(plainText);
      const aadBytes = aad ? utf8ToBytes(aad) : undefined;
      const ct = await aesGcmEncrypt(key, pt, aadBytes);
      setEnvelope(toEnvelope(ct, keyLength));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Enkripsi gagal.");
    } finally {
      setBusy(false);
    }
  }

  async function doDecrypt() {
    setError(null);
    setDecryptedOut("");
    setBusy(true);
    try {
      const parsed = JSON.parse(envelopeInput || "{}") as AesGcmEnvelope;
      if (parsed.algorithm !== "AES-GCM") {
        throw new Error("Envelope bukan AES-GCM.");
      }
      const key = await ensureImportedKey();
      const ct = fromEnvelope(parsed);
      const aadBytes = aad ? utf8ToBytes(aad) : undefined;
      const pt = await aesGcmDecrypt(key, ct, aadBytes);
      setDecryptedOut(bytesToUtf8(pt));
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Dekripsi gagal.";
      setError(
        /OperationError/.test(msg)
          ? "Tag otentikasi tidak cocok — ciphertext/IV/kunci/AAD salah."
          : msg,
      );
    } finally {
      setBusy(false);
    }
  }

  function useEnvelopeAsInput() {
    if (envelope) setEnvelopeInput(JSON.stringify(envelope, null, 2));
  }

  const envelopeText = envelope ? JSON.stringify(envelope, null, 2) : "";

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        eyebrow="AES-GCM Playground"
        title="Enkripsi modern dengan integritas"
        description="Jalankan AES-GCM langsung via WebCrypto API. IV 96-bit fresh-random digunakan untuk setiap enkripsi, dan tag otentikasi 128-bit menjamin integritas ciphertext dan AAD."
      />

      {!subtleOk ? (
        <div className="panel p-4 border-[var(--warning)] text-sm">
          WebCrypto tidak tersedia. Pastikan halaman dibuka melalui https://
          atau localhost.
        </div>
      ) : null}

      <section className="panel p-5 grid gap-4">
        <div className="flex flex-wrap items-center gap-3">
          <div
            role="tablist"
            aria-label="Sumber kunci"
            className="inline-flex rounded-full border border-[var(--border)] bg-[var(--panel-2)] p-0.5"
          >
            {(["generate", "manual"] as const).map((m) => (
              <button
                key={m}
                role="tab"
                aria-selected={keyMode === m}
                onClick={() => setKeyMode(m)}
                className={`px-3 py-1.5 rounded-full text-xs font-semibold transition ${
                  keyMode === m
                    ? "bg-gradient-to-r from-[var(--accent)] to-[var(--accent-2)] text-[#0b0f1a]"
                    : "opacity-75 hover:opacity-100"
                }`}
              >
                {m === "generate" ? "Generate" : "Manual (hex)"}
              </button>
            ))}
          </div>

          <label className="flex items-center gap-2 text-xs">
            <span className="opacity-70 uppercase tracking-widest font-mono">
              Panjang
            </span>
            <select
              className="input py-1.5 px-2 text-xs w-auto"
              value={keyLength}
              onChange={(e) =>
                setKeyLength(Number(e.target.value) as AesBitLength)
              }
            >
              {KEY_SIZES.map((s) => (
                <option key={s} value={s}>
                  {s}-bit
                </option>
              ))}
            </select>
          </label>

          {keyMode === "generate" ? (
            <button
              className="btn-secondary text-xs"
              disabled={busy || !subtleOk}
              onClick={doGenerateKey}
            >
              Generate CryptoKey
            </button>
          ) : (
            <button
              className="btn-secondary text-xs"
              disabled={busy}
              onClick={doRandomKeyBytes}
            >
              Isi dengan random bytes
            </button>
          )}
        </div>

        <label className="flex flex-col gap-1.5">
          <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
            Kunci (hex)
          </span>
          <input
            className="input font-mono"
            value={keyHex}
            onChange={(e) => {
              setKeyHex(e.target.value);
              setKeyObj(null);
            }}
            placeholder={`${keyLength / 4} hex chars`}
            spellCheck={false}
          />
          <span className="text-[0.7rem] opacity-60 font-mono">
            {currentKeyBytes
              ? `${currentKeyBytes.length} byte — valid`
              : "kunci belum valid"}
          </span>
        </label>
      </section>

      <section className="grid gap-4 md:grid-cols-2">
        <div className="panel p-5 flex flex-col gap-4">
          <div className="flex items-baseline justify-between gap-2 flex-wrap">
            <h2 className="text-lg font-semibold tracking-tight">Enkripsi</h2>
            <div
              role="tablist"
              aria-label="Mode plaintext"
              className="inline-flex rounded-full border border-[var(--border)] bg-[var(--panel-2)] p-0.5"
            >
              {(["text", "hex"] as const).map((m) => (
                <button
                  key={m}
                  role="tab"
                  aria-selected={plainMode === m}
                  onClick={() => setPlainMode(m)}
                  className={`px-3 py-1 rounded-full text-[0.7rem] font-semibold transition ${
                    plainMode === m
                      ? "bg-[var(--background)] border border-[var(--border)]"
                      : "opacity-75 hover:opacity-100"
                  }`}
                >
                  {m === "text" ? "Teks" : "HEX"}
                </button>
              ))}
            </div>
          </div>

          {plainMode === "text" ? (
            <textarea
              className="input font-sans min-h-[120px] resize-y"
              value={plainText}
              onChange={(e) => setPlainText(e.target.value)}
              placeholder="Tulis pesan…"
              spellCheck={false}
            />
          ) : (
            <textarea
              className="input font-mono min-h-[120px] resize-y"
              value={plainHex}
              onChange={(e) => setPlainHex(e.target.value)}
              placeholder="Hex payload…"
              spellCheck={false}
            />
          )}

          <label className="flex flex-col gap-1.5">
            <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
              Additional Authenticated Data (opsional)
            </span>
            <input
              className="input"
              value={aad}
              onChange={(e) => setAad(e.target.value)}
              placeholder="mis. header=message-1"
              spellCheck={false}
            />
          </label>

          <button
            className="btn-primary self-start"
            disabled={busy || !subtleOk}
            onClick={doEncrypt}
          >
            Enkripsi →
          </button>

          {envelope ? (
            <div className="panel-tight p-3 flex flex-col gap-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
                  Envelope
                </span>
                <div className="flex gap-2">
                  <CopyButton value={envelopeText} label="Salin JSON" />
                  <button
                    className="btn-ghost text-xs"
                    onClick={useEnvelopeAsInput}
                  >
                    Gunakan untuk dekripsi →
                  </button>
                </div>
              </div>
              <pre className="text-[0.72rem] font-mono whitespace-pre-wrap break-all opacity-85">
                {envelopeText}
              </pre>
            </div>
          ) : null}
        </div>

        <div className="panel p-5 flex flex-col gap-4">
          <h2 className="text-lg font-semibold tracking-tight">Dekripsi</h2>
          <label className="flex flex-col gap-1.5">
            <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
              Envelope JSON
            </span>
            <textarea
              className="input font-mono min-h-[180px] resize-y"
              value={envelopeInput}
              onChange={(e) => setEnvelopeInput(e.target.value)}
              placeholder='{"algorithm":"AES-GCM",...}'
              spellCheck={false}
            />
          </label>

          <button
            className="btn-primary self-start"
            disabled={busy || !subtleOk}
            onClick={doDecrypt}
          >
            Dekripsi ←
          </button>

          {decryptedOut ? (
            <div className="panel-tight p-3 flex flex-col gap-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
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
        <div className="panel p-4 text-sm text-[var(--danger)] border-[var(--danger)] font-mono">
          {error}
        </div>
      ) : null}

      <section className="panel-tight p-4 text-xs opacity-75 leading-relaxed">
        <b>Catatan kriptografi:</b> AES-GCM menggabungkan enkripsi
        counter-mode dengan GHASH untuk menghasilkan tag otentikasi. IV
        (nonce) 96-bit <b>tidak boleh</b> diulang untuk kunci yang sama —
        kombinasi kunci+IV identik pada dua pesan berbeda akan membocorkan
        keystream. Halaman ini selalu menggunakan IV fresh-random dari{" "}
        <code>crypto.getRandomValues</code>.
      </section>

      {/* Helper: show B64 representation near the top for debugging/teaching */}
      {envelope ? (
        <section className="panel-tight p-4 text-xs">
          <div className="font-semibold opacity-75 mb-2">
            Breakdown (base64 ↔ hex)
          </div>
          <dl className="grid gap-2 sm:grid-cols-2 font-mono">
            <div>
              <dt className="opacity-60">IV</dt>
              <dd className="break-all">
                b64: {envelope.iv} · hex:{" "}
                {bytesToHex(base64ToBytes(envelope.iv))}
              </dd>
            </div>
            <div>
              <dt className="opacity-60">Ciphertext || Tag</dt>
              <dd className="break-all">
                b64: {envelope.ciphertext}
                <br />
                len: {base64ToBytes(envelope.ciphertext).length} byte · tag 16 B
              </dd>
            </div>
          </dl>
        </section>
      ) : null}
    </div>
  );
}
