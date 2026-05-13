"use client";

import { useMemo, useState } from "react";
import { PageHeader } from "@/components/page-header";
import { CopyButton } from "@/components/copy-button";
import {
  aesGcmDecrypt,
  aesGcmEncrypt,
  fromEnvelope,
  toEnvelope,
  type AesGcmEnvelope,
} from "@/lib/crypto/webcrypto";
import {
  bytesToUtf8,
  utf8ToBytes,
} from "@/lib/crypto/utils";
import {
  createSessionKey,
  destroyAllSessionKeys,
  destroySessionKey,
  getSessionKey,
  getSessionKeyMeta,
  rotateSessionKey,
  useSessionKeys,
  useIsClient,
  type SessionKeyMeta,
} from "@/lib/crypto/session-keys";

export default function KeysPage() {
  const mounted = useIsClient();
  const keys = useSessionKeys();
  const [label, setLabel] = useState("My Session Key");
  const [length, setLength] = useState<128 | 192 | 256>(256);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [activeId, setActiveId] = useState<string | null>(null);
  const [plaintext, setPlaintext] = useState("Halo dari session key!");
  const [envelope, setEnvelope] = useState<AesGcmEnvelope | null>(null);
  const [envelopeInput, setEnvelopeInput] = useState("");
  const [decrypted, setDecrypted] = useState("");

  const activeMeta = useMemo<SessionKeyMeta | null>(
    () => (activeId ? getSessionKeyMeta(activeId) : null),
    // eslint-disable-next-line react-hooks/exhaustive-deps
    [activeId, keys.length],
  );

  async function handleCreate() {
    setError(null);
    setBusy(true);
    try {
      const meta = await createSessionKey(label, length);
      setActiveId(meta.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal membuat kunci.");
    } finally {
      setBusy(false);
    }
  }

  async function handleRotate(id: string) {
    setError(null);
    setBusy(true);
    try {
      const meta = await rotateSessionKey(id);
      setActiveId(meta.id);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal rotasi kunci.");
    } finally {
      setBusy(false);
    }
  }

  function handleDestroy(id: string) {
    destroySessionKey(id);
    if (activeId === id) setActiveId(null);
  }

  async function handleEncrypt() {
    setError(null);
    setEnvelope(null);
    if (!activeId) return setError("Pilih kunci dulu.");
    const key = getSessionKey(activeId);
    const meta = getSessionKeyMeta(activeId);
    if (!key || !meta) return setError("Kunci tidak tersedia.");
    try {
      const ct = await aesGcmEncrypt(key, utf8ToBytes(plaintext));
      setEnvelope(toEnvelope(ct, meta.length));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Enkripsi gagal.");
    }
  }

  async function handleDecrypt() {
    setError(null);
    setDecrypted("");
    if (!activeId) return setError("Pilih kunci dulu.");
    const key = getSessionKey(activeId);
    if (!key) return setError("Kunci tidak tersedia.");
    try {
      const parsed = JSON.parse(envelopeInput) as AesGcmEnvelope;
      const pt = await aesGcmDecrypt(key, fromEnvelope(parsed));
      setDecrypted(bytesToUtf8(pt));
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Dekripsi gagal.";
      setError(
        /OperationError/.test(msg)
          ? "Tag tidak valid — kemungkinan besar kunci/envelope salah."
          : msg,
      );
    }
  }

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        eyebrow="Session Key Manager"
        title="Kelola kunci tanpa pernah menyentuh raw bytes"
        description="Kunci di-generate sebagai CryptoKey non-extractable. Tidak ada raw material yang pernah disentuh JavaScript — hanya handle yang hidup di memori tab."
      />

      <section className="panel p-5 grid gap-4 sm:grid-cols-[1fr_auto]">
        <div className="grid gap-3 sm:grid-cols-[2fr_auto_auto]">
          <label className="flex flex-col gap-1.5">
            <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
              Label kunci
            </span>
            <input
              className="input"
              value={label}
              onChange={(e) => setLabel(e.target.value)}
              placeholder="mis. Payroll Q1"
            />
          </label>
          <label className="flex flex-col gap-1.5">
            <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
              Panjang
            </span>
            <select
              className="input"
              value={length}
              onChange={(e) =>
                setLength(Number(e.target.value) as 128 | 192 | 256)
              }
            >
              <option value={128}>128-bit</option>
              <option value={192}>192-bit</option>
              <option value={256}>256-bit</option>
            </select>
          </label>
          <div className="flex items-end">
            <button
              className="btn-primary w-full"
              disabled={busy}
              onClick={handleCreate}
            >
              + Buat kunci
            </button>
          </div>
        </div>

        <div className="flex items-end">
          <button
            className="btn-secondary text-xs"
            onClick={destroyAllSessionKeys}
            disabled={!mounted || keys.length === 0}
            title="Hapus semua kunci dari memori tab"
          >
            Wipe semua
          </button>
        </div>
      </section>

      {error ? (
        <div className="panel p-4 text-sm text-[var(--danger)] font-mono">
          {error}
        </div>
      ) : null}

      <section className="grid gap-4 lg:grid-cols-[360px_1fr]">
        <div className="panel p-3 flex flex-col gap-1 max-h-[520px] overflow-y-auto">
          <div className="text-[0.7rem] uppercase tracking-widest opacity-60 font-mono px-2 py-1">
            {mounted ? keys.length : 0} kunci aktif
          </div>
          {!mounted ? (
            <div className="px-3 py-6 text-xs opacity-60">Memuat…</div>
          ) : keys.length === 0 ? (
            <div className="px-3 py-6 text-sm opacity-70">
              Belum ada kunci — buat yang pertama di atas.
            </div>
          ) : (
            keys.map((k) => (
              <div
                key={k.id}
                className={`panel-tight p-3 flex flex-col gap-2 transition ${
                  activeId === k.id
                    ? "ring-1 ring-[color-mix(in_srgb,var(--accent)_60%,transparent)]"
                    : ""
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="font-semibold text-sm truncate">
                      {k.label}
                    </div>
                    <div className="text-[0.68rem] opacity-60 font-mono truncate">
                      {k.id}
                    </div>
                  </div>
                  <span className="badge shrink-0">
                    {k.algorithm} · {k.length}
                  </span>
                </div>
                <div className="text-[0.7rem] opacity-60 font-mono">
                  created {new Date(k.createdAt).toLocaleString()}
                  {k.rotatedFrom ? " · rotated" : ""}
                </div>
                <div className="flex gap-2 flex-wrap">
                  <button
                    className="btn-ghost text-xs"
                    onClick={() => setActiveId(k.id)}
                  >
                    Pilih
                  </button>
                  <button
                    className="btn-ghost text-xs"
                    onClick={() => handleRotate(k.id)}
                    disabled={busy}
                  >
                    Rotasi
                  </button>
                  <button
                    className="btn-ghost text-xs text-[var(--danger)]"
                    onClick={() => handleDestroy(k.id)}
                  >
                    Hapus
                  </button>
                </div>
              </div>
            ))
          )}
        </div>

        <div className="panel p-5 flex flex-col gap-4">
          {activeMeta ? (
            <>
              <div className="flex items-baseline justify-between gap-2 flex-wrap">
                <div>
                  <h2 className="text-lg font-semibold tracking-tight">
                    {activeMeta.label}
                  </h2>
                  <div className="text-xs opacity-60 font-mono">
                    {activeMeta.algorithm} · {activeMeta.length}-bit ·{" "}
                    {activeMeta.id}
                  </div>
                </div>
                <span className="badge">non-extractable</span>
              </div>

              <div className="grid gap-4 md:grid-cols-2">
                <div className="flex flex-col gap-2">
                  <label className="flex flex-col gap-1.5">
                    <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
                      Plaintext
                    </span>
                    <textarea
                      className="input min-h-[110px]"
                      value={plaintext}
                      onChange={(e) => setPlaintext(e.target.value)}
                    />
                  </label>
                  <button className="btn-primary self-start" onClick={handleEncrypt}>
                    Enkripsi
                  </button>
                  {envelope ? (
                    <div className="panel-tight p-3 flex flex-col gap-2">
                      <div className="flex items-center justify-between gap-2">
                        <span className="text-xs opacity-60 uppercase tracking-widest font-mono">
                          Envelope
                        </span>
                        <CopyButton
                          value={JSON.stringify(envelope, null, 2)}
                          label="Salin"
                        />
                      </div>
                      <pre className="text-[0.72rem] font-mono whitespace-pre-wrap break-all opacity-85">
                        {JSON.stringify(envelope, null, 2)}
                      </pre>
                    </div>
                  ) : null}
                </div>

                <div className="flex flex-col gap-2">
                  <label className="flex flex-col gap-1.5">
                    <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
                      Envelope → Dekripsi
                    </span>
                    <textarea
                      className="input font-mono min-h-[110px]"
                      value={envelopeInput}
                      onChange={(e) => setEnvelopeInput(e.target.value)}
                      placeholder='{"algorithm":"AES-GCM",...}'
                    />
                  </label>
                  <button className="btn-primary self-start" onClick={handleDecrypt}>
                    Dekripsi
                  </button>
                  {decrypted ? (
                    <div className="panel-tight p-3">
                      <div className="text-xs opacity-60 mb-1">Plaintext</div>
                      <pre className="text-sm whitespace-pre-wrap break-words">
                        {decrypted}
                      </pre>
                    </div>
                  ) : null}
                </div>
              </div>
            </>
          ) : (
            <div className="text-sm opacity-70 py-8 text-center">
              Pilih (atau buat) kunci untuk mulai enkripsi/dekripsi pesan.
            </div>
          )}
        </div>
      </section>

      <section className="panel-tight p-4 text-xs opacity-75 leading-relaxed">
        <b>Kebijakan penyimpanan:</b> CryptoKey ini di-generate dengan{" "}
        <code>extractable: false</code> dan tersimpan di Map memori modul —
        <b> tidak</b> di LocalStorage. Hanya metadata (id, label, panjang,
        timestamp) yang ditulis ke SessionStorage agar UI sinkron antar route.
        Refresh tab akan memusnahkan semua kunci sesi.
      </section>
    </div>
  );
}
