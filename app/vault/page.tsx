"use client";

import { useState, useSyncExternalStore } from "react";
import { PageHeader } from "@/components/page-header";
import { CopyButton } from "@/components/copy-button";
import {
  addVaultItem,
  clearVault,
  decryptVaultItem,
  deleteVaultItem,
  loadVault,
  subscribeVault,
  type VaultItem,
} from "@/lib/crypto/vault";
import { useIsClient } from "@/lib/crypto/session-keys";

const EMPTY_ITEMS: VaultItem[] = [];

export default function VaultPage() {
  const mounted = useIsClient();
  const items = useSyncExternalStore(
    subscribeVault,
    loadVault,
    () => EMPTY_ITEMS,
  );

  const [title, setTitle] = useState("Nota rahasia");
  const [message, setMessage] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [status, setStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [unlockingId, setUnlockingId] = useState<string | null>(null);
  const [unlockPass, setUnlockPass] = useState("");
  const [revealed, setRevealed] = useState<Record<string, string>>({});

  async function handleAdd() {
    setError(null);
    setStatus(null);
    setBusy(true);
    try {
      await addVaultItem({ title, plaintext: message, passphrase });
      setStatus(`Item "${title}" terenkripsi dan disimpan.`);
      setMessage("");
      setPassphrase("");
    } catch (err) {
      setError(err instanceof Error ? err.message : "Gagal menyimpan.");
    } finally {
      setBusy(false);
    }
  }

  async function handleUnlock(item: VaultItem) {
    setError(null);
    setBusy(true);
    try {
      const plain = await decryptVaultItem(item, unlockPass);
      setRevealed((r) => ({ ...r, [item.id]: plain }));
      setUnlockingId(null);
      setUnlockPass("");
    } catch (err) {
      const msg = err instanceof Error ? err.message : "Gagal dekripsi.";
      setError(
        /OperationError/.test(msg)
          ? "Passphrase salah atau item rusak."
          : msg,
      );
    } finally {
      setBusy(false);
    }
  }

  function handleHide(id: string) {
    setRevealed((r) => {
      const copy = { ...r };
      delete copy[id];
      return copy;
    });
  }

  function handleDelete(id: string) {
    deleteVaultItem(id);
    handleHide(id);
  }

  function handleClear() {
    clearVault();
    setRevealed({});
  }

  return (
    <div className="flex flex-col gap-6">
      <PageHeader
        eyebrow="Secure Vault"
        title="Brankas pesan ber-passphrase"
        description="Setiap item dienkripsi dengan AES-GCM menggunakan kunci yang diturunkan dari passphrase via PBKDF2-SHA256 (210.000 iterasi). Hanya ciphertext + metadata yang tersimpan di sessionStorage — passphrase dan plaintext tidak pernah ditulis ke disk."
      />

      <section className="panel p-5 grid gap-4">
        <h2 className="text-lg font-semibold tracking-tight">Simpan pesan baru</h2>
        <div className="grid gap-3 md:grid-cols-2">
          <label className="flex flex-col gap-1.5">
            <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
              Judul
            </span>
            <input
              className="input"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Judul item"
            />
          </label>
          <label className="flex flex-col gap-1.5">
            <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
              Passphrase
            </span>
            <input
              className="input font-mono"
              type="password"
              value={passphrase}
              onChange={(e) => setPassphrase(e.target.value)}
              placeholder="Minimal 8 karakter"
              autoComplete="new-password"
            />
          </label>
        </div>
        <label className="flex flex-col gap-1.5">
          <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
            Isi pesan
          </span>
          <textarea
            className="input min-h-[120px]"
            value={message}
            onChange={(e) => setMessage(e.target.value)}
            placeholder="Tulis pesan rahasia…"
          />
        </label>
        <div className="flex items-center gap-3 flex-wrap">
          <button
            className="btn-primary"
            disabled={busy || !message || passphrase.length < 8}
            onClick={handleAdd}
          >
            Enkripsi & simpan
          </button>
          {passphrase.length > 0 && passphrase.length < 8 ? (
            <span className="text-xs opacity-70">
              Passphrase minimal 8 karakter.
            </span>
          ) : null}
          {status ? (
            <span className="text-xs text-[var(--success)]">{status}</span>
          ) : null}
        </div>
      </section>

      {error ? (
        <div className="panel p-4 text-sm text-[var(--danger)] font-mono">
          {error}
        </div>
      ) : null}

      <section className="flex flex-col gap-3">
        <div className="flex items-baseline justify-between">
          <h2 className="text-lg font-semibold tracking-tight">
            Isi brankas ({mounted ? items.length : 0})
          </h2>
          {mounted && items.length > 0 ? (
            <button className="btn-ghost text-xs" onClick={handleClear}>
              Kosongkan brankas
            </button>
          ) : null}
        </div>

        {!mounted ? (
          <div className="panel p-5 text-sm opacity-70">Memuat…</div>
        ) : items.length === 0 ? (
          <div className="panel p-5 text-sm opacity-70">
            Brankas kosong. Tulis pesan pertama Anda di atas.
          </div>
        ) : (
          <div className="grid gap-3">
            {items.map((item) => {
              const isOpen = unlockingId === item.id;
              const reveal = revealed[item.id];
              return (
                <article key={item.id} className="panel p-4 flex flex-col gap-3">
                  <div className="flex items-start justify-between gap-3 flex-wrap">
                    <div className="min-w-0">
                      <h3 className="font-semibold tracking-tight truncate">
                        {item.title}
                      </h3>
                      <div className="text-xs opacity-60 font-mono">
                        {new Date(item.createdAt).toLocaleString()} ·{" "}
                        AES-{item.keyLength}-GCM · PBKDF2/{item.hash}/
                        {item.iterations.toLocaleString()}
                      </div>
                    </div>
                    <div className="flex gap-2">
                      {reveal ? (
                        <button
                          className="btn-ghost text-xs"
                          onClick={() => handleHide(item.id)}
                        >
                          Sembunyikan
                        </button>
                      ) : (
                        <button
                          className="btn-secondary text-xs"
                          onClick={() =>
                            setUnlockingId(isOpen ? null : item.id)
                          }
                        >
                          {isOpen ? "Batal" : "Buka"}
                        </button>
                      )}
                      <button
                        className="btn-ghost text-xs text-[var(--danger)]"
                        onClick={() => handleDelete(item.id)}
                      >
                        Hapus
                      </button>
                    </div>
                  </div>

                  {isOpen && !reveal ? (
                    <div className="flex flex-col sm:flex-row gap-2">
                      <input
                        className="input font-mono"
                        type="password"
                        placeholder="Passphrase"
                        value={unlockPass}
                        onChange={(e) => setUnlockPass(e.target.value)}
                        autoComplete="current-password"
                      />
                      <button
                        className="btn-primary"
                        disabled={busy || !unlockPass}
                        onClick={() => handleUnlock(item)}
                      >
                        Dekripsi
                      </button>
                    </div>
                  ) : null}

                  {reveal ? (
                    <div className="panel-tight p-3 flex flex-col gap-2">
                      <div className="flex items-center justify-between">
                        <span className="text-xs opacity-60 uppercase tracking-widest font-mono">
                          Plaintext
                        </span>
                        <CopyButton value={reveal} />
                      </div>
                      <pre className="text-sm whitespace-pre-wrap break-words">
                        {reveal}
                      </pre>
                    </div>
                  ) : null}

                  <details className="text-xs font-mono opacity-70">
                    <summary className="cursor-pointer">
                      Envelope (base64)
                    </summary>
                    <div className="mt-2 grid gap-1 break-all">
                      <div>
                        <span className="opacity-60">salt: </span>
                        {item.salt}
                      </div>
                      <div>
                        <span className="opacity-60">iv: </span>
                        {item.iv}
                      </div>
                      <div>
                        <span className="opacity-60">ciphertext||tag: </span>
                        {item.ciphertext}
                      </div>
                    </div>
                  </details>
                </article>
              );
            })}
          </div>
        )}
      </section>

      <section className="panel-tight p-4 text-xs opacity-75 leading-relaxed">
        <b>Integritas:</b> judul item diikat sebagai Additional Authenticated
        Data (AAD). Perubahan kecil pada judul akan membuat tag gagal
        diverifikasi saat dekripsi — mencegah cipher-misuse.
      </section>
    </div>
  );
}
