"use client";

import { useMemo, useState } from "react";
import {
  decryptBlock,
  encryptBlock,
  stateToMatrix,
  type AesTrace,
} from "@/lib/crypto/aes-core";
import { bytesToHex, hexToBytes, normalizeKeyToBytes, utf8ToBytes } from "@/lib/crypto/utils";
import { CopyButton } from "@/components/copy-button";

type InputMode = "text" | "hex";
type Direction = "encrypt" | "decrypt";

const DEFAULT_TEXT = "Two One Nine Two"; // 16 bytes — FIPS 197 sample feel
const DEFAULT_HEX = "3243f6a8885a308d313198a2e0370734";
const DEFAULT_KEY_TEXT = "Thats my Kung Fu"; // 16 bytes
const DEFAULT_KEY_HEX = "2b7e151628aed2a6abf7158809cf4f3c";

function padOrTruncate(bytes: Uint8Array, n: number): Uint8Array {
  if (bytes.length === n) return bytes;
  const out = new Uint8Array(n);
  out.set(bytes.subarray(0, Math.min(n, bytes.length)));
  return out;
}

function inputToBytes(value: string, mode: InputMode, size: number): Uint8Array {
  if (mode === "hex") {
    const parsed = hexToBytes(value);
    return padOrTruncate(parsed, size);
  }
  return padOrTruncate(utf8ToBytes(value), size);
}

interface MatrixProps {
  label: string;
  bytes: number[];
  highlight?: Set<number>;
}

function Matrix({ label, bytes, highlight }: MatrixProps) {
  const rows = stateToMatrix(bytes);
  return (
    <div className="flex flex-col gap-2">
      <div className="text-[0.7rem] uppercase tracking-widest opacity-60 font-mono">
        {label}
      </div>
      <div className="grid grid-cols-4 gap-1.5">
        {rows.map((row, r) =>
          row.map((cell, c) => {
            const idx = c * 4 + r;
            const changed = highlight?.has(idx);
            return (
              <div
                key={`${r}-${c}`}
                className={`aes-cell${changed ? " changed" : ""}`}
              >
                {cell}
              </div>
            );
          }),
        )}
      </div>
    </div>
  );
}

function diffIndices(a: number[], b: number[]): Set<number> {
  const out = new Set<number>();
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    if (a[i] !== b[i]) out.add(i);
  }
  return out;
}

export default function AesVisualizerPage() {
  const [direction, setDirection] = useState<Direction>("encrypt");
  const [mode, setMode] = useState<InputMode>("text");
  const [inputText, setInputText] = useState(DEFAULT_TEXT);
  const [inputHex, setInputHex] = useState(DEFAULT_HEX);
  const [keyText, setKeyText] = useState(DEFAULT_KEY_TEXT);
  const [keyHex, setKeyHex] = useState(DEFAULT_KEY_HEX);
  const [trace, setTrace] = useState<AesTrace | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [activeRound, setActiveRound] = useState(0);

  const currentInput = mode === "hex" ? inputHex : inputText;

  function run() {
    setError(null);
    try {
      const block =
        mode === "hex"
          ? padOrTruncate(hexToBytes(inputHex), 16)
          : padOrTruncate(utf8ToBytes(inputText), 16);
      const key =
        mode === "hex"
          ? padOrTruncate(hexToBytes(keyHex), 16)
          : normalizeKeyToBytes(keyText, 16);

      const result =
        direction === "encrypt"
          ? encryptBlock(block, key)
          : decryptBlock(block, key);

      setTrace(result.trace);
      setActiveRound(0);
    } catch (err) {
      const message = err instanceof Error ? err.message : "Gagal memproses.";
      setError(message);
      setTrace(null);
    }
  }

  function loadSample() {
    setMode("hex");
    setInputHex(DEFAULT_HEX);
    setKeyHex(DEFAULT_KEY_HEX);
    setError(null);
  }

  const activeTrace = trace;
  const activeRoundData = activeTrace?.rounds[activeRound] ?? null;

  const inputBytesPreview = useMemo(() => {
    try {
      return bytesToHex(inputToBytes(currentInput, mode, 16));
    } catch {
      return "—";
    }
  }, [currentInput, mode]);

  const keyBytesPreview = useMemo(() => {
    try {
      if (mode === "hex") return bytesToHex(padOrTruncate(hexToBytes(keyHex), 16));
      return bytesToHex(normalizeKeyToBytes(keyText, 16));
    } catch {
      return "—";
    }
  }, [mode, keyHex, keyText]);

  return (
    <div className="flex flex-col gap-6">
      <div className="flex flex-col gap-3">
        <span className="text-xs uppercase tracking-[0.2em] opacity-60 font-mono">
          Laboratorium AES-128
        </span>
        <h1 className="text-2xl sm:text-3xl font-semibold tracking-tight">
          Visualizer Ronde AES-128
        </h1>
        <p className="text-sm opacity-75 max-w-3xl">
          Bedah transformasi state 4×4 byte pada setiap ronde AES. Plaintext
          dan kunci diproses 16 byte (128-bit) per blok. Gunakan mode HEX untuk
          mencocokkan vektor uji FIPS 197.
        </p>
      </div>

      <section className="panel p-5 grid gap-4">
        <div className="flex flex-wrap gap-3 items-center">
          <div
            role="tablist"
            aria-label="Arah operasi"
            className="inline-flex rounded-full border border-[var(--border)] bg-[var(--panel-2)] p-0.5"
          >
            {(["encrypt", "decrypt"] as const).map((d) => (
              <button
                key={d}
                role="tab"
                aria-selected={direction === d}
                onClick={() => setDirection(d)}
                className={`px-3 py-1.5 rounded-full text-xs font-semibold transition ${
                  direction === d
                    ? "bg-gradient-to-r from-[var(--accent)] to-[var(--accent-2)] text-[#0b0f1a]"
                    : "opacity-75 hover:opacity-100"
                }`}
              >
                {d === "encrypt" ? "Enkripsi" : "Dekripsi"}
              </button>
            ))}
          </div>

          <div
            role="tablist"
            aria-label="Mode input"
            className="inline-flex rounded-full border border-[var(--border)] bg-[var(--panel-2)] p-0.5"
          >
            {(["text", "hex"] as const).map((m) => (
              <button
                key={m}
                role="tab"
                aria-selected={mode === m}
                onClick={() => setMode(m)}
                className={`px-3 py-1.5 rounded-full text-xs font-semibold transition ${
                  mode === m
                    ? "bg-[var(--background)] border border-[var(--border)]"
                    : "opacity-75 hover:opacity-100"
                }`}
              >
                {m === "text" ? "Teks (UTF-8)" : "HEX"}
              </button>
            ))}
          </div>

          <button type="button" className="btn-ghost text-xs" onClick={loadSample}>
            Muat contoh FIPS 197
          </button>
        </div>

        <div className="grid gap-3 md:grid-cols-2">
          <label className="flex flex-col gap-1.5">
            <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
              {direction === "encrypt" ? "Plaintext (16 B)" : "Ciphertext (16 B)"}
            </span>
            {mode === "hex" ? (
              <input
                className="input font-mono"
                value={inputHex}
                onChange={(e) => setInputHex(e.target.value)}
                placeholder="32 hex chars (16 byte)"
                spellCheck={false}
              />
            ) : (
              <input
                className="input"
                value={inputText}
                onChange={(e) => setInputText(e.target.value)}
                placeholder="Tepat 16 karakter (di-pad/dipotong)"
                spellCheck={false}
              />
            )}
            <span className="text-[0.7rem] opacity-60 font-mono">
              bytes: {inputBytesPreview}
            </span>
          </label>

          <label className="flex flex-col gap-1.5">
            <span className="text-xs uppercase tracking-widest opacity-60 font-mono">
              Kunci AES-128 (16 B)
            </span>
            {mode === "hex" ? (
              <input
                className="input font-mono"
                value={keyHex}
                onChange={(e) => setKeyHex(e.target.value)}
                placeholder="32 hex chars"
                spellCheck={false}
              />
            ) : (
              <input
                className="input"
                value={keyText}
                onChange={(e) => setKeyText(e.target.value)}
                placeholder="Tepat 16 karakter"
                spellCheck={false}
              />
            )}
            <span className="text-[0.7rem] opacity-60 font-mono">
              bytes: {keyBytesPreview}
            </span>
          </label>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          <button className="btn-primary" onClick={run}>
            Jalankan {direction === "encrypt" ? "Enkripsi" : "Dekripsi"}
          </button>
          {error ? (
            <span className="text-xs text-[var(--danger)] font-mono">
              {error}
            </span>
          ) : null}
        </div>
      </section>

      {activeTrace ? (
        <section className="grid gap-4 lg:grid-cols-[280px_1fr]">
          <aside className="panel p-3 flex flex-col gap-1 max-h-[560px] overflow-y-auto">
            <div className="text-[0.7rem] uppercase tracking-widest opacity-60 font-mono px-2 py-1">
              {activeTrace.rounds.length} ronde
            </div>
            {activeTrace.rounds.map((r, idx) => (
              <button
                key={r.index}
                onClick={() => setActiveRound(idx)}
                className={`text-left px-3 py-2 rounded-lg transition text-sm ${
                  activeRound === idx
                    ? "bg-[color-mix(in_srgb,var(--accent)_22%,transparent)] border border-[color-mix(in_srgb,var(--accent)_60%,var(--border)_40%)]"
                    : "hover:bg-[var(--panel-2)] border border-transparent"
                }`}
              >
                <div className="font-semibold">{r.label}</div>
                <div className="text-[0.7rem] opacity-60 font-mono truncate">
                  {r.steps.length} langkah
                </div>
              </button>
            ))}
          </aside>

          <div className="panel p-5 flex flex-col gap-5">
            {activeRoundData ? (
              <>
                <div className="flex items-baseline justify-between gap-3 flex-wrap">
                  <h2 className="text-lg font-semibold tracking-tight">
                    {activeRoundData.label}
                  </h2>
                  <span className="text-xs opacity-60 font-mono">
                    state setelah ronde:{" "}
                    <span className="text-[var(--foreground)]">
                      {bytesToHex(Uint8Array.from(activeRoundData.stateAfter))}
                    </span>
                  </span>
                </div>

                <div className="flex flex-col gap-6">
                  {activeRoundData.steps.map((step, i) => {
                    const diff = diffIndices(step.before, step.after);
                    return (
                      <div key={i} className="panel-tight p-4 flex flex-col gap-4">
                        <div className="flex items-center justify-between gap-2 flex-wrap">
                          <div className="flex items-center gap-2">
                            <span className="badge">{step.name}</span>
                            <span className="text-xs opacity-70">
                              {step.description}
                            </span>
                          </div>
                          <CopyButton
                            value={bytesToHex(Uint8Array.from(step.after))}
                            label="Salin hex output"
                          />
                        </div>

                        <div className="grid gap-4 sm:grid-cols-[1fr_auto_1fr] items-center">
                          <Matrix label="Sebelum" bytes={step.before} />
                          <div
                            aria-hidden
                            className="hidden sm:block text-2xl text-center opacity-40"
                          >
                            →
                          </div>
                          <Matrix
                            label="Sesudah"
                            bytes={step.after}
                            highlight={diff}
                          />
                        </div>

                        {step.roundKey ? (
                          <div className="pt-2 border-t border-[var(--border)]">
                            <Matrix label="Round key" bytes={step.roundKey} />
                          </div>
                        ) : null}
                      </div>
                    );
                  })}
                </div>
              </>
            ) : null}
          </div>
        </section>
      ) : null}

      {activeTrace ? (
        <section className="panel p-5 grid gap-3">
          <div className="flex items-baseline justify-between gap-3 flex-wrap">
            <h2 className="text-lg font-semibold tracking-tight">Ringkasan</h2>
            <span className="badge">
              {activeTrace.direction === "encrypt" ? "Enkripsi" : "Dekripsi"}
            </span>
          </div>
          <dl className="grid gap-3 sm:grid-cols-2 text-sm font-mono">
            <div>
              <dt className="opacity-60 text-xs uppercase tracking-widest">
                Plaintext
              </dt>
              <dd className="break-all">
                {bytesToHex(Uint8Array.from(activeTrace.plaintext))}
              </dd>
            </div>
            <div>
              <dt className="opacity-60 text-xs uppercase tracking-widest">
                Ciphertext
              </dt>
              <dd className="break-all">
                {bytesToHex(Uint8Array.from(activeTrace.ciphertext))}
              </dd>
            </div>
            <div>
              <dt className="opacity-60 text-xs uppercase tracking-widest">Key</dt>
              <dd className="break-all">
                {bytesToHex(Uint8Array.from(activeTrace.key))}
              </dd>
            </div>
            <div>
              <dt className="opacity-60 text-xs uppercase tracking-widest">
                Round keys (0..10)
              </dt>
              <dd className="flex flex-col gap-0.5 text-[0.7rem] opacity-85">
                {activeTrace.roundKeys.map((rk, i) => (
                  <span key={i} className="break-all">
                    <span className="opacity-50">RK{i}: </span>
                    {bytesToHex(Uint8Array.from(rk))}
                  </span>
                ))}
              </dd>
            </div>
          </dl>
        </section>
      ) : null}
    </div>
  );
}
