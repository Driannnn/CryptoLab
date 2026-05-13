/**
 * Binary / text encoding helpers.
 * Pure functions — safe to use in both Server and Client Components.
 */

/** Convert a hex string (with or without spaces) to Uint8Array. */
export function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/\s+/g, "").toLowerCase();
  if (!/^[0-9a-f]*$/.test(clean)) {
    throw new Error("Input bukan string hex yang valid.");
  }
  if (clean.length % 2 !== 0) {
    throw new Error("Panjang hex harus genap.");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.substr(i * 2, 2), 16);
  }
  return out;
}

/** Convert Uint8Array to lowercase hex string. */
export function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

/** Pretty-print hex in groups of `group` bytes (default 2). */
export function formatHex(bytes: Uint8Array, group = 2): string {
  const hex = bytesToHex(bytes);
  const pairs = hex.match(/.{2}/g) ?? [];
  const chunks: string[] = [];
  for (let i = 0; i < pairs.length; i += group) {
    chunks.push(pairs.slice(i, i + group).join(""));
  }
  return chunks.join(" ");
}

/** UTF-8 encode string to bytes. */
export function utf8ToBytes(text: string): Uint8Array {
  return new TextEncoder().encode(text);
}

/** UTF-8 decode bytes to string. */
export function bytesToUtf8(bytes: Uint8Array): string {
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

/** Base64-encode bytes (browser-safe). */
export function bytesToBase64(bytes: Uint8Array): string {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(
      ...bytes.subarray(i, Math.min(i + chunk, bytes.length)),
    );
  }
  if (typeof btoa === "function") return btoa(bin);
  // Node fallback (only reached in RSC/server).
  return Buffer.from(bytes).toString("base64");
}

/** Decode base64 to bytes (browser-safe). */
export function base64ToBytes(b64: string): Uint8Array {
  const clean = b64.replace(/\s+/g, "");
  if (typeof atob === "function") {
    const bin = atob(clean);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  return new Uint8Array(Buffer.from(clean, "base64"));
}

/** Pad/truncate a key string (UTF-8) to exactly `bytes` bytes. Last-resort UX helper. */
export function normalizeKeyToBytes(key: string, bytes: number): Uint8Array {
  const raw = utf8ToBytes(key);
  if (raw.length === bytes) return raw;
  const out = new Uint8Array(bytes);
  out.set(raw.subarray(0, Math.min(raw.length, bytes)));
  return out;
}

/** Cryptographically random bytes (browser or Node). */
export function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  if (typeof crypto !== "undefined" && crypto.getRandomValues) {
    crypto.getRandomValues(out);
    return out;
  }
  throw new Error("Web Crypto tidak tersedia di environment ini.");
}

/** Constant-time equality to avoid timing leaks on comparisons. */
export function timingSafeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}
