/**
 * Client-side WebCrypto wrappers.
 *
 * All operations target the browser's SubtleCrypto implementation and are
 * intended to run inside Client Components (`"use client"`).
 *
 * Design principles:
 *   - Prefer authenticated encryption (AES-GCM).
 *   - Generate IV/nonce fresh for EVERY encryption (96-bit random).
 *   - Keep the master `CryptoKey` non-extractable whenever possible.
 *   - Do not leak raw key bytes into logs or component state.
 */

"use client";

import { base64ToBytes, bytesToBase64, randomBytes } from "./utils";

// ---------------------------------------------------------------------------
// Feature detection
// ---------------------------------------------------------------------------

/** True when SubtleCrypto is available (must be secure context). */
export function isSubtleAvailable(): boolean {
  return (
    typeof globalThis !== "undefined" &&
    typeof globalThis.crypto !== "undefined" &&
    typeof globalThis.crypto.subtle !== "undefined"
  );
}

function subtle(): SubtleCrypto {
  if (!isSubtleAvailable()) {
    throw new Error(
      "WebCrypto API tidak tersedia. Pastikan halaman dibuka melalui https:// atau localhost.",
    );
  }
  return globalThis.crypto.subtle;
}

// ---------------------------------------------------------------------------
// AES-GCM
// ---------------------------------------------------------------------------

export type AesBitLength = 128 | 192 | 256;

export interface AesGcmCiphertext {
  /** 12-byte IV used for this ciphertext. Stored alongside CT — safe to expose. */
  iv: Uint8Array;
  /** Ciphertext + authentication tag (tag appended as per WebCrypto spec). */
  ciphertext: Uint8Array;
}

export interface AesGcmEnvelope {
  algorithm: "AES-GCM";
  keyLength: AesBitLength;
  iv: string; // base64
  ciphertext: string; // base64 (CT || tag)
  createdAt: string; // ISO timestamp
}

/** Generate a non-extractable AES-GCM `CryptoKey` of the given bit length. */
export async function generateAesKey(
  length: AesBitLength = 256,
  extractable = false,
): Promise<CryptoKey> {
  return subtle().generateKey(
    { name: "AES-GCM", length },
    extractable,
    ["encrypt", "decrypt"],
  );
}

/** Import raw bytes as an AES-GCM `CryptoKey`. */
export async function importAesKey(
  raw: Uint8Array,
  extractable = false,
): Promise<CryptoKey> {
  if (![16, 24, 32].includes(raw.length)) {
    throw new Error("Kunci AES harus 16/24/32 byte (128/192/256 bit).");
  }
  return subtle().importKey(
    "raw",
    raw as BufferSource,
    { name: "AES-GCM" },
    extractable,
    ["encrypt", "decrypt"],
  );
}

/** Export a `CryptoKey` back to raw bytes — only works if key was extractable. */
export async function exportAesKey(key: CryptoKey): Promise<Uint8Array> {
  const buf = await subtle().exportKey("raw", key);
  return new Uint8Array(buf);
}

/** Encrypt plaintext bytes with AES-GCM. IV is fresh-random (96 bits). */
export async function aesGcmEncrypt(
  key: CryptoKey,
  plaintext: Uint8Array,
  additionalData?: Uint8Array,
): Promise<AesGcmCiphertext> {
  const iv = randomBytes(12);
  const params: AesGcmParams = {
    name: "AES-GCM",
    iv: iv as BufferSource,
    tagLength: 128,
  };
  if (additionalData) params.additionalData = additionalData as BufferSource;
  const ct = await subtle().encrypt(params, key, plaintext as BufferSource);
  return { iv, ciphertext: new Uint8Array(ct) };
}

/** Decrypt an AES-GCM envelope. Throws on tag mismatch. */
export async function aesGcmDecrypt(
  key: CryptoKey,
  envelope: AesGcmCiphertext,
  additionalData?: Uint8Array,
): Promise<Uint8Array> {
  const params: AesGcmParams = {
    name: "AES-GCM",
    iv: envelope.iv as BufferSource,
    tagLength: 128,
  };
  if (additionalData) params.additionalData = additionalData as BufferSource;
  const pt = await subtle().decrypt(
    params,
    key,
    envelope.ciphertext as BufferSource,
  );
  return new Uint8Array(pt);
}

/** Serialize AES-GCM ciphertext to a portable JSON envelope (base64). */
export function toEnvelope(
  ct: AesGcmCiphertext,
  keyLength: AesBitLength,
): AesGcmEnvelope {
  return {
    algorithm: "AES-GCM",
    keyLength,
    iv: bytesToBase64(ct.iv),
    ciphertext: bytesToBase64(ct.ciphertext),
    createdAt: new Date().toISOString(),
  };
}

/** Parse a JSON envelope back into raw IV + ciphertext. */
export function fromEnvelope(env: AesGcmEnvelope): AesGcmCiphertext {
  return {
    iv: base64ToBytes(env.iv),
    ciphertext: base64ToBytes(env.ciphertext),
  };
}

// ---------------------------------------------------------------------------
// PBKDF2 — derive AES-GCM key from a passphrase (for Vault feature).
// ---------------------------------------------------------------------------

export interface PbkdfParams {
  salt: Uint8Array;
  iterations: number;
  hash: "SHA-256" | "SHA-384" | "SHA-512";
  keyLength: AesBitLength;
}

/** Default PBKDF2 parameters for UI flows. */
export const DEFAULT_PBKDF_PARAMS = {
  iterations: 210_000,
  hash: "SHA-256" as const,
  keyLength: 256 as AesBitLength,
};

/** Derive an AES-GCM `CryptoKey` from a passphrase using PBKDF2. */
export async function deriveKeyFromPassphrase(
  passphrase: string,
  params: Partial<PbkdfParams> = {},
): Promise<{ key: CryptoKey; params: PbkdfParams }> {
  const finalParams: PbkdfParams = {
    salt: params.salt ?? randomBytes(16),
    iterations: params.iterations ?? DEFAULT_PBKDF_PARAMS.iterations,
    hash: params.hash ?? DEFAULT_PBKDF_PARAMS.hash,
    keyLength: params.keyLength ?? DEFAULT_PBKDF_PARAMS.keyLength,
  };

  const baseKey = await subtle().importKey(
    "raw",
    new TextEncoder().encode(passphrase) as BufferSource,
    "PBKDF2",
    false,
    ["deriveKey"],
  );

  const key = await subtle().deriveKey(
    {
      name: "PBKDF2",
      salt: finalParams.salt as BufferSource,
      iterations: finalParams.iterations,
      hash: finalParams.hash,
    },
    baseKey,
    { name: "AES-GCM", length: finalParams.keyLength },
    false, // non-extractable
    ["encrypt", "decrypt"],
  );

  return { key, params: finalParams };
}

// ---------------------------------------------------------------------------
// RSA-OAEP
// ---------------------------------------------------------------------------

export type RsaHash = "SHA-256" | "SHA-384" | "SHA-512";
export type RsaModulus = 2048 | 3072 | 4096;

export interface RsaKeyPairPem {
  publicPem: string;
  privatePem: string;
  modulusBits: RsaModulus;
  hash: RsaHash;
}

/** Generate an RSA-OAEP keypair. Private key kept non-extractable by default. */
export async function generateRsaKeyPair(
  modulusBits: RsaModulus = 2048,
  hash: RsaHash = "SHA-256",
  extractablePrivate = true,
): Promise<CryptoKeyPair> {
  return subtle().generateKey(
    {
      name: "RSA-OAEP",
      modulusLength: modulusBits,
      publicExponent: new Uint8Array([0x01, 0x00, 0x01]),
      hash,
    },
    extractablePrivate,
    ["encrypt", "decrypt"],
  );
}

/** Encrypt small plaintext with an RSA-OAEP public key. */
export async function rsaOaepEncrypt(
  publicKey: CryptoKey,
  plaintext: Uint8Array,
): Promise<Uint8Array> {
  const ct = await subtle().encrypt(
    { name: "RSA-OAEP" },
    publicKey,
    plaintext as BufferSource,
  );
  return new Uint8Array(ct);
}

/** Decrypt with RSA-OAEP private key. */
export async function rsaOaepDecrypt(
  privateKey: CryptoKey,
  ciphertext: Uint8Array,
): Promise<Uint8Array> {
  const pt = await subtle().decrypt(
    { name: "RSA-OAEP" },
    privateKey,
    ciphertext as BufferSource,
  );
  return new Uint8Array(pt);
}

/** Export both halves of an RSA keypair as PEM strings (SPKI + PKCS#8). */
export async function exportRsaKeyPairPem(
  pair: CryptoKeyPair,
  hash: RsaHash = "SHA-256",
  modulusBits: RsaModulus = 2048,
): Promise<RsaKeyPairPem> {
  const [pub, priv] = await Promise.all([
    subtle().exportKey("spki", pair.publicKey),
    subtle().exportKey("pkcs8", pair.privateKey),
  ]);
  return {
    publicPem: wrapPem(new Uint8Array(pub), "PUBLIC KEY"),
    privatePem: wrapPem(new Uint8Array(priv), "PRIVATE KEY"),
    modulusBits,
    hash,
  };
}

/** Import a PEM-encoded RSA public key (SPKI) for OAEP encryption. */
export async function importRsaPublicKeyPem(
  pem: string,
  hash: RsaHash = "SHA-256",
): Promise<CryptoKey> {
  const raw = pemToBytes(pem, "PUBLIC KEY");
  return subtle().importKey(
    "spki",
    raw as BufferSource,
    { name: "RSA-OAEP", hash },
    true,
    ["encrypt"],
  );
}

/** Import a PEM-encoded RSA private key (PKCS#8) for OAEP decryption. */
export async function importRsaPrivateKeyPem(
  pem: string,
  hash: RsaHash = "SHA-256",
): Promise<CryptoKey> {
  const raw = pemToBytes(pem, "PRIVATE KEY");
  return subtle().importKey(
    "pkcs8",
    raw as BufferSource,
    { name: "RSA-OAEP", hash },
    true,
    ["decrypt"],
  );
}

// ---------------------------------------------------------------------------
// PEM helpers
// ---------------------------------------------------------------------------

function wrapPem(bytes: Uint8Array, label: string): string {
  const b64 = bytesToBase64(bytes);
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

function pemToBytes(pem: string, label: string): Uint8Array {
  const header = `-----BEGIN ${label}-----`;
  const footer = `-----END ${label}-----`;
  const start = pem.indexOf(header);
  const end = pem.indexOf(footer);
  if (start === -1 || end === -1) {
    throw new Error(`PEM tidak valid: label ${label} tidak ditemukan.`);
  }
  const body = pem.slice(start + header.length, end).replace(/\s+/g, "");
  return base64ToBytes(body);
}

// ---------------------------------------------------------------------------
// Hashing helper — for integrity checks and UI previews.
// ---------------------------------------------------------------------------

/** Compute SHA-256 digest of bytes; returns lowercase hex. */
export async function sha256Hex(bytes: Uint8Array): Promise<string> {
  const digest = await subtle().digest("SHA-256", bytes as BufferSource);
  const view = new Uint8Array(digest);
  let out = "";
  for (let i = 0; i < view.length; i++) {
    out += view[i].toString(16).padStart(2, "0");
  }
  return out;
}
