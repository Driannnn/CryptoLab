/**
 * Secure Vault storage — passphrase-derived AES-GCM encryption of messages.
 *
 * All ciphertexts are stored in `sessionStorage` (cleared on tab close) along
 * with the salt and PBKDF2 parameters needed to rederive the key.
 *
 * IMPORTANT: We do NOT persist the derived key or the passphrase. The user
 * must re-enter the passphrase each session to decrypt their vault items.
 */

"use client";

import {
  deriveKeyFromPassphrase,
  aesGcmEncrypt,
  aesGcmDecrypt,
  type AesBitLength,
} from "./webcrypto";
import { base64ToBytes, bytesToBase64, bytesToUtf8, utf8ToBytes } from "./utils";

const VAULT_STORAGE_KEY = "kdi:vault:v1";

export interface VaultItem {
  id: string;
  title: string;
  createdAt: string;
  /** Base64-encoded salt used for PBKDF2 derivation. */
  salt: string;
  iterations: number;
  hash: "SHA-256" | "SHA-384" | "SHA-512";
  keyLength: AesBitLength;
  /** Base64-encoded 12-byte IV. */
  iv: string;
  /** Base64-encoded (CT || GCM tag). */
  ciphertext: string;
}

function isBrowser(): boolean {
  return typeof window !== "undefined" && typeof window.sessionStorage !== "undefined";
}

/**
 * Cached snapshot so that `useSyncExternalStore` receives a stable reference
 * across renders. Reading sessionStorage on every `getSnapshot` would return a
 * freshly parsed array each time and trigger React's infinite-loop guard.
 */
let cachedItems: VaultItem[] | null = null;

function readFromStorage(): VaultItem[] {
  if (!isBrowser()) return [];
  try {
    const raw = window.sessionStorage.getItem(VAULT_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (x): x is VaultItem =>
        typeof x === "object" &&
        x !== null &&
        "id" in x &&
        "ciphertext" in x,
    );
  } catch {
    return [];
  }
}

/** Load the entire vault (ciphertexts only). Returns a cached, stable reference. */
export function loadVault(): VaultItem[] {
  if (cachedItems === null) {
    cachedItems = readFromStorage();
  }
  return cachedItems;
}

type Listener = () => void;
const listeners = new Set<Listener>();

function notify() {
  for (const l of listeners) l();
}

function saveVault(items: VaultItem[]): void {
  // Update cached snapshot first so subscribers see the new reference.
  cachedItems = items;
  if (!isBrowser()) {
    notify();
    return;
  }
  try {
    window.sessionStorage.setItem(VAULT_STORAGE_KEY, JSON.stringify(items));
  } catch {
    // quota exceeded — state already updated in memory
  }
  notify();
}

/** Subscribe to vault mutations from this tab. */
export function subscribeVault(listener: Listener): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

function randomId(): string {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) {
    return crypto.randomUUID();
  }
  return `v_${Math.random().toString(36).slice(2, 10)}${Date.now().toString(36)}`;
}

export interface AddItemInput {
  title: string;
  plaintext: string;
  passphrase: string;
}

/** Encrypt a message and append it to the vault. */
export async function addVaultItem(input: AddItemInput): Promise<VaultItem> {
  if (!input.passphrase) throw new Error("Passphrase wajib diisi.");
  if (!input.plaintext) throw new Error("Pesan tidak boleh kosong.");
  const { key, params } = await deriveKeyFromPassphrase(input.passphrase);
  const ct = await aesGcmEncrypt(
    key,
    utf8ToBytes(input.plaintext),
    utf8ToBytes(input.title), // bind title as AAD
  );
  const item: VaultItem = {
    id: randomId(),
    title: input.title.trim() || "Untitled",
    createdAt: new Date().toISOString(),
    salt: bytesToBase64(params.salt),
    iterations: params.iterations,
    hash: params.hash,
    keyLength: params.keyLength,
    iv: bytesToBase64(ct.iv),
    ciphertext: bytesToBase64(ct.ciphertext),
  };
  const next = [item, ...loadVault()];
  saveVault(next);
  return item;
}

/** Attempt to decrypt an item with a passphrase. Throws on wrong passphrase. */
export async function decryptVaultItem(
  item: VaultItem,
  passphrase: string,
): Promise<string> {
  const { key } = await deriveKeyFromPassphrase(passphrase, {
    salt: base64ToBytes(item.salt),
    iterations: item.iterations,
    hash: item.hash,
    keyLength: item.keyLength,
  });
  const pt = await aesGcmDecrypt(
    key,
    {
      iv: base64ToBytes(item.iv),
      ciphertext: base64ToBytes(item.ciphertext),
    },
    utf8ToBytes(item.title),
  );
  return bytesToUtf8(pt);
}

/** Remove a single item from the vault. */
export function deleteVaultItem(id: string): void {
  const next = loadVault().filter((x) => x.id !== id);
  saveVault(next);
}

/** Clear the entire vault. */
export function clearVault(): void {
  cachedItems = [];
  if (isBrowser()) {
    try {
      window.sessionStorage.removeItem(VAULT_STORAGE_KEY);
    } catch {
      // ignore
    }
  }
  notify();
}
