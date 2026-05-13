/**
 * Session-scoped key management.
 *
 * Stores non-extractable `CryptoKey` handles in-memory and keeps a tiny
 * metadata breadcrumb in `sessionStorage` so the UI can reflect key state
 * across route changes WITHOUT ever writing raw key bytes to storage.
 *
 * The SPEC explicitly forbids plaintext keys in LocalStorage. We honor it by:
 *   1. Keeping the `CryptoKey` handles in a module-scoped Map (lives only
 *      while the tab is open, cleared on refresh).
 *   2. Persisting only metadata (id, algorithm, length, createdAt) in
 *      `sessionStorage` — never the raw material.
 */

"use client";

import { generateAesKey, type AesBitLength } from "./webcrypto";

const METADATA_STORAGE_KEY = "kdi:session-keys:v1";

/** Publicly safe metadata describing a session key. */
export interface SessionKeyMeta {
  id: string;
  label: string;
  algorithm: "AES-GCM";
  length: AesBitLength;
  createdAt: string;
  rotatedFrom?: string;
}

interface KeyEntry {
  key: CryptoKey;
  meta: SessionKeyMeta;
}

/** Module-scoped in-memory registry. Cleared on page refresh — by design. */
const registry = new Map<string, KeyEntry>();

type Listener = () => void;
const listeners = new Set<Listener>();

/**
 * Cached snapshot for `useSyncExternalStore`. Rebuilt only inside `notify()`
 * so that `getSnapshot` returns a stable reference between mutations. Without
 * this, every render would produce a fresh array and React would detect an
 * infinite update loop.
 */
const EMPTY_META: readonly SessionKeyMeta[] = Object.freeze([]);
let cachedSnapshot: SessionKeyMeta[] = [];

function rebuildSnapshot() {
  cachedSnapshot = Array.from(registry.values())
    .map((e) => e.meta)
    .sort((a, b) => (a.createdAt < b.createdAt ? 1 : -1));
}

function notify() {
  rebuildSnapshot();
  for (const fn of listeners) fn();
}

function isBrowser(): boolean {
  return typeof window !== "undefined" && typeof window.sessionStorage !== "undefined";
}

function persistMetadata() {
  if (!isBrowser()) return;
  const list = Array.from(registry.values()).map((e) => e.meta);
  try {
    window.sessionStorage.setItem(METADATA_STORAGE_KEY, JSON.stringify(list));
  } catch {
    // sessionStorage quota exceeded or disabled — fail silently.
  }
}

/** Load metadata breadcrumbs (without keys). Used to show "keys were here" hints. */
export function loadPersistedMetadata(): SessionKeyMeta[] {
  if (!isBrowser()) return [];
  try {
    const raw = window.sessionStorage.getItem(METADATA_STORAGE_KEY);
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    if (!Array.isArray(parsed)) return [];
    return parsed.filter(
      (x): x is SessionKeyMeta =>
        typeof x === "object" &&
        x !== null &&
        "id" in x &&
        "algorithm" in x,
    );
  } catch {
    return [];
  }
}

function randomId(): string {
  if (typeof crypto !== "undefined" && "randomUUID" in crypto) {
    return crypto.randomUUID();
  }
  return `k_${Math.random().toString(36).slice(2, 10)}${Date.now().toString(36)}`;
}

/** Generate a new AES-GCM session key. Returns metadata; key handle stays in registry. */
export async function createSessionKey(
  label: string,
  length: AesBitLength = 256,
): Promise<SessionKeyMeta> {
  const key = await generateAesKey(length, false);
  const meta: SessionKeyMeta = {
    id: randomId(),
    label: label.trim() || "Unnamed Key",
    algorithm: "AES-GCM",
    length,
    createdAt: new Date().toISOString(),
  };
  registry.set(meta.id, { key, meta });
  persistMetadata();
  notify();
  return meta;
}

/** Rotate a key: create a fresh one, mark provenance, keep the old alive for decryption. */
export async function rotateSessionKey(oldId: string): Promise<SessionKeyMeta> {
  const old = registry.get(oldId);
  if (!old) throw new Error("Kunci sumber tidak ditemukan — mungkin sudah dihapus.");
  const key = await generateAesKey(old.meta.length, false);
  const meta: SessionKeyMeta = {
    id: randomId(),
    label: `${old.meta.label} (rotated)`,
    algorithm: "AES-GCM",
    length: old.meta.length,
    createdAt: new Date().toISOString(),
    rotatedFrom: oldId,
  };
  registry.set(meta.id, { key, meta });
  persistMetadata();
  notify();
  return meta;
}

/** Retrieve a live `CryptoKey` handle by id. Returns null if missing. */
export function getSessionKey(id: string): CryptoKey | null {
  return registry.get(id)?.key ?? null;
}

/** Retrieve metadata by id. */
export function getSessionKeyMeta(id: string): SessionKeyMeta | null {
  return registry.get(id)?.meta ?? null;
}

/** List all session keys currently resident in memory. Returns a cached snapshot. */
export function listSessionKeys(): SessionKeyMeta[] {
  return cachedSnapshot;
}

/** Destroy a key (remove handle + metadata breadcrumb). */
export function destroySessionKey(id: string): boolean {
  const ok = registry.delete(id);
  if (ok) {
    persistMetadata();
    notify();
  }
  return ok;
}

/** Wipe all keys from memory and sessionStorage. */
export function destroyAllSessionKeys(): void {
  registry.clear();
  if (isBrowser()) {
    try {
      window.sessionStorage.removeItem(METADATA_STORAGE_KEY);
    } catch {
      // ignore
    }
  }
  notify();
}

/** Subscribe to changes — returns an unsubscribe function. */
export function subscribe(listener: Listener): () => void {
  listeners.add(listener);
  return () => listeners.delete(listener);
}

/**
 * React hook companion: returns current key list and re-renders on changes.
 * Kept here (not in a separate hook file) to co-locate with storage logic.
 */
import { useSyncExternalStore } from "react";

function getServerSnapshotMeta(): SessionKeyMeta[] {
  return EMPTY_META as SessionKeyMeta[];
}

export function useSessionKeys(): SessionKeyMeta[] {
  return useSyncExternalStore(subscribe, listSessionKeys, getServerSnapshotMeta);
}

// Shared no-op subscribe for "is this the client?" pattern.
const noopSubscribe = () => () => {};
const getClientTrue = () => true;
const getClientFalse = () => false;

/** True once mounted on the client — useful for hydration-safe UIs. */
export function useIsClient(): boolean {
  return useSyncExternalStore(noopSubscribe, getClientTrue, getClientFalse);
}
