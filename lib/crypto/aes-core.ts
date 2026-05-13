/**
 * AES-128 reference implementation with per-round trace.
 *
 * Purpose: EDUCATIONAL visualization for the KDI course. Students can see
 * each transformation (SubBytes, ShiftRows, MixColumns, AddRoundKey) applied
 * to the 4x4 state matrix round-by-round and cross-check manual calculations.
 *
 * This is NOT intended to replace WebCrypto for real encryption. Production
 * encryption in this app goes through `lib/crypto/webcrypto.ts` (AES-GCM).
 *
 * Block size : 128 bits (16 bytes)
 * Key size   : 128 bits (16 bytes)
 * Rounds     : 10
 *
 * Reference: FIPS 197 — The Advanced Encryption Standard.
 */

import { bytesToHex, hexToBytes } from "./utils";

// ---------------------------------------------------------------------------
// Constant tables (S-box, inverse S-box, Rcon).
// ---------------------------------------------------------------------------

/** AES forward S-box (FIPS 197, Fig. 7). */
// prettier-ignore
const SBOX: readonly number[] = [
  0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
  0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
  0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
  0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
  0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
  0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
  0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
  0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
  0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
  0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
  0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
  0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
  0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
  0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
  0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
  0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
];

/** AES inverse S-box. */
// prettier-ignore
const INV_SBOX: readonly number[] = [
  0x52,0x09,0x6a,0xd5,0x30,0x36,0xa5,0x38,0xbf,0x40,0xa3,0x9e,0x81,0xf3,0xd7,0xfb,
  0x7c,0xe3,0x39,0x82,0x9b,0x2f,0xff,0x87,0x34,0x8e,0x43,0x44,0xc4,0xde,0xe9,0xcb,
  0x54,0x7b,0x94,0x32,0xa6,0xc2,0x23,0x3d,0xee,0x4c,0x95,0x0b,0x42,0xfa,0xc3,0x4e,
  0x08,0x2e,0xa1,0x66,0x28,0xd9,0x24,0xb2,0x76,0x5b,0xa2,0x49,0x6d,0x8b,0xd1,0x25,
  0x72,0xf8,0xf6,0x64,0x86,0x68,0x98,0x16,0xd4,0xa4,0x5c,0xcc,0x5d,0x65,0xb6,0x92,
  0x6c,0x70,0x48,0x50,0xfd,0xed,0xb9,0xda,0x5e,0x15,0x46,0x57,0xa7,0x8d,0x9d,0x84,
  0x90,0xd8,0xab,0x00,0x8c,0xbc,0xd3,0x0a,0xf7,0xe4,0x58,0x05,0xb8,0xb3,0x45,0x06,
  0xd0,0x2c,0x1e,0x8f,0xca,0x3f,0x0f,0x02,0xc1,0xaf,0xbd,0x03,0x01,0x13,0x8a,0x6b,
  0x3a,0x91,0x11,0x41,0x4f,0x67,0xdc,0xea,0x97,0xf2,0xcf,0xce,0xf0,0xb4,0xe6,0x73,
  0x96,0xac,0x74,0x22,0xe7,0xad,0x35,0x85,0xe2,0xf9,0x37,0xe8,0x1c,0x75,0xdf,0x6e,
  0x47,0xf1,0x1a,0x71,0x1d,0x29,0xc5,0x89,0x6f,0xb7,0x62,0x0e,0xaa,0x18,0xbe,0x1b,
  0xfc,0x56,0x3e,0x4b,0xc6,0xd2,0x79,0x20,0x9a,0xdb,0xc0,0xfe,0x78,0xcd,0x5a,0xf4,
  0x1f,0xdd,0xa8,0x33,0x88,0x07,0xc7,0x31,0xb1,0x12,0x10,0x59,0x27,0x80,0xec,0x5f,
  0x60,0x51,0x7f,0xa9,0x19,0xb5,0x4a,0x0d,0x2d,0xe5,0x7a,0x9f,0x93,0xc9,0x9c,0xef,
  0xa0,0xe0,0x3b,0x4d,0xae,0x2a,0xf5,0xb0,0xc8,0xeb,0xbb,0x3c,0x83,0x53,0x99,0x61,
  0x17,0x2b,0x04,0x7e,0xba,0x77,0xd6,0x26,0xe1,0x69,0x14,0x63,0x55,0x21,0x0c,0x7d,
];

/** Round constants (used in key expansion). */
// prettier-ignore
const RCON: readonly number[] = [
  0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36,
];

// ---------------------------------------------------------------------------
// Types — a "state" is a 4x4 column-major matrix stored as 16 bytes.
// ---------------------------------------------------------------------------

/**
 * AES state: 16 bytes, column-major.
 * Index layout (row, col):
 *   s[0]=s(0,0) s[4]=s(0,1) s[8]=s(0,2)  s[12]=s(0,3)
 *   s[1]=s(1,0) s[5]=s(1,1) s[9]=s(1,2)  s[13]=s(1,3)
 *   s[2]=s(2,0) s[6]=s(2,1) s[10]=s(2,2) s[14]=s(2,3)
 *   s[3]=s(3,0) s[7]=s(3,1) s[11]=s(3,2) s[15]=s(3,3)
 */
export type AesState = Uint8Array<ArrayBuffer>;

/** A single transformation step within a round. */
export interface AesStep {
  name:
    | "AddRoundKey"
    | "SubBytes"
    | "ShiftRows"
    | "MixColumns"
    | "InvSubBytes"
    | "InvShiftRows"
    | "InvMixColumns";
  description: string;
  before: number[]; // 16 bytes (copy)
  after: number[]; // 16 bytes (copy)
  roundKey?: number[]; // only for AddRoundKey
}

/** One complete round (0..Nr). Round 0 is "initial AddRoundKey". */
export interface AesRound {
  index: number;
  label: string;
  steps: AesStep[];
  stateAfter: number[];
}

/** Full trace of a 16-byte block cipher pass. */
export interface AesTrace {
  direction: "encrypt" | "decrypt";
  plaintext: number[];
  ciphertext: number[];
  key: number[];
  roundKeys: number[][]; // 11 round keys × 16 bytes
  rounds: AesRound[];
}

// ---------------------------------------------------------------------------
// GF(2^8) multiplication — used in MixColumns.
// ---------------------------------------------------------------------------

/** Multiply two bytes in GF(2^8) with reducing polynomial 0x11b. */
function gmul(a: number, b: number): number {
  let p = 0;
  for (let i = 0; i < 8; i++) {
    if (b & 1) p ^= a;
    const hiBit = a & 0x80;
    a = (a << 1) & 0xff;
    if (hiBit) a ^= 0x1b;
    b >>= 1;
  }
  return p & 0xff;
}

// ---------------------------------------------------------------------------
// Key expansion — 128-bit key → 11 round keys (176 bytes total).
// ---------------------------------------------------------------------------

/** Expand a 16-byte AES-128 master key into 11 × 16-byte round keys. */
export function expandKey(key: Uint8Array): Uint8Array[] {
  if (key.length !== 16) {
    throw new Error("AES-128 membutuhkan kunci 16 byte (128 bit).");
  }
  const Nk = 4; // words in key
  const Nr = 10; // rounds
  const Nb = 4; // words in state
  const totalWords = Nb * (Nr + 1); // 44 words = 176 bytes

  const w: number[][] = new Array(totalWords);
  for (let i = 0; i < Nk; i++) {
    w[i] = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
  }

  for (let i = Nk; i < totalWords; i++) {
    let temp = [...w[i - 1]];
    if (i % Nk === 0) {
      // RotWord
      temp = [temp[1], temp[2], temp[3], temp[0]];
      // SubWord
      temp = temp.map((b) => SBOX[b]);
      // XOR Rcon
      temp[0] ^= RCON[i / Nk];
    }
    w[i] = w[i - Nk].map((b, j) => b ^ temp[j]);
  }

  const roundKeys: Uint8Array[] = [];
  for (let r = 0; r <= Nr; r++) {
    const rk = new Uint8Array(16);
    for (let c = 0; c < Nb; c++) {
      const word = w[r * Nb + c];
      rk[4 * c] = word[0];
      rk[4 * c + 1] = word[1];
      rk[4 * c + 2] = word[2];
      rk[4 * c + 3] = word[3];
    }
    roundKeys.push(rk);
  }
  return roundKeys;
}

// ---------------------------------------------------------------------------
// Individual transformations. Each returns a NEW state (pure).
// ---------------------------------------------------------------------------

function addRoundKey(state: AesState, rk: Uint8Array): AesState {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = state[i] ^ rk[i];
  return out;
}

function subBytes(state: AesState): AesState {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = SBOX[state[i]];
  return out;
}

function invSubBytes(state: AesState): AesState {
  const out = new Uint8Array(16);
  for (let i = 0; i < 16; i++) out[i] = INV_SBOX[state[i]];
  return out;
}

/**
 * ShiftRows — row i is left-rotated by i positions (column-major layout).
 * row0: no shift; row1: shift 1; row2: shift 2; row3: shift 3.
 */
function shiftRows(state: AesState): AesState {
  const s = state;
  const out = new Uint8Array(16);
  // row 0 unchanged
  out[0] = s[0];
  out[4] = s[4];
  out[8] = s[8];
  out[12] = s[12];
  // row 1 shift left by 1
  out[1] = s[5];
  out[5] = s[9];
  out[9] = s[13];
  out[13] = s[1];
  // row 2 shift left by 2
  out[2] = s[10];
  out[6] = s[14];
  out[10] = s[2];
  out[14] = s[6];
  // row 3 shift left by 3
  out[3] = s[15];
  out[7] = s[3];
  out[11] = s[7];
  out[15] = s[11];
  return out;
}

function invShiftRows(state: AesState): AesState {
  const s = state;
  const out = new Uint8Array(16);
  out[0] = s[0];
  out[4] = s[4];
  out[8] = s[8];
  out[12] = s[12];
  // row 1 shift right by 1
  out[1] = s[13];
  out[5] = s[1];
  out[9] = s[5];
  out[13] = s[9];
  // row 2 shift right by 2
  out[2] = s[10];
  out[6] = s[14];
  out[10] = s[2];
  out[14] = s[6];
  // row 3 shift right by 3
  out[3] = s[7];
  out[7] = s[11];
  out[11] = s[15];
  out[15] = s[3];
  return out;
}

function mixColumns(state: AesState): AesState {
  const out = new Uint8Array(16);
  for (let c = 0; c < 4; c++) {
    const base = c * 4;
    const s0 = state[base];
    const s1 = state[base + 1];
    const s2 = state[base + 2];
    const s3 = state[base + 3];
    out[base] = gmul(s0, 2) ^ gmul(s1, 3) ^ s2 ^ s3;
    out[base + 1] = s0 ^ gmul(s1, 2) ^ gmul(s2, 3) ^ s3;
    out[base + 2] = s0 ^ s1 ^ gmul(s2, 2) ^ gmul(s3, 3);
    out[base + 3] = gmul(s0, 3) ^ s1 ^ s2 ^ gmul(s3, 2);
  }
  return out;
}

function invMixColumns(state: AesState): AesState {
  const out = new Uint8Array(16);
  for (let c = 0; c < 4; c++) {
    const base = c * 4;
    const s0 = state[base];
    const s1 = state[base + 1];
    const s2 = state[base + 2];
    const s3 = state[base + 3];
    out[base] = gmul(s0, 0x0e) ^ gmul(s1, 0x0b) ^ gmul(s2, 0x0d) ^ gmul(s3, 0x09);
    out[base + 1] = gmul(s0, 0x09) ^ gmul(s1, 0x0e) ^ gmul(s2, 0x0b) ^ gmul(s3, 0x0d);
    out[base + 2] = gmul(s0, 0x0d) ^ gmul(s1, 0x09) ^ gmul(s2, 0x0e) ^ gmul(s3, 0x0b);
    out[base + 3] = gmul(s0, 0x0b) ^ gmul(s1, 0x0d) ^ gmul(s2, 0x09) ^ gmul(s3, 0x0e);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Block encrypt / decrypt with trace.
// ---------------------------------------------------------------------------

function toArr(s: Uint8Array): number[] {
  return Array.from(s);
}

/** Encrypt ONE 16-byte block and return the full transformation trace. */
export function encryptBlockTrace(block: Uint8Array, key: Uint8Array): AesTrace {
  if (block.length !== 16) {
    throw new Error("Block harus 16 byte.");
  }
  const roundKeys = expandKey(key);
  const rounds: AesRound[] = [];

  // Round 0 — initial AddRoundKey
  let state = new Uint8Array(block);
  {
    const before = state;
    const after = addRoundKey(before, roundKeys[0]);
    rounds.push({
      index: 0,
      label: "Round 0 — Initial AddRoundKey",
      steps: [
        {
          name: "AddRoundKey",
          description: "XOR plaintext dengan Round Key 0 (master key).",
          before: toArr(before),
          after: toArr(after),
          roundKey: toArr(roundKeys[0]),
        },
      ],
      stateAfter: toArr(after),
    });
    state = after;
  }

  // Rounds 1..9 (full), Round 10 (no MixColumns)
  for (let r = 1; r <= 10; r++) {
    const steps: AesStep[] = [];

    const afterSub = subBytes(state);
    steps.push({
      name: "SubBytes",
      description: "Substitusi tiap byte melalui S-box.",
      before: toArr(state),
      after: toArr(afterSub),
    });

    const afterShift = shiftRows(afterSub);
    steps.push({
      name: "ShiftRows",
      description: "Rotasi kiri tiap baris: r0=0, r1=1, r2=2, r3=3.",
      before: toArr(afterSub),
      after: toArr(afterShift),
    });

    let afterMix = afterShift;
    if (r !== 10) {
      afterMix = mixColumns(afterShift);
      steps.push({
        name: "MixColumns",
        description: "Transformasi linear tiap kolom dalam GF(2⁸).",
        before: toArr(afterShift),
        after: toArr(afterMix),
      });
    }

    const afterArk = addRoundKey(afterMix, roundKeys[r]);
    steps.push({
      name: "AddRoundKey",
      description: `XOR state dengan Round Key ${r}.`,
      before: toArr(afterMix),
      after: toArr(afterArk),
      roundKey: toArr(roundKeys[r]),
    });

    rounds.push({
      index: r,
      label:
        r === 10
          ? "Round 10 — Final (tanpa MixColumns)"
          : `Round ${r}`,
      steps,
      stateAfter: toArr(afterArk),
    });

    state = afterArk;
  }

  return {
    direction: "encrypt",
    plaintext: toArr(block),
    ciphertext: toArr(state),
    key: toArr(key),
    roundKeys: roundKeys.map(toArr),
    rounds,
  };
}

/** Decrypt ONE 16-byte block and return the full transformation trace. */
export function decryptBlockTrace(block: Uint8Array, key: Uint8Array): AesTrace {
  if (block.length !== 16) throw new Error("Block harus 16 byte.");
  const roundKeys = expandKey(key);
  const rounds: AesRound[] = [];

  // Round 0 of decryption — AddRoundKey with last round key
  let state = new Uint8Array(block);
  {
    const before = state;
    const after = addRoundKey(before, roundKeys[10]);
    rounds.push({
      index: 0,
      label: "Round 0 — AddRoundKey (Round Key 10)",
      steps: [
        {
          name: "AddRoundKey",
          description: "XOR ciphertext dengan Round Key 10.",
          before: toArr(before),
          after: toArr(after),
          roundKey: toArr(roundKeys[10]),
        },
      ],
      stateAfter: toArr(after),
    });
    state = after;
  }

  for (let r = 9; r >= 0; r--) {
    const steps: AesStep[] = [];

    const afterInvShift = invShiftRows(state);
    steps.push({
      name: "InvShiftRows",
      description: "Rotasi kanan tiap baris (balikan ShiftRows).",
      before: toArr(state),
      after: toArr(afterInvShift),
    });

    const afterInvSub = invSubBytes(afterInvShift);
    steps.push({
      name: "InvSubBytes",
      description: "Substitusi byte via Inverse S-box.",
      before: toArr(afterInvShift),
      after: toArr(afterInvSub),
    });

    const afterArk = addRoundKey(afterInvSub, roundKeys[r]);
    steps.push({
      name: "AddRoundKey",
      description: `XOR dengan Round Key ${r}.`,
      before: toArr(afterInvSub),
      after: toArr(afterArk),
      roundKey: toArr(roundKeys[r]),
    });

    let afterMix = afterArk;
    if (r !== 0) {
      afterMix = invMixColumns(afterArk);
      steps.push({
        name: "InvMixColumns",
        description: "Balikan MixColumns (GF(2⁸) dengan matriks invers).",
        before: toArr(afterArk),
        after: toArr(afterMix),
      });
    }

    rounds.push({
      index: 10 - r,
      label:
        r === 0
          ? "Round 10 — Final (tanpa InvMixColumns)"
          : `Round ${10 - r}`,
      steps,
      stateAfter: toArr(afterMix),
    });

    state = afterMix;
  }

  return {
    direction: "decrypt",
    plaintext: toArr(state),
    ciphertext: toArr(block),
    key: toArr(key),
    roundKeys: roundKeys.map(toArr),
    rounds,
  };
}

// ---------------------------------------------------------------------------
// Convenience wrappers (single block only — for the visualizer).
// ---------------------------------------------------------------------------

/** Encrypt a single 16-byte block; returns `{ ciphertext, trace }`. */
export function encryptBlock(
  plaintext: Uint8Array,
  key: Uint8Array,
): { ciphertext: Uint8Array; trace: AesTrace } {
  const trace = encryptBlockTrace(plaintext, key);
  return { ciphertext: new Uint8Array(trace.ciphertext), trace };
}

/** Decrypt a single 16-byte block; returns `{ plaintext, trace }`. */
export function decryptBlock(
  ciphertext: Uint8Array,
  key: Uint8Array,
): { plaintext: Uint8Array; trace: AesTrace } {
  const trace = decryptBlockTrace(ciphertext, key);
  return { plaintext: new Uint8Array(trace.plaintext), trace };
}

/** Convert a 16-byte state to a 4×4 matrix of hex pairs (column-major). */
export function stateToMatrix(state: number[] | Uint8Array): string[][] {
  const bytes = state instanceof Uint8Array ? state : Uint8Array.from(state);
  const rows: string[][] = [[], [], [], []];
  for (let c = 0; c < 4; c++) {
    for (let r = 0; r < 4; r++) {
      rows[r].push(bytes[c * 4 + r].toString(16).padStart(2, "0"));
    }
  }
  return rows;
}

/** Exported for testing: validate known FIPS 197 test vector. */
export function __selfTest(): boolean {
  const key = hexToBytes("2b7e151628aed2a6abf7158809cf4f3c");
  const pt = hexToBytes("3243f6a8885a308d313198a2e0370734");
  const expected = "3925841d02dc09fbdc118597196a0b32";
  const { ciphertext } = encryptBlock(pt, key);
  return bytesToHex(ciphertext) === expected;
}
