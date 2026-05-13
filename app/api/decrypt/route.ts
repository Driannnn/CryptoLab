import { NextResponse } from "next/server";
import { createDecipheriv } from "node:crypto";

/**
 * POST /api/decrypt
 *
 * Server-side AES-GCM decryption helper (demo / fallback only).
 *
 * Request body:
 *   {
 *     keyHex: string,
 *     ivB64: string,
 *     ciphertextB64: string  // ct || tag (GCM tag is last 16 bytes)
 *   }
 *
 * Response:
 *   { plaintext: string } | { error: string }
 */

interface Body {
  keyHex?: string;
  ivB64?: string;
  ciphertextB64?: string;
}

function parseKey(hex: string): Buffer {
  const clean = hex.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(clean) || clean.length % 2 !== 0) {
    throw new Error("keyHex invalid.");
  }
  const buf = Buffer.from(clean, "hex");
  if (![16, 24, 32].includes(buf.length)) {
    throw new Error("Panjang kunci harus 16/24/32 byte.");
  }
  return buf;
}

export async function POST(request: Request) {
  let body: Body;
  try {
    body = (await request.json()) as Body;
  } catch {
    return NextResponse.json({ error: "JSON body tidak valid." }, { status: 400 });
  }

  if (!body.keyHex || !body.ivB64 || !body.ciphertextB64) {
    return NextResponse.json(
      { error: "keyHex, ivB64, dan ciphertextB64 wajib." },
      { status: 400 },
    );
  }

  let key: Buffer;
  try {
    key = parseKey(body.keyHex);
  } catch (err) {
    return NextResponse.json(
      { error: err instanceof Error ? err.message : "Key invalid." },
      { status: 400 },
    );
  }

  const iv = Buffer.from(body.ivB64, "base64");
  if (iv.length !== 12) {
    return NextResponse.json(
      { error: "IV harus tepat 12 byte (96-bit)." },
      { status: 400 },
    );
  }

  const ctTag = Buffer.from(body.ciphertextB64, "base64");
  if (ctTag.length < 17) {
    return NextResponse.json(
      { error: "Ciphertext terlalu pendek — tag 16 byte hilang?" },
      { status: 400 },
    );
  }

  const tag = ctTag.subarray(ctTag.length - 16);
  const ct = ctTag.subarray(0, ctTag.length - 16);

  try {
    const decipher = createDecipheriv(
      key.length === 16 ? "aes-128-gcm" : key.length === 24 ? "aes-192-gcm" : "aes-256-gcm",
      key,
      iv,
    );
    decipher.setAuthTag(tag);
    const pt = Buffer.concat([decipher.update(ct), decipher.final()]);
    return NextResponse.json({ plaintext: pt.toString("utf8") });
  } catch {
    // Generic message — avoid leaking whether the tag or the key was wrong.
    return NextResponse.json(
      { error: "Dekripsi gagal — tag/kunci/IV tidak cocok." },
      { status: 400 },
    );
  }
}
