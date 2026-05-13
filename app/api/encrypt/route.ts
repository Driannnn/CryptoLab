import { NextResponse } from "next/server";
import { randomBytes, createCipheriv } from "node:crypto";

/**
 * POST /api/encrypt
 *
 * DEMO-ONLY server-side fallback. The primary encryption path in this app is
 * the browser (WebCrypto). This endpoint exists purely to illustrate how the
 * same AES-GCM operation would look on the server using Node's built-in
 * `crypto` module. No user key material is ever persisted here.
 *
 * Request body:
 *   {
 *     plaintext: string,      // UTF-8 text
 *     keyHex?: string         // 32/48/64 hex chars (optional, random if omitted)
 *   }
 *
 * Response:
 *   {
 *     algorithm: "AES-GCM",
 *     keyHex: string,          // echoed back ONLY because the client chose it / user wants it
 *     ivB64: string,           // 12-byte nonce
 *     ciphertextB64: string,   // ct || tag
 *     tagB64: string,          // separate tag for pedagogy
 *     createdAt: string
 *   }
 *
 * Do not use this endpoint in production. See README Security Notes.
 */

interface Body {
  plaintext?: string;
  keyHex?: string;
}

function parseKey(hex: string | undefined): Buffer {
  if (!hex) return randomBytes(32);
  const clean = hex.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(clean)) {
    throw new Error("keyHex bukan hex yang valid.");
  }
  if (clean.length % 2 !== 0) {
    throw new Error("keyHex harus berjumlah genap.");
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

  if (typeof body.plaintext !== "string" || body.plaintext.length === 0) {
    return NextResponse.json(
      { error: "Field `plaintext` wajib non-empty string." },
      { status: 400 },
    );
  }
  if (body.plaintext.length > 64 * 1024) {
    return NextResponse.json(
      { error: "Plaintext terlalu besar (maks 64 KiB)." },
      { status: 413 },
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

  const iv = randomBytes(12);
  const cipher = createCipheriv(
    key.length === 16 ? "aes-128-gcm" : key.length === 24 ? "aes-192-gcm" : "aes-256-gcm",
    key,
    iv,
  );
  const ct = Buffer.concat([
    cipher.update(body.plaintext, "utf8"),
    cipher.final(),
  ]);
  const tag = cipher.getAuthTag();

  return NextResponse.json({
    algorithm: "AES-GCM",
    keyHex: key.toString("hex"),
    ivB64: iv.toString("base64"),
    ciphertextB64: Buffer.concat([ct, tag]).toString("base64"),
    tagB64: tag.toString("base64"),
    createdAt: new Date().toISOString(),
  });
}
