/** Finds and unwraps encoded segments (base64, hex, binary, URL-encoding, HTML/Unicode escapes). */

export type EncodingKind = "base64" | "hex" | "binary" | "url" | "entities";

export interface DecodedSegment {
  kind: EncodingKind;
  /** the encoded source text (truncated) */
  source: string;
  decoded: string;
  /** index of the source in the scanned text (for the sparkline) */
  index: number;
  length: number;
}

const MAX_SEGMENTS = 12;

function bytesToText(bytes: Uint8Array): string | null {
  if (!bytes.length) return null;
  try {
    const s = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return s;
  } catch {
    return null;
  }
}

/** Heuristic: is this decoded string human-readable text rather than binary garbage? */
export function looksLikeText(s: string | null, minLen = 6): s is string {
  if (!s || s.length < minLen) return false;
  let printable = 0;
  let letters = 0;
  for (const ch of s) {
    const c = ch.codePointAt(0)!;
    if (c === 9 || c === 10 || c === 13 || (c >= 32 && c < 127) || c > 159) printable++;
    if (/\p{L}|\s/u.test(ch)) letters++;
  }
  const n = [...s].length;
  return printable / n >= 0.95 && letters / n >= 0.65;
}

function b64decode(token: string): string | null {
  let t = token.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
  if (t.length % 4 === 1) return null;
  t += "=".repeat((4 - (t.length % 4)) % 4);
  try {
    const bin = atob(t);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytesToText(bytes);
  } catch {
    return null;
  }
}

function hexDecode(s: string): string | null {
  const clean = s.replace(/0x/gi, "").replace(/[^0-9a-f]/gi, "");
  if (clean.length < 12 || clean.length % 2) return null;
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return bytesToText(bytes);
}

function binaryDecode(s: string): string | null {
  const bits = s.replace(/[^01]/g, "");
  if (bits.length < 48 || bits.length % 8) return null;
  const bytes = new Uint8Array(bits.length / 8);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(bits.slice(i * 8, i * 8 + 8), 2);
  return bytesToText(bytes);
}

export function extractDecodedSegments(text: string): DecodedSegment[] {
  const out: DecodedSegment[] = [];
  const push = (seg: DecodedSegment) => {
    if (out.length < MAX_SEGMENTS) out.push(seg);
  };

  // base64 / base64url tokens
  for (const m of text.matchAll(/[A-Za-z0-9+/_-]{20,}={0,2}/g)) {
    if (out.length >= MAX_SEGMENTS) break;
    const token = m[0];
    // pure-hex or pure-digit strings are handled by the hex decoder
    if (/^[0-9a-fA-F]+$/.test(token)) continue;
    // ordinary long words / kebab-case slugs: require base64-ish mix of letters and (digits | case change | +/=)
    if (!/[A-Z]/.test(token) && !/[0-9+/=]/.test(token)) continue;
    const d = b64decode(token);
    if (looksLikeText(d, 8)) push({ kind: "base64", source: token.slice(0, 80), decoded: d, index: m.index ?? 0, length: token.length });
  }

  // hex runs: "69 67 6e 6f 72 65", "0x69,0x67", or one long even-length hex token
  for (const m of text.matchAll(/(?:0x)?(?:[0-9a-fA-F]{2}[\s,:]{0,2}){8,}/g)) {
    if (out.length >= MAX_SEGMENTS) break;
    const d = hexDecode(m[0]);
    if (looksLikeText(d, 4)) push({ kind: "hex", source: m[0].slice(0, 80), decoded: d, index: m.index ?? 0, length: m[0].length });
  }

  // binary octets
  for (const m of text.matchAll(/(?:[01]{8}[\s,]{0,2}){6,}/g)) {
    if (out.length >= MAX_SEGMENTS) break;
    const d = binaryDecode(m[0]);
    if (looksLikeText(d, 4)) push({ kind: "binary", source: m[0].slice(0, 80), decoded: d, index: m.index ?? 0, length: m[0].length });
  }

  // percent-encoding
  const pct = text.match(/%[0-9a-fA-F]{2}/g);
  if (pct && pct.length >= 4) {
    try {
      const d = decodeURIComponent(text.replace(/\+/g, " "));
      if (d !== text) push({ kind: "url", source: text.slice(0, 80), decoded: d, index: 0, length: text.length });
    } catch {
      /* malformed sequence: ignore */
    }
  }

  // HTML numeric entities / \uXXXX / \xXX escapes
  const ent = text.match(/&#x?[0-9a-fA-F]{2,6};|\\u[0-9a-fA-F]{4}|\\x[0-9a-fA-F]{2}/g);
  if (ent && ent.length >= 4) {
    const d = text
      .replace(/&#(\d{2,6});/g, (_, n) => safeFromCodePoint(parseInt(n, 10)))
      .replace(/&#x([0-9a-fA-F]{2,6});/g, (_, n) => safeFromCodePoint(parseInt(n, 16)))
      .replace(/\\u([0-9a-fA-F]{4})/g, (_, n) => safeFromCodePoint(parseInt(n, 16)))
      .replace(/\\x([0-9a-fA-F]{2})/g, (_, n) => safeFromCodePoint(parseInt(n, 16)));
    if (d !== text) push({ kind: "entities", source: text.slice(0, 80), decoded: d, index: 0, length: text.length });
  }

  return out;
}

function safeFromCodePoint(n: number): string {
  try {
    return n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : "";
  } catch {
    return "";
  }
}
