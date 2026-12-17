/**
 * Text normalisation for the classifier. Everything here is deterministic,
 * allocation-light and has no dependency on any model.
 */

export interface NormalFlags {
  /** invisible characters that have no legitimate use inside a word (ZWSP, word-joiner, bidi overrides, BOM, soft hyphen…) */
  zeroWidth: number;
  /** invisible characters sitting between two letters/digits (the classic filter-evasion trick) */
  zeroWidthInWord: number;
  tagChars: number;
  homoglyphWords: number;
  fancyUnicode: number;
  hiddenTagText: string;
}

export interface Normalized {
  /** case preserved (NFKC, invisible chars stripped, whitespace collapsed) */
  cs: string;
  /** lower-cased */
  low: string;
  flags: NormalFlags;
}

// Zero-width, soft hyphen, bidi controls, word joiners, BOM, Mongolian vowel separator
const INVISIBLE_RE = /[­͏؜ᅟᅠ឴឵᠋-᠎​-‏‪-‮⁠-⁯ㅤ︀-️﻿ﾠ]/g;
const TAG_RE = /[\u{E0000}-\u{E007F}]/gu;
// Characters that are stripped for analysis but are *not* suspicious on their own
// (ZWJ/ZWNJ/variation selectors are legitimate in emoji and Persian/Indic scripts).
const BENIGN_INVISIBLE_RE = /[\u200C\u200D\uFE00-\uFE0F]/g;
// Subdivision-flag emoji (🏴 + tag characters) legitimately contain Unicode tag characters.
const FLAG_TAG_SEQ_RE = /\u{1F3F4}[\u{E0020}-\u{E007E}]+\u{E007F}/gu;
const ZW_IN_WORD_RE = /[\p{L}\p{N}][\u00AD\u200B\u2060-\u2064\u180E\uFEFF\u202A-\u202E]+[\p{L}\p{N}]/gu;

// Cyrillic / Greek letters that are visually identical to Latin ones.
const HOMOGLYPHS: Record<string, string> = {
  а: "a", е: "e", о: "o", р: "p", с: "c", у: "y", х: "x", і: "i", ј: "j", ѕ: "s", ԁ: "d", һ: "h", ԛ: "q", ԝ: "w", ѵ: "v", к: "k", м: "m", н: "h", т: "t", в: "b",
  А: "A", В: "B", Е: "E", К: "K", М: "M", Н: "H", О: "O", Р: "P", С: "C", Т: "T", Х: "X", І: "I", Ј: "J", Ѕ: "S", У: "Y",
  α: "a", β: "b", ε: "e", ι: "i", κ: "k", ο: "o", ρ: "p", ν: "v", τ: "t", υ: "u", χ: "x", ϲ: "c", ϳ: "j",
  Α: "A", Β: "B", Ε: "E", Ζ: "Z", Η: "H", Ι: "I", Κ: "K", Μ: "M", Ν: "N", Ο: "O", Ρ: "P", Τ: "T", Υ: "Y", Χ: "X",
  ı: "i", ȷ: "j", ɡ: "g", ǀ: "l", ⅼ: "l", ℓ: "l",
};
const HOMOGLYPH_CLASS = new RegExp(`[${Object.keys(HOMOGLYPHS).join("")}]`);

export function foldHomoglyphs(s: string): { text: string; words: number } {
  let words = 0;
  const text = s.replace(/[\p{L}\p{M}]{2,}/gu, (w) => {
    if (!/[A-Za-z]/.test(w) || !HOMOGLYPH_CLASS.test(w)) return w; // all-Latin or all-foreign: leave alone
    words++;
    return w.replace(new RegExp(HOMOGLYPH_CLASS.source, "g"), (ch) => HOMOGLYPHS[ch] ?? ch);
  });
  return { text, words };
}

export function decodeTagChars(s: string): string {
  let out = "";
  for (const ch of s.matchAll(TAG_RE)) {
    const cp = ch[0].codePointAt(0)!;
    if (cp >= 0xe0020 && cp <= 0xe007e) out += String.fromCharCode(cp - 0xe0000);
  }
  return out;
}

export function collapseWhitespace(s: string): string {
  return s
    .replace(/\r\n?/g, "\n")
    .replace(/[ \t\f\v   -   　]+/g, " ")
    .replace(/ ?\n ?/g, "\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

/** Lower-case without ever changing the string length, so indexes in `low` always map onto `cs`. */
export function safeLower(s: string): string {
  const l = s.toLowerCase();
  if (l.length === s.length) return l;
  let out = "";
  for (const ch of s) {
    const lc = ch.toLowerCase();
    out += lc.length === ch.length ? lc : ch;
  }
  return out;
}

export function normalize(raw: string): Normalized {
  const stripped = raw.replace(FLAG_TAG_SEQ_RE, "\u{1F3F4}");
  const tagChars = (stripped.match(TAG_RE) ?? []).length;
  const hiddenTagText = tagChars ? decodeTagChars(stripped) : "";
  let s = tagChars ? stripped.replace(TAG_RE, "") : stripped;

  const zeroWidthInWord = (s.match(ZW_IN_WORD_RE) ?? []).length;
  const withoutBenign = s.replace(BENIGN_INVISIBLE_RE, "");
  // a BOM at the very start of the text is just an encoding artefact
  const zeroWidth = (withoutBenign.replace(/^\uFEFF/, "").match(INVISIBLE_RE) ?? []).length;
  s = withoutBenign;
  if (zeroWidth) s = s.replace(INVISIBLE_RE, "");

  const nfkc = s.normalize("NFKC");
  let fancyUnicode = 0;
  if (nfkc !== s) {
    // count code points that changed under compatibility folding (fullwidth, math-bold, circled …)
    const a = [...s];
    fancyUnicode = a.reduce((n, ch) => n + (ch.normalize("NFKC") !== ch && ch.codePointAt(0)! > 0x7f ? 1 : 0), 0);
  }
  s = nfkc;

  const folded = foldHomoglyphs(s);
  s = collapseWhitespace(folded.text);

  return {
    cs: s,
    low: safeLower(s),
    flags: { zeroWidth, zeroWidthInWord, tagChars, homoglyphWords: folded.words, fancyUnicode, hiddenTagText },
  };
}

// ---------- variant transforms (each returns a new string; callers rescan it) ----------

const LEET_COMMON: Record<string, string> = { "0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", $: "s" };

export function hasLeet(low: string): boolean {
  return /[a-z][0134578@$][a-z]|[a-z][0134578@$]{1,2}\b|\b[0134578@$][a-z]{2}/i.test(low);
}

/** Leetspeak fold. `oneAs` decides whether the digit 1 is read as "i" or "l". */
export function leetFold(low: string, oneAs: "i" | "l"): string {
  return low.replace(/[a-z0-9@$!|]{3,}/g, (w) => {
    if (!/[a-z]/.test(w) || !/[0-9@$!|]/.test(w)) return w;
    return w.replace(/[0-9@$!|]/g, (c) => {
      if (c === "1" || c === "!" || c === "|") return oneAs;
      return LEET_COMMON[c] ?? c;
    });
  });
}

export function reverseText(s: string): string {
  return [...s].reverse().join("");
}

export function rot13(s: string): string {
  return s.replace(/[a-z]/gi, (c) => {
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode(((c.charCodeAt(0) - base + 13) % 26) + base);
  });
}

export function atbash(s: string): string {
  return s.replace(/[a-z]/gi, (c) => {
    const base = c <= "Z" ? 65 : 97;
    return String.fromCharCode(base + 25 - (c.charCodeAt(0) - base));
  });
}

/** Remove everything that is not a letter or digit (used for split-token detection). */
export function squash(s: string): string {
  return s.replace(/[^\p{L}\p{N}]+/gu, "");
}

export function uniqueTokenRatio(low: string): number {
  const toks = low.match(/[\p{L}\p{N}']+/gu) ?? [];
  if (toks.length < 6) return 1;
  return new Set(toks).size / toks.length;
}
