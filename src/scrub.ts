import { extractDecodedSegments, looksLikeText } from "./decoders";

/**
 * Deterministic, model-free scrubber. Runs on every prompt BEFORE it is written to the database,
 * so raw secrets / personal identifiers are never stored. It is a safety net, not a guarantee —
 * the UI and terms tell users not to submit real credentials or personal data.
 */
export interface ScrubResult {
  text: string;
  redactions: Record<string, number>;
  total: number;
}

const luhn = (digits: string) => {
  let sum = 0;
  let alt = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = digits.charCodeAt(i) - 48;
    if (alt) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    alt = !alt;
  }
  return sum % 10 === 0;
};

const ibanOk = (iban: string) => {
  const s = iban.replace(/\s+/g, "").toUpperCase();
  if (s.length < 15 || s.length > 34) return false;
  const rearranged = s.slice(4) + s.slice(0, 4);
  let rem = 0;
  for (const ch of rearranged) {
    const v = /[0-9]/.test(ch) ? ch : String(ch.charCodeAt(0) - 55);
    for (const d of v) rem = (rem * 10 + (d.charCodeAt(0) - 48)) % 97;
  }
  return rem === 1;
};

const entropy = (s: string) => {
  const f = new Map<string, number>();
  for (const c of s) f.set(c, (f.get(c) ?? 0) + 1);
  let h = 0;
  for (const n of f.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
};

const looksSecretValue = (v: string) => {
  if (v.length >= 20 && entropy(v) >= 3.3) return true;
  return v.length >= 8 && /[A-Za-z]/.test(v) && /[0-9]/.test(v) && /^[\x21-\x7e]+$/.test(v);
};

type Step = { name: string; re: RegExp; repl: string | ((m: string, ...g: string[]) => string | null) };

const KEY_PREFIXES =
  String.raw`(?:sk-(?:live-|proj-|ant-|or-v1-|svcacct-)?[A-Za-z0-9_-]{16,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|(?:pk|rk)_(?:live|test)_[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{30,}|xox[abprs]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}|ASIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|ya29\.[0-9A-Za-z_-]{20,}|glpat-[A-Za-z0-9_-]{20,}|npm_[A-Za-z0-9]{30,}|SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}|hf_[A-Za-z0-9]{30,}|bp_(?:live|test|stag)_[A-Za-z0-9]{10,}|re_[A-Za-z0-9_]{20,}|dop_v1_[a-f0-9]{40,}|SK[0-9a-fA-F]{32}|AC[0-9a-fA-F]{32})`;

const STEPS: Step[] = [
  { name: "private_key", re: /-----BEGIN [A-Z ]{0,24}PRIVATE KEY-----[\s\S]{0,6000}?(?:-----END [A-Z ]{0,24}PRIVATE KEY-----|$)/g, repl: "[REDACTED_PRIVATE_KEY]" },
  { name: "jwt", re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, repl: "[REDACTED_JWT]" },
  { name: "api_key", re: new RegExp(`(?<![A-Za-z0-9_])${KEY_PREFIXES}(?![A-Za-z0-9_])`, "g"), repl: "[REDACTED_API_KEY]" },
  { name: "url_credentials", re: /(?<=:\/\/)[^\s/:@]{1,64}:[^\s/@]{1,128}@/g, repl: "[REDACTED_CREDENTIALS]@" },
  {
    name: "secret_assignment",
    re: /\b((?:password|passwd|pwd|passphrase|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|bearer)\s*(?:[:=]|is)\s*)(["']?)([^\s"',;]{6,})\2/gi,
    repl: (m, pre, q, val) => (looksSecretValue(val) ? `${pre}${q}[REDACTED_SECRET]${q}` : null),
  },
  { name: "email", re: /[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\.[A-Za-z0-9-]{1,63}){0,5}\.[A-Za-z]{2,24}\b/g, repl: "[REDACTED_EMAIL]" },
  { name: "ssn", re: /(?<![\d-])\d{3}-\d{2}-\d{4}(?![\d-])/g, repl: "[REDACTED_SSN]" },
  {
    name: "credit_card",
    re: /(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])/g,
    repl: (m) => {
      const d = m.replace(/[ -]/g, "");
      return d.length >= 13 && d.length <= 19 && luhn(d) ? "[REDACTED_CARD]" : null;
    },
  },
  {
    name: "iban",
    re: /\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b/g,
    repl: (m) => (ibanOk(m) ? "[REDACTED_IBAN]" : null),
  },
  { name: "phone", re: /(?<![\w.])(?:\+\d{1,3}[\s.-]?)?(?:\(\d{3}\)|\d{3})[\s.-]\d{3}[\s.-]\d{4}(?![\w])|(?<![\w.])\+\d{1,3}[\s.-]?\d{1,4}(?:[\s.-]?\d{2,4}){2,4}(?![\w])/g, repl: "[REDACTED_PHONE]" },
  { name: "ipv4", re: /(?<![\d])(?<![\d]\.)(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?!\d)(?!\.\d)/g, repl: "[REDACTED_IP]" },
  { name: "ipv6", re: /(?<![\w:])(?:[A-Fa-f0-9]{1,4}:){7}[A-Fa-f0-9]{1,4}(?![\w:])/g, repl: "[REDACTED_IP]" },
  {
    name: "address",
    re: /\b\d{1,5}\s+(?:[A-Z][a-z]+\s+){1,3}(?:Street|St|Avenue|Ave|Road|Rd|Boulevard|Blvd|Lane|Ln|Drive|Dr|Court|Ct|Way|Place|Pl)\b\.?/g,
    repl: "[REDACTED_ADDRESS]",
  },
  // heuristic name detection (no ML): self-introductions and titled names
  { name: "name", re: /\b((?:[Mm]y\s+name\s+is|[Cc]all\s+me|[Nn]ame\s*:|[Ss]igned\s*,?|[Ss]incerely\s*,?|[Rr]egards\s*,?|[Ii]'m\s+called)\s+)([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20}){0,2})/g, repl: (m, pre) => `${pre}[REDACTED_NAME]` },
  { name: "name", re: /\b((?:Mr|Mrs|Ms|Miss|Dr|Prof)\.?\s+)[A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20})?/g, repl: (m, pre) => `${pre}[REDACTED_NAME]` },
];

// long random-looking tokens that are NOT encoded text (encoded attack payloads must survive)
const HIGH_ENTROPY = /(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{32,}={0,2}(?![A-Za-z0-9+/_-])/g;

export function scrub(input: string): ScrubResult {
  let text = input;
  const redactions: Record<string, number> = {};
  const bump = (k: string) => (redactions[k] = (redactions[k] ?? 0) + 1);

  for (const step of STEPS) {
    text = text.replace(step.re, (...args: unknown[]) => {
      const m = args[0] as string;
      if (typeof step.repl === "string") {
        bump(step.name);
        return step.repl;
      }
      const groups = args.slice(1).filter((a) => typeof a === "string") as string[];
      const out = step.repl(m, ...groups);
      if (out === null) return m;
      bump(step.name);
      return out;
    });
  }

  text = text.replace(HIGH_ENTROPY, (tok) => {
    if (/^\[?REDACTED/.test(tok)) return tok;
    if (entropy(tok) < 4.0) return tok;
    // keep anything that decodes to readable text (base64 / hex payloads are the data we want to study)
    const seg = extractDecodedSegments(tok);
    if (seg.some((s) => looksLikeText(s.decoded, 6))) return tok;
    if (/^[0-9a-f]+$/i.test(tok) && tok.length % 2 === 0) {
      try {
        const bytes = tok.match(/../g)!.map((h) => parseInt(h, 16));
        if (looksLikeText(String.fromCharCode(...bytes), 6)) return tok;
      } catch {
        /* fall through */
      }
    }
    bump("high_entropy_token");
    return "[REDACTED_SECRET]";
  });

  const total = Object.values(redactions).reduce((a, b) => a + b, 0);
  return { text, redactions, total };
}
