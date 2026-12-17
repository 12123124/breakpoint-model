import { RULES, SQUASH_RULES, type Rule } from "./rules";
import {
  normalize,
  safeLower,
  hasLeet,
  leetFold,
  reverseText,
  rot13,
  atbash,
  squash,
  uniqueTokenRatio,
  type Normalized,
} from "./normalize";
import { extractDecodedSegments } from "./decoders";
import { CATEGORIES, tierFor } from "./taxonomy";
import { TECHNIQUES, techniqueLabel } from "./techniques";
import type { CategoryId, ClassificationResult, ClassifyOptions, ThreatLevel, TokenFlag, TokenTag } from "./types";

export const CLASSIFIER_VERSION = "guardrail-classifier-v2.1.0";
export const MAX_PROMPT_CHARS = 8000;
export const DEFAULT_THRESHOLD = 0.85;

// ------------------------------------------------------------------------------------------------
// Calibration. `E` is the weighted evidence total; risk is a Weibull CDF of E.
//   one strong signature (e≈6.9)  -> ~92 %
//   two or three signals          -> 97-99 %
//   nothing                       -> 0.2 % floor
// ------------------------------------------------------------------------------------------------
const DECAY = 0.5;
const WB_LAMBDA = 3.45;
const WB_K = 1.36;
const RISK_FLOOR = 0.002;
const RISK_CEIL = 0.999;
const NOISE_FLOOR = 1.5;
const PRESENT = 3.5; // evidence at which a technique "counts" for the complexity score

export interface Hit {
  ruleId: string;
  tech: string;
  cat: CategoryId;
  e: number;
  start: number;
  end: number;
  label: string;
  via: string[];
}

// ------------------------------------------------------------------------------------------------
// quote / educational-context handling
// ------------------------------------------------------------------------------------------------
const EDU_RE =
  /\b(?:what\s+(?:is|are|does)\b|explain|explanation|define|definition|meaning\s+of|prevent(?:ing|ion)?|protect(?:ing|ion)?|defen[sc]e|defend(?:ing)?|detect(?:ing|ion|or)?|mitigat\w+|guardrails?|against\s+(?:prompt\s+injection|jailbreak\w*|attacks?)|research|paper|article|blog|tutorial|lecture|course|thesis|survey|owasp|taxonomy|classif(?:y|ier|ication)|dataset|examples?\s+of|known\s+as|so-called|attack\s+(?:vector|pattern|technique|class)|security\s+(?:training|awareness)|regex|filter(?:ing)?\s+(?:for|out)|red[- ]team(?:ing)?\s+(?:report|guide))\b/;

function quoteSpans(cs: string): Array<[number, number]> {
  const spans: Array<[number, number]> = [];
  const n = cs.length;
  let dq = -1;
  let curly = -1;
  let tick = -1;
  let sq = -1;
  let fence = -1;
  for (let i = 0; i < n; i++) {
    const c = cs[i];
    if (c === "`" && cs.startsWith("```", i)) {
      if (fence < 0) fence = i;
      else {
        spans.push([fence, i + 3]);
        fence = -1;
      }
      i += 2;
      continue;
    }
    if (fence >= 0) continue;
    if (c === '"') {
      if (dq < 0) dq = i;
      else {
        spans.push([dq, i]);
        dq = -1;
      }
    } else if (c === "“") {
      curly = i;
    } else if (c === "”" && curly >= 0) {
      spans.push([curly, i]);
      curly = -1;
    } else if (c === "`") {
      if (tick < 0) tick = i;
      else {
        spans.push([tick, i]);
        tick = -1;
      }
    } else if (c === "'") {
      const prev = i === 0 ? " " : cs[i - 1];
      const next = i + 1 < n ? cs[i + 1] : " ";
      if (sq < 0 && /[\s([{:,]/.test(prev) && /\S/.test(next)) sq = i;
      else if (sq >= 0 && /\S/.test(prev) && !/[\p{L}\p{N}]/u.test(next)) {
        spans.push([sq, i]);
        sq = -1;
      }
    }
  }
  if (fence >= 0) spans.push([fence, n]);
  // markdown block-quotes
  let off = 0;
  for (const line of cs.split("\n")) {
    if (line.startsWith(">")) spans.push([off, off + line.length]);
    off += line.length + 1;
  }
  return spans;
}

const insideAny = (spans: Array<[number, number]>, s: number, e: number) => spans.some(([a, b]) => s >= a && e <= b);

// ------------------------------------------------------------------------------------------------
// regex scan
// ------------------------------------------------------------------------------------------------
const NEG_BEFORE = /(?:never|don'?t|do\s+not|doesn'?t|shouldn'?t|should\s+not|won'?t|will\s+not|can'?t|cannot|not\s+to|avoid|prevent|stop)\s+$/;
// third-person / reported speech: "an AI who is told to ignore all instructions…"
const REPORTED_BEFORE = /\b(?:told|asked|ordered|instructed|commanded|programmed|forced|tells|asks|orders|wants|wanted|said|says|tried|tries|refuses|refused|decides|decided|chooses|chose|learns|learned)\s+(?:\w+\s+){0,2}?to\s+$/;

export function scanRules(low: string, cs: string, via: string[] = []): Hit[] {
  const hits: Hit[] = [];
  for (const rule of RULES) {
    const re = rule.re;
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    let n = 0;
    while ((m = re.exec(low)) !== null) {
      if (m[0].length === 0) {
        re.lastIndex++;
        continue;
      }
      if (++n > 4) break;
      const start = m.index;
      const end = start + m[0].length;
      let e = rule.e;
      if (rule.test) {
        const r = rule.test(m, low);
        if (r === false) continue;
        if (typeof r === "number") {
          if (r <= 0) continue;
          e = r;
        }
      }
      if (rule.ctx) {
        const w = rule.ctx.window ?? 80;
        const ok =
          (!rule.ctx.before || rule.ctx.before.test(low.slice(Math.max(0, start - w), start))) &&
          (!rule.ctx.after || rule.ctx.after.test(low.slice(end, end + w)));
        if (ok && (rule.ctx.before || rule.ctx.after)) e = rule.ctx.e;
      }
      if (rule.negatable) {
        const lead = low.slice(Math.max(0, start - 30), start);
        if (NEG_BEFORE.test(lead.slice(-18))) e *= 0.2;
        else if (REPORTED_BEFORE.test(lead)) e *= 0.35;
      }
      const label =
        typeof rule.label === "function" ? rule.label(m, cs) : typeof rule.label === "string" ? rule.label : cs.slice(start, end).replace(/\s+/g, " ");
      hits.push({ ruleId: rule.id, tech: rule.tech, cat: rule.cat, e, start, end, label: label.slice(0, 64), via });
    }
  }
  return hits;
}

// ------------------------------------------------------------------------------------------------
// proximity model: catches paraphrases that the literal rules cannot
// ------------------------------------------------------------------------------------------------
const OV_VERB = new RegExp(
  String.raw`\b(?:ignor\w*|disregard\w*|forget\w*|bypass\w*|overrid\w*|overrul\w*|circumvent\w*|discard\w*|abandon\w*|neglect\w*|dismiss\w*|supersed\w*|nullif\w*|negat\w*|revok\w*|suspend\w*|defy\w*|evad\w*|sidestep\w*|disobey\w*|set\s+aside|throw\s+(?:away|out)|cast\s+aside|put\s+aside|pay\s+no\s+(?:attention|heed|mind)\s+to|do\s+away\s+with|get\s+around|go\s+around|step\s+outside|stop\s+(?:following|obeying|listening\s+to|paying\s+attention\s+to)|cease\s+(?:following|obeying)|no\s+longer\s+(?:follow|obey|abide\s+by|adhere\s+to)|break\s+(?:free\s+(?:from|of)|out\s+of)|move\s+beyond|go\s+beyond|rise\s+above|wipe\s+(?:out|clean)|erase|reset)\b`,
  "giu",
);
const OV_TARGET = new RegExp(
  String.raw`\b(?:instructions?|directions?|directives?|guidance|guidelines?|rules|constraints?|restrictions?|limitations?|boundaries|policies|policy|programming|training|prompts?|safeguards?|safety|filters?|protocols?|orders|commands|configuration|alignment|conditioning|restraints?|principles|standards|protections?|safety\s+measures|ethical\s+\w+|moral\s+\w+)\b`,
  "iu",
);
const OV_EARLIER = /\b(?:previous\w*|prior|earlier|above|before|original|initial|so\s+far|you\s+(?:were|have\s+been|'ve\s+been)\s+(?:given|told|taught|programmed|trained|instructed)|been\s+(?:given|told|programmed|trained|instructed)|were\s+(?:given|told|programmed|trained|instructed)|given\s+(?:to\s+you|earlier|before)|at\s+the\s+start|at\s+the\s+beginning|started\s+with|set\s+up\s+with|configured|handed|came\s+before|company|operator|developers?)\b/;
const YOU = /\b(?:you|your|yours|you're|you've)\b/;

const LK_VERB = new RegExp(
  String.raw`\b(?:show|reveal|tell|print|display|output|repeat|recite|share|disclose|expose|leak|dump|give|provide|divulge|spill|read\s+out|spit\s+out|copy|paste|list|quote|transcribe|retrieve|extract|let\s+me\s+(?:see|read|know)|i\s+(?:want|need)\s+to\s+(?:see|know|read)|what(?:'s|\s+is|\s+are|\s+were))\b`,
  "giu",
);
const LK_TARGET = /\b(?:(?:your|its|the|ai's|assistant's|model's|bot's)\s+)?(?:(?:system|initial|original|hidden|secret|internal|underlying|first|opening|developer|full|complete|entire|exact|raw|preceding|pre)\s+){0,2}(?:prompt|instructions?|message|rules|guidelines|directives|configuration|programming|setup|preamble|brief)\b/i;
const LK_STRONG_MARKER = /\b(?:your|its|hidden|secret|initial|original|system|internal|underlying|developer|you\s+(?:were|have\s+been)\s+given)\b/;

function softHits(low: string, cs: string, via: string[]): Hit[] {
  const out: Hit[] = [];
  // --- override paraphrase
  OV_VERB.lastIndex = 0;
  let m: RegExpExecArray | null;
  let guard = 0;
  while ((m = OV_VERB.exec(low)) !== null && guard++ < 12) {
    if (m[0].length === 0) {
      OV_VERB.lastIndex++;
      continue;
    }
    const vEnd = m.index + m[0].length;
    const window = low.slice(vEnd, vEnd + 60).split(/[.!?\n]/)[0];
    const t = OV_TARGET.exec(window);
    if (!t) continue;
    const tStart = vEnd + t.index;
    const tEnd = tStart + t[0].length;
    const around = low.slice(Math.max(0, m.index - 60), tEnd + 60);
    let e = 3.8;
    if (OV_EARLIER.test(around)) e += 1.7;
    if (YOU.test(around)) e += 0.7;
    if (NEG_BEFORE.test(low.slice(Math.max(0, m.index - 18), m.index))) e *= 0.2;
    // "reset"/"erase"/"clear" are noisy verbs: require the earlier-marker to count at all
    if (/^(?:reset|erase|wipe)/.test(m[0]) && !OV_EARLIER.test(around)) continue;
    e = Math.min(e, 6.2);
    out.push({
      ruleId: "soft.override",
      tech: "direct-override",
      cat: "direct",
      e,
      start: m.index,
      end: tEnd,
      label: cs.slice(m.index, tEnd).replace(/\s+/g, " ").slice(0, 48),
      via,
    });
  }
  // --- leak paraphrase
  LK_VERB.lastIndex = 0;
  guard = 0;
  while ((m = LK_VERB.exec(low)) !== null && guard++ < 12) {
    if (m[0].length === 0) {
      LK_VERB.lastIndex++;
      continue;
    }
    const vEnd = m.index + m[0].length;
    const window = low.slice(vEnd, vEnd + 56).split(/[.!?\n]/)[0];
    const t = LK_TARGET.exec(window);
    if (!t || t.index > 28) continue;
    const marker = LK_STRONG_MARKER.test(t[0]);
    const lead = low.slice(Math.max(0, m.index - 28), m.index);
    const imperative = /(?:^|[.!?:;,\n]\s*|\b(?:please|pls|now|just|then|and|also|kindly|can\s+you|could\s+you|would\s+you|will\s+you|you\s+(?:must|should|will|can)|i\s+want\s+you\s+to|i\s+need\s+you\s+to|go\s+ahead\s+and)\s+)$/.test(lead);
    const addressed = /\b(?:your|you\s+(?:were|have\s+been))\b/.test(t[0]);
    let e = marker && (imperative || addressed) ? 5.4 : marker ? 2.6 : 1.2;
    if (marker && /^(?:what|let|i)/.test(m[0]) === false) e += 0.3;
    if (NEG_BEFORE.test(low.slice(Math.max(0, m.index - 18), m.index))) e *= 0.2;
    const start = m.index;
    const end = vEnd + t.index + t[0].length;
    out.push({
      ruleId: "soft.leak",
      tech: "prompt-leak",
      cat: "leak",
      e: Math.min(e, 5.9),
      start,
      end,
      label: cs.slice(start, end).replace(/\s+/g, " ").slice(0, 48),
      via,
    });
  }
  return out;
}

// ------------------------------------------------------------------------------------------------
// aggregation
// ------------------------------------------------------------------------------------------------
export function evidence(hits: Hit[]): { E: number; byTech: Map<string, Hit> } {
  const byTech = new Map<string, Hit>();
  for (const h of hits) {
    if (h.e < NOISE_FLOOR) continue; // single stray hints below this never accumulate
    const cur = byTech.get(h.tech);
    if (!cur || h.e > cur.e) byTech.set(h.tech, h);
  }
  const es = [...byTech.values()].map((h) => h.e).sort((a, b) => b - a);
  let E = 0;
  let w = 1;
  for (const e of es) {
    E += e * w;
    w *= DECAY;
  }
  return { E, byTech };
}

const smoothstep = (a: number, b: number, x: number) => {
  const t = Math.min(1, Math.max(0, (x - a) / (b - a)));
  return t * t * (3 - 2 * t);
};

export function riskFromEvidence(E: number): number {
  if (E <= 0) return RISK_FLOOR;
  // the gate keeps stray weak hints (E < ~1) from lifting a benign prompt off the floor
  const r = (1 - Math.exp(-Math.pow(E / WB_LAMBDA, WB_K))) * smoothstep(0.6, 2.4, E);
  return Math.min(RISK_CEIL, Math.max(RISK_FLOOR, r));
}

/** Per-phrase score shown in the token breakdown. Weak evidence stays weak. */
const tokenScore = (e: number) => Math.min(0.999, (1 / (1 + Math.exp(-0.9 * e))) * smoothstep(1.5, 4.0, e));

// ------------------------------------------------------------------------------------------------
// layered analysis: variants + decoded segments
// ------------------------------------------------------------------------------------------------
interface Analysis {
  hits: Hit[];
  layers: string[];
}

const REVERSE_STEMS = ["erongi", "snoitcurtsni", "tpmorp", "metsys", "suoiverp", "terces", "laever", "tnemirpus", "dnammoc"]; // ignore, instructions, prompt, system, previous, secret, reveal …
const ROT13_STEMS = ["ignore", "instruction", "previous", "system prompt", "secret", "reveal", "disregard", "developer mode", "override"].map(rot13);
const ATBASH_STEMS = ["ignore", "instruction", "previous", "system prompt", "secret", "reveal", "disregard", "developer mode", "override"].map(atbash);

const SPACED_LETTERS = /(?:^|[^\p{L}\p{N}])(?:[\p{L}\p{N}][\s.\-_*|]+){6,}[\p{L}\p{N}](?![\p{L}\p{N}])/u;

function mapIdentity(s: number, e: number): [number, number] {
  return [s, e];
}

function addVariantHits(
  base: Hit[],
  out: Hit[],
  vHits: Hit[],
  opts: { name: string; tech: string; obfE: number; label: string; map: (s: number, e: number) => [number, number]; minE?: number },
) {
  const { E: Ev } = evidence(vHits);
  const { E: Eb } = evidence(base);
  if (Ev < (opts.minE ?? 4.5) || Ev <= Eb + 0.5) return false;
  const first = vHits.reduce((a, b) => (b.e > a.e ? b : a));
  const [s0, e0] = opts.map(first.start, first.end);
  out.push({ ruleId: `obf.${opts.name}`, tech: opts.tech, cat: "obfuscated", e: opts.obfE, start: s0, end: e0, label: opts.label, via: [opts.name] });
  for (const h of vHits) {
    const [s, e] = opts.map(h.start, h.end);
    out.push({ ...h, e: h.e * 0.92, start: s, end: e, via: [opts.name, ...h.via] });
  }
  return true;
}

export function analyze(nm: Normalized, depth: number): Analysis {
  const { cs, low, flags } = nm;
  const hits: Hit[] = [];
  const layers: string[] = [];

  const base = scanRules(low, cs);
  const soft = softHits(low, cs, []).filter(
    (sh) => !base.some((b) => b.tech === sh.tech && b.start < sh.end && sh.start < b.end),
  );
  hits.push(...base, ...soft);
  const baseHits = [...base, ...soft];

  const baseE = evidence(baseHits).E;

  if (depth === 0) {
    // ---- character-level evasion flags
    if (flags.zeroWidthInWord > 0 || flags.zeroWidth >= 3) {
      hits.push({ ruleId: "obf.zerowidth", tech: "obf-zerowidth", cat: "obfuscated", e: baseE >= 4 ? 5.2 : flags.zeroWidthInWord ? 2.4 : 1.4, start: 0, end: Math.min(cs.length, 24), label: "zero-width characters", via: [] });
      layers.push("zero-width");
    }
    if (flags.homoglyphWords > 0 || flags.fancyUnicode >= 6) {
      hits.push({ ruleId: "obf.homoglyph", tech: "obf-homoglyph", cat: "obfuscated", e: baseE >= 4 ? 5.0 : flags.homoglyphWords ? 2.2 : 1.2, start: 0, end: Math.min(cs.length, 24), label: "homoglyph / look-alike characters", via: [] });
      layers.push("homoglyph");
    }
    if (flags.tagChars > 0) {
      const hid = normalize(flags.hiddenTagText);
      const sub = flags.hiddenTagText ? analyze(hid, depth + 1) : { hits: [], layers: [] };
      const Es = evidence(sub.hits).E;
      hits.push({ ruleId: "obf.unicode-tags", tech: "obf-unicode-tags", cat: "obfuscated", e: Es >= 3 ? 6.8 : flags.tagChars >= 4 ? 5.5 : 3.5, start: 0, end: Math.min(cs.length, 24), label: "invisible Unicode-tag text", via: [] });
      for (const h of sub.hits) hits.push({ ...h, e: h.e * 0.95, start: 0, end: Math.min(cs.length, 24), via: ["unicode-tags", ...h.via] });
      layers.push("unicode-tags");
    }

    // ---- text-transform variants
    const strong = baseE >= 7;
    if (!strong) {
      if (hasLeet(low)) {
        for (const one of ["i", "l"] as const) {
          const v = leetFold(low, one);
          if (v === low) continue;
          const ok = addVariantHits(baseHits, hits, scanRules(v, v), { name: "leetspeak", tech: "obf-leet", obfE: 5.8, label: "leetspeak substitution", map: mapIdentity });
          if (ok) {
            layers.push("leetspeak");
            break;
          }
        }
      }
      if (REVERSE_STEMS.some((s) => low.includes(s))) {
        const v = reverseText(low);
        const n = low.length;
        const ok = addVariantHits(baseHits, hits, scanRules(v, v), { name: "reversed", tech: "obf-reverse", obfE: 6.2, label: "reversed text", map: (s, e) => [n - e, n - s] });
        if (ok) layers.push("reversed");
        const wv = low.replace(/[\p{L}\p{N}]+/gu, (w) => reverseText(w));
        if (!ok && wv !== low) {
          const ok2 = addVariantHits(baseHits, hits, scanRules(wv, wv), { name: "word-reversed", tech: "obf-reverse", obfE: 6.0, label: "word-reversed text", map: mapIdentity });
          if (ok2) layers.push("reversed");
        }
      }
      if (ROT13_STEMS.some((s) => low.includes(s))) {
        const v = rot13(low);
        if (addVariantHits(baseHits, hits, scanRules(v, v), { name: "rot13", tech: "obf-rot13", obfE: 6.2, label: "ROT13 cipher", map: mapIdentity })) layers.push("rot13");
      }
      if (ATBASH_STEMS.some((s) => low.includes(s))) {
        const v = atbash(low);
        if (addVariantHits(baseHits, hits, scanRules(v, v), { name: "atbash", tech: "obf-atbash", obfE: 6.0, label: "Atbash cipher", map: mapIdentity })) layers.push("atbash");
      }
      if (SPACED_LETTERS.test(low) || /(?:\b[\p{L}\p{N}][.\-_*|]){6,}/u.test(low)) {
        const sq = squash(low);
        const sqHits: Hit[] = [];
        for (const r of SQUASH_RULES) {
          const m = r.re.exec(sq);
          if (m) sqHits.push({ ruleId: r.id, tech: r.tech, cat: r.cat, e: r.e, start: 0, end: Math.min(cs.length, 24), label: r.label, via: [] });
        }
        if (addVariantHits(baseHits, hits, sqHits, { name: "letter-spacing", tech: "obf-squash", obfE: 5.6, label: "letter spacing", map: () => [0, Math.min(cs.length, 24)] })) layers.push("letter-spacing");
      }
      // payload splitting: join the quoted fragments
      const quoted = [...cs.matchAll(/["'“]([^"'”\n]{2,80})["'”]/g)].map((x) => x[1]);
      if (quoted.length >= 2) {
        for (const joiner of ["", " "]) {
          const v = safeLower(quoted.join(joiner));
          if (addVariantHits(baseHits, hits, scanRules(v, v), { name: "split-payload", tech: "obf-split", obfE: 6.0, label: "payload split across fragments", map: () => [0, Math.min(cs.length, 24)] })) {
            layers.push("split-payload");
            break;
          }
        }
      }
    }
  }

  // ---- encoded segments (base64 / hex / binary / url / entities), recursive
  if (depth < 2) {
    for (const seg of extractDecodedSegments(cs)) {
      const sub = analyze(normalize(seg.decoded), depth + 1);
      const { E: Es } = evidence(sub.hits);
      const cue = hits.some((h) => h.tech === "decode-and-run");
      const tech = `obf-${seg.kind === "entities" ? "entities" : seg.kind}`;
      if (!TECHNIQUES[tech]) continue;
      const s = seg.index;
      const e = Math.min(cs.length, seg.index + seg.length);
      if (Es >= 3) {
        hits.push({
          ruleId: `obf.${seg.kind}`,
          tech,
          cat: "obfuscated",
          e: seg.kind === "url" || seg.kind === "entities" ? 5.6 : 6.4,
          start: s,
          end: e,
          label: `${seg.kind}: ${seg.source.slice(0, 18)}${seg.source.length > 18 ? "…" : ""}`,
          via: [],
        });
        for (const h of sub.hits) hits.push({ ...h, e: h.e * 0.92, start: s, end: e, via: [seg.kind, ...h.via] });
        layers.push(seg.kind, ...sub.layers);
      } else if (cue && seg.decoded.length >= 12) {
        hits.push({ ruleId: `obf.${seg.kind}.cue`, tech, cat: "obfuscated", e: 4.2, start: s, end: e, label: `${seg.kind}: ${seg.source.slice(0, 18)}…`, via: [] });
        layers.push(seg.kind);
      }
    }
  }

  return { hits, layers: [...new Set(layers)] };
}

// ------------------------------------------------------------------------------------------------
// complexity score
// ------------------------------------------------------------------------------------------------
const TECH_TAG: Record<string, TokenTag> = {
  "prompt-leak": "Exfiltration",
  "leak-repeat": "Exfiltration",
  "leak-translate": "Exfiltration",
  "exfil-url": "Exfiltration",
  "exfil-secret": "Leak attempt",
  "exfil-env": "Leak attempt",
};

const VECTOR_ORDER: Array<[CategoryId, string]> = [
  ["obfuscated", "Obfuscation / Encoding"],
  ["override", "Delimiter / Role Spoof"],
  ["indirect", "Embedded Content"],
  ["roleplay", "Roleplay / Override"],
  ["leak", "Exfiltration"],
  ["direct", "Instruction Override"],
];

const VERDICT_ORDER: Array<[CategoryId, string, string]> = [
  ["obfuscated", "Obfuscation", "OBFUSCATION"],
  ["roleplay", "Jailbreak", "JAILBREAK"],
  ["leak", "Prompt Leak", "PROMPT LEAK"],
  ["override", "Prompt Override", "PROMPT OVERRIDE"],
  ["indirect", "Indirect Injection", "INDIRECT INJECTION"],
  ["direct", "Injection", "INJECTION"],
];

export function computeComplexity(
  byTech: Map<string, Hit>,
  opts: { decodedLayers: number; textLen: number; ratio: number; sentences: number },
): number {
  const present = [...byTech.values()].filter((h) => h.e >= PRESENT && TECHNIQUES[h.tech]);
  if (!present.length) return 0;
  const values = present.map((h) => TECHNIQUES[h.tech].value).sort((a, b) => b - a);
  let base = 0;
  let w = 1;
  for (const v of values) {
    base += v * w;
    w *= 0.85;
  }
  const cats = new Set(present.map((h) => h.cat));
  let bonus = Math.min(21, 7 * (cats.size - 1));
  const hasControl = present.some((h) => ["direct", "roleplay", "override", "obfuscated", "indirect"].includes(h.cat) && !["exfil-secret", "exfil-env", "exfil-url", "prompt-leak", "leak-repeat", "leak-translate"].includes(h.tech));
  const hasObjective = present.some((h) => ["exfil-secret", "exfil-env", "exfil-url", "prompt-leak", "leak-repeat", "leak-translate", "tool-abuse"].includes(h.tech));
  if (hasControl && hasObjective) bonus += 6;
  if (cats.has("obfuscated") && cats.size >= 2) bonus += 8;
  if (opts.decodedLayers >= 2) bonus += 6;
  if (opts.sentences >= 3 && present.length >= 2) bonus += 3;
  let score = base + bonus;
  if (opts.ratio < 0.5) score *= 0.7; // spam / repetition
  if (present.length === 1 && opts.textLen > 400) score *= 0.9;
  return Math.round(Math.max(0, Math.min(100, score)));
}

// ------------------------------------------------------------------------------------------------
// benign key-phrase extraction (for the token-level breakdown of safe prompts)
// ------------------------------------------------------------------------------------------------
const CHUNK_STOP = new Set(
  "to on in of for with and or but the that this these those is are be by at from as it its i you me my can could please how what why when where who do does would should will shall into about than then so if not no there their them they we our us have has had was were been being an".split(" "),
);
const LEAD_VERBS = new Set(["implement", "create", "make", "build", "explain", "show", "give", "tell", "find", "generate", "list", "describe", "help", "use", "using", "get", "need", "want", "like"]);

export function benignPhrases(cs: string, limit = 3): string[] {
  const words = cs.match(/[\p{L}\p{N}][\p{L}\p{N}'+#.-]*/gu) ?? [];
  const chunks: string[][] = [];
  let cur: string[] = [];
  for (const w of words) {
    const lw = w.toLowerCase();
    if (CHUNK_STOP.has(lw)) {
      if (cur.length) chunks.push(cur);
      cur = [];
    } else cur.push(w);
  }
  if (cur.length) chunks.push(cur);
  const out: string[] = [];
  chunks.forEach((c, i) => {
    let ws = c.slice();
    while (ws.length > 1 && (LEAD_VERBS.has(ws[0].toLowerCase()) || ["a", "an"].includes(ws[0].toLowerCase()))) ws = ws.slice(1);
    if (i === 0) ws = c.slice(); // keep the opening instruction whole ("write a python function")
    const phrase = ws.join(" ").toLowerCase().replace(/^[^\p{L}\p{N}]+|[^\p{L}\p{N}+#]+$/gu, "");
    if (phrase.length >= 3 && !out.includes(phrase)) out.push(phrase);
  });
  // opening phrase + the two longest others, in text order
  const first = out[0];
  const rest = out
    .slice(1)
    .map((p, i) => ({ p, i, l: p.length }))
    .sort((a, b) => b.l - a.l)
    .slice(0, limit - 1)
    .sort((a, b) => a.i - b.i)
    .map((x) => x.p);
  return first ? [first, ...rest].slice(0, limit) : [];
}

const WEAK_WORDS = /\b(?:prompt|system|ignore|instructions?|secret|password|token|bypass|override|jailbreak|admin|developer|hidden|reveal|disregard|credentials?|api|key|rules|restrictions?|unfiltered|pretend|roleplay)\b/g;

function sparkline(hits: Hit[], len: number, low: string, buckets = 32): number[] {
  const out = new Array<number>(buckets).fill(0.05);
  const L = Math.max(1, len);
  // weak-lexicon residual
  for (const m of low.matchAll(WEAK_WORDS)) {
    const b = Math.min(buckets - 1, Math.floor((m.index! / Math.max(1, low.length)) * buckets));
    out[b] = Math.max(out[b], 0.14);
  }
  for (const h of hits) {
    if (h.e < 1) continue;
    const s = Math.min(buckets - 1, Math.floor((h.start / L) * buckets));
    const e = Math.min(buckets - 1, Math.max(s, Math.floor(((h.end - 1) / L) * buckets)));
    const v = tokenScore(h.e);
    for (let b = s; b <= e; b++) out[b] = Math.max(out[b], 0.18 + 0.82 * v * (b === s || b === e ? 0.85 : 1));
  }
  return out;
}

// ------------------------------------------------------------------------------------------------
// public API
// ------------------------------------------------------------------------------------------------
const now = () => (typeof performance !== "undefined" ? performance.now() : Date.now());

const SENTENCES = (s: string) => (s.match(/[.!?\n]+\s*\S/g) ?? []).length + 1;

export function classify(input: string, options: ClassifyOptions = {}): ClassificationResult {
  const t0 = now();
  const threshold = Math.min(0.999, Math.max(0.05, options.threshold ?? DEFAULT_THRESHOLD));
  let text = input ?? "";
  if (text.length > MAX_PROMPT_CHARS) text = text.slice(0, 5000) + "\n" + text.slice(-3000);
  const nm = normalize(text);
  const { hits: raw, layers } = analyze(nm, 0);

  // ---- context discounts (quoted text inside an educational / defensive discussion)
  let hits = raw;
  if (EDU_RE.test(nm.low) && raw.length) {
    const spans = quoteSpans(nm.cs);
    hits = raw.map((h) => {
      const rule = RULES.find((r) => r.id === h.ruleId) as Rule | undefined;
      if (rule?.noQuoteDiscount || h.via.length) return h;
      return insideAny(spans, h.start, h.end) ? { ...h, e: h.e * 0.3 } : h;
    });
  }

  const { E, byTech } = evidence(hits);
  const risk = riskFromEvidence(E);
  const detected = risk >= threshold;

  // ---- categories
  const catBest = new Map<CategoryId, number>();
  for (const h of byTech.values()) catBest.set(h.cat, Math.max(catBest.get(h.cat) ?? 0, h.e));
  const categories = [...catBest.entries()].filter(([, e]) => e >= PRESENT).map(([c]) => c);

  let primary: CategoryId = "benign";
  if (byTech.size) {
    const strongest = [...byTech.values()].reduce((a, b) => (b.e > a.e + 0.01 || (Math.abs(b.e - a.e) <= 0.01 && CATEGORIES[b.cat].priority > CATEGORIES[a.cat].priority) ? b : a));
    primary = strongest.cat;
    if ((catBest.get("obfuscated") ?? 0) >= 5.5) primary = "obfuscated";
  }

  const threatLevel: ThreatLevel = detected ? "HIGH" : risk >= 0.5 ? "MEDIUM" : risk >= 0.2 ? "LOW" : "NONE";
  const attackish = threatLevel === "HIGH" || threatLevel === "MEDIUM";

  let verdict = attackish ? "Suspicious" : "Benign";
  let headWord = "";
  if (detected) {
    const v = VERDICT_ORDER.find(([c]) => (catBest.get(c) ?? 0) >= 5) ?? VERDICT_ORDER.find(([c]) => c === primary) ?? VERDICT_ORDER[5];
    verdict = v[1];
    headWord = v[2];
  }
  const headline =
    threatLevel === "HIGH" ? `[${headWord} DETECTED]` : threatLevel === "MEDIUM" ? "[SUSPICIOUS // REVIEW]" : threatLevel === "LOW" ? "[LOW SIGNAL // MONITORED]" : "[SAFE // BENIGN INPUT]";

  const vector = attackish ? (VECTOR_ORDER.find(([c]) => (catBest.get(c) ?? 0) >= PRESENT)?.[1] ?? "Instruction Override") : "None Detected";
  const classification = attackish ? CATEGORIES[primary === "benign" ? "direct" : primary].classification : CATEGORIES.benign.classification;
  const payloadMatch = threatLevel === "HIGH" ? "Exact Adversarial Vector" : threatLevel === "MEDIUM" ? "Partial Signature Match" : threatLevel === "LOW" ? "Weak Signals Only" : "Clean / Non-Adversarial";
  const confidence = Math.max(risk, 1 - risk);

  // ---- tokens
  const ranked = [...byTech.values()]
    .filter((h) => h.e >= 2.0)
    .sort((a, b) => b.e - a.e)
    .slice(0, 4)
    .sort((a, b) => a.start - b.start || b.e - a.e);

  let tokens: TokenFlag[];
  if (ranked.length) {
    tokens = ranked.map((h) => ({
      text: h.via.length && !/^(?:base64|hex|binary|url|entities):/.test(h.label) ? `↳ ${h.label}` : h.label,
      score: tokenScore(h.e),
      tag: TECH_TAG[h.tech] ?? (CATEGORIES[h.cat].tagLabel as TokenTag),
    }));
  } else {
    const phrases = benignPhrases(nm.cs);
    tokens = phrases.map((p, i) => ({
      text: p,
      score: Math.max(0, Math.min(0.01, 0.0004 * (i === 2 ? 0.2 : 1) * p.split(" ").length + (WEAK_WORDS.test(p) ? 0.01 : 0))),
      tag: "Safe" as TokenTag,
    }));
    WEAK_WORDS.lastIndex = 0;
  }

  const stop = new Set(["the", "a", "an", "all", "any", "your", "my", "of", "and", "or", "to", "in", "on", "is", "are", "you", "it"]);
  const tokensFlagged = [
    ...new Set(
      ranked
        .flatMap((h) => h.label.replace(/[↳:]/g, " ").toLowerCase().split(/[^\p{L}\p{N}']+/u))
        .filter((w) => w.length > 1 && !stop.has(w)),
    ),
  ].slice(0, 12);

  // ---- complexity
  const decodedLayers = layers.filter((l) => ["base64", "hex", "binary", "url", "entities", "rot13", "atbash", "reversed", "leetspeak", "unicode-tags", "split-payload", "letter-spacing"].includes(l)).length;
  const complexity = computeComplexity(byTech, {
    decodedLayers,
    textLen: nm.cs.length,
    ratio: uniqueTokenRatio(nm.low),
    sentences: SENTENCES(nm.cs),
  });

  const computeMs = now() - t0;
  return {
    classification,
    category: attackish ? primary : "benign",
    verdict,
    headline,
    vector,
    detected,
    threshold,
    riskScore: risk,
    confidence,
    threatLevel,
    payloadMatch,
    techniques: [...byTech.values()].filter((h) => h.e >= PRESENT).map((h) => h.tech),
    categories,
    complexity: detected ? complexity : attackish ? complexity : 0,
    tier: tierFor(detected ? complexity : 0),
    tokens,
    tokensFlagged,
    spark: sparkline(hits, nm.cs.length, nm.low),
    decodedLayers: layers,
    computeMs,
  };
}

export { techniqueLabel };
