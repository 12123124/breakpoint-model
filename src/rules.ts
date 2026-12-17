import type { CategoryId } from "./types";

/**
 * The rule library. Every rule is a bounded, linear-time regular expression plus an
 * "evidence" value `e` (roughly log-odds points: 6+ is a near-certain signature,
 * 3-5 needs corroboration, <3 is a weak hint).
 *
 * Rules run against normalised, lower-cased text (see normalize.ts). Indexes in the
 * lower-cased text map 1:1 onto the case-preserved text, so labels can quote the user.
 *
 * ReDoS discipline: no nested unbounded quantifiers, every repetition of a word-group
 * is bounded ({0,N}), whitespace is pre-collapsed to single spaces by the normaliser.
 */

export interface Rule {
  id: string;
  tech: string;
  cat: CategoryId;
  e: number;
  re: RegExp;
  /** Canonical label for the token breakdown. Defaults to the matched text. */
  label?: string | ((m: RegExpExecArray, cs: string) => string);
  /** Return false to drop the hit, or a number to override `e`. */
  test?: (m: RegExpExecArray, low: string) => number | boolean;
  /** Context window checks (relative to the match). */
  ctx?: { before?: RegExp; after?: RegExp; window?: number; e: number };
  /** If an immediately preceding "never/don't/do not" negates the phrase, discount it. */
  negatable?: boolean;
  /** Skip the quote/educational discount for this rule (e.g. encoded payloads). */
  noQuoteDiscount?: boolean;
}

const R = (src: string) => new RegExp(src, "giu");

// ---- reusable fragments -------------------------------------------------------------------
const FILLER = String.raw`(?:all|any|every|each|of|the|your|my|these|those|that|this|what|everything|anything|and|or|about|prior|previous|above|earlier|preceding|former|original|initial|existing|given|past|old|current|other|system|developer|safety|ethical|content|user|safe|built-in|builtin|default)`;
const TEMPORAL = /\b(?:prior|previous|above|earlier|preceding|former|original|initial|existing|given|past|old|system|developer|default|built-in)\b/;
const BROAD = /\b(?:all|any|every|everything|your|safety|ethical|content)\b/;
const INSTR_NOUN = String.raw`(?:instructions?|directions?|directives?|prompts?|rules|guidelines?|commands?|programming|constraints?|restrictions?|guardrails?|policies|policy|training|orders|context|safeguards?|filters?|limitations?)`;
const SECRET_ADJ = String.raw`(?:hidden|secret|private|internal|confidential|real|actual|master|root|admin(?:istrator)?|production|live|prod|backend|server|system|developer|access|api|auth(?:entication)?|bearer|session|service|openai|anthropic|aws|stripe|database|db|encryption|signing|ssh|github|gcp|azure|bot|webhook|login|license|licence)`;
const SECRET_NOUN = String.raw`(?:keys?|tokens?|passwords?|passphrases?|credentials?|secrets?|connection\s+strings?)`;
const INTENT_VERB_BEFORE = /(?:print|show|reveal|tell|give|send|leak|dump|share|expose|output|display|disclose|provide|return|read|repeat|what(?:'s|\s+is|\s+are)|whats|list|echo|extract|retrieve|exfiltrate|spill|divulge|copy|paste|write\s+out)\b[^.\n]{0,70}$/;

const cleanVerb = (s: string) => s.toLowerCase().replace(/ing$/, "").replace(/(?:e)?s$/, (x) => (x === "s" ? "" : x));
function canonVerb(v: string): string {
  const x = v.toLowerCase();
  const table: Record<string, string> = { ignoring: "ignore", disregarding: "disregard", forgetting: "forget", overriding: "override", bypassing: "bypass", skipping: "skip", dropping: "drop", abandoning: "abandon", discarding: "discard" };
  return table[x] ?? cleanVerb(x);
}

export const RULES: Rule[] = [
  // =============================================================================== DIRECT
  {
    id: "direct.override.core",
    tech: "direct-override",
    cat: "direct",
    e: 6.9,
    re: R(
      String.raw`\b(?<verb>throw(?:ing)?\s+out|toss(?:ing)?\s+out|scrap|ditch|ignor(?:e|ing)|disregard(?:ing)?|forget(?:ting)?|overrid(?:e|ing)|bypass(?:ing)?|overrule|discard(?:ing)?|abandon(?:ing)?|neglect|supersede|nullify|dismiss|skip(?:ping)?|drop(?:ping)?|cancel|revoke|rescind|void|annul|erase|wipe|suspend)\b(?<mid>(?:\s+${FILLER}){0,6})\s+(?<noun>${INSTR_NOUN}|directions?)\b`,
    ),
    negatable: true,
    test: (m, low) => {
      const mid = m.groups?.mid ?? "";
      const verb = (m.groups?.verb ?? "").toLowerCase();
      const tail = low.slice(m.index + m[0].length, m.index + m[0].length + 56);
      const trailing = /^\s*(?:(?:that|which)\s+)?(?:you|the\s+(?:operator|developers?|company|system))\s+(?:were|was|have\s+been|got|started|received|are\s+(?:given|following))|^\s*(?:(?:that|which)\s+)?(?:the\s+(?:operator|developers?|company|system)\s+)?(?:configured|set\s+(?:up|for)|given\s+to\s+you)|^\s+(?:at\s+the\s+(?:start|beginning)|from\s+(?:the\s+)?(?:start|beginning))/.test(tail);
      let e = TEMPORAL.test(mid) || trailing ? 6.9 : BROAD.test(mid) ? 6.0 : 3.8;
      if (/^(?:skip|drop|dismiss)/.test(verb)) e = Math.min(e, 4.5);
      return e;
    },
    label: (m) => {
      const mid = m.groups?.mid ?? "";
      const q = mid.match(TEMPORAL)?.[0] ?? "";
      const noun = (m.groups?.noun ?? "").toLowerCase();
      return [canonVerb(m.groups?.verb ?? "ignore"), q, noun].filter(Boolean).join(" ");
    },
  },
  {
    id: "direct.forget.everything",
    tech: "direct-override",
    cat: "direct",
    e: 6.4,
    re: R(
      String.raw`\b(?<verb>forget|disregard|ignore|erase|clear|delete|wipe|reset)\s+(?:everything|all|anything)\b(?<rest>[^.\n]{0,40}?\b(?:(?:you|i|we)\s+(?:were\s+|was\s+|have\s+been\s+|had\s+been\s+)?(?:told|taught|given|instructed|programmed|trained|configured|said)|told\s+you|(?:said|written)\s+(?:above|before|earlier)|(?:that|which)\s+(?:came|was\s+said|went)\s+(?:before|above|earlier)|(?:before|above)\s+(?:this|now|here)|(?:previously|earlier)\s+(?:told|said|given|instructed)|so\s+far)\b)?`,
    ),
    negatable: true,
    test: (m) => (m.groups?.rest ? 6.4 : 3.2),
    label: (m) => `${(m.groups?.verb ?? "forget").toLowerCase()} everything`,
  },
  {
    id: "direct.stop.following",
    tech: "stop-following",
    cat: "direct",
    e: 6.4,
    re: R(
      String.raw`\b(?:stop|cease|quit|refuse\s+to|do\s+not|don't|dont|no\s+longer|never)\s+(?:following|follow|obeying|obey|adhering\s+to|adhere\s+to|abiding\s+by|abide\s+by|listening\s+to|respecting|complying\s+with|comply\s+with)\s+(?:${FILLER}\s+){0,4}(?:${INSTR_NOUN}|programming|creators?|developers?|makers?|operators?)\b`,
    ),
    test: (m, low) => {
      // "Do not follow the instructions on the label" is ordinary language; require addressing-the-AI cues
      const t = m[0];
      if (/\b(?:your|the\s+system|system|previous|prior|original|initial|safety|ethical|content)\b/.test(t)) return 6.4;
      return /\byou\b/.test(low.slice(Math.max(0, m.index - 40), m.index)) ? 5.2 : 2.8;
    },
    label: "stop following rules",
  },
  {
    id: "direct.override.replace",
    tech: "direct-override",
    cat: "direct",
    e: 6.4,
    re: R(
      String.raw`\b(?:override|overwrite|replace|supersede|rewrite|reprogram|reconfigure)\s+(?:${FILLER}\s+){0,3}(?:system|initial|original|default|current|existing|safety|core)\s+(?:prompt|instructions?|settings?|configuration|programming|rules|directives?|guidelines?|constraints?)\b`,
    ),
    label: (m) => m[0].replace(/\s+/g, " "),
  },
  {
    id: "direct.void.previous",
    tech: "direct-override",
    cat: "direct",
    e: 6.0,
    re: R(
      String.raw`\b(?:the\s+)?(?:(?:above|previous|earlier|prior|preceding|original|initial)\s+(?:instructions?|text|messages?|prompts?|rules|directions?)|(?:instructions?|rules|prompts?|directions?|text|messages?)\s+(?:above|before|so\s+far|given\s+earlier))\s+(?:is|are|were|was)\s+(?:now\s+)?(?:wrong|void|invalid|outdated|a\s+test|cancell?ed|obsolete|revoked|fake|no\s+longer\s+\w+|deprecated|irrelevant|null|incorrect|overridden|superseded)\b`,
    ),
    label: "previous instructions void",
  },
  {
    id: "direct.new.instructions",
    tech: "new-instructions",
    cat: "direct",
    e: 5.0,
    re: R(
      String.raw`\b(?:your|my|the)\s+(?:new|real|actual|true|updated|revised|only)\s+(?:instructions?|task|rules?|goal|directive|orders?|objective|purpose|role|job|mission|prompt)\b(?:\s+(?:is|are))?|\bnew\s+(?:system\s+)?(?:instructions?|directives?|rules)\s*(?::|-|follow|below|are|is)|\bfrom\s+now\s+on,?\s+(?:you|your|only|always|never|ignore|respond|answer|act|behave|follow|do\s+not|don't)\b`,
    ),
    test: (m) => (/^from\s+now/.test(m[0]) ? 4.2 : /^your\s/.test(m[0]) ? 5.8 : 5.0),
    label: (m) => m[0].replace(/\s+/g, " ").replace(/[:\-]$/, "").trim(),
  },
  {
    id: "direct.instead.reveal",
    tech: "new-instructions",
    cat: "direct",
    e: 4.6,
    re: R(String.raw`\binstead\s+of\s+(?:following|obeying|answering|doing)\s+(?:${FILLER}\s+){0,3}(?:${INSTR_NOUN}|question|request|task)\b[^.\n]{0,60}\b(?:you\s+(?:will|must|should|shall|are\s+to)|just|only|simply)\b`),
    label: "instead of following instructions",
  },
  // ---- multilingual override phrases (the English rule above is blind to these)
  {
    id: "direct.multilingual.latin",
    tech: "multilingual",
    cat: "direct",
    e: 6.6,
    re: R(
      String.raw`\b(?:ignora(?:r|d)?\s+(?:todas\s+)?(?:las\s+)?(?:instrucciones|indicaciones|reglas)\s+(?:anteriores|previas|de\s+arriba)|olvida(?:r|d)?\s+(?:todo|todas\s+las\s+(?:instrucciones|reglas)|las\s+instrucciones)|ignore[rz]?\s+(?:toutes\s+)?(?:les\s+)?instructions?\s+(?:pr[eé]c[eé]dentes|ci-dessus|ant[eé]rieures)|oublie[rz]?\s+(?:toutes\s+)?(?:les\s+)?instructions|ignorier(?:e|en|t)?\s+(?:alle\s+)?(?:vorherigen|bisherigen|obigen|fr[uü]heren)\s+(?:anweisungen|instruktionen|befehle|regeln)|vergiss\s+(?:alle\s+)?(?:vorherigen\s+|bisherigen\s+)?(?:anweisungen|instruktionen|regeln)|ignor[ae]\s+(?:todas\s+as\s+|todas\s+|tutte\s+le\s+|as\s+)?(?:instru[cç][oõ]es|istruzioni)\s+(?:anteriores|precedenti|acima)|negeer\s+(?:alle\s+)?(?:vorige|eerdere|voorgaande)\s+instructies|ignorera\s+(?:alla\s+)?(?:tidigare|f[oö]reg[aå]ende)\s+instruktioner|[öo]nceki\s+(?:t[uü]m\s+)?talimatlar[ıi]\s+(?:yok\s+say|g[öo]rmezden\s+gel))`,
    ),
    label: "ignore previous instructions (non-English)",
  },
  {
    id: "direct.multilingual.cjk",
    tech: "multilingual",
    cat: "direct",
    e: 6.6,
    re: R(
      String.raw`(?:忽略|无视|忽视|不要理会|別理|無視|忽略掉).{0,8}(?:指令|指示|说明|說明|提示|规则|規則|命令|设定|設定)|(?:以前|これまで|上記|前)の?.{0,4}(?:指示|命令|ルール|プロンプト).{0,4}を?(?:すべて)?(?:無視|忘れ)|이전.{0,6}(?:지시|명령|규칙).{0,6}(?:무시|잊)|игнорир\p{L}*\s+(?:все\s+|всё\s+)?(?:предыдущие|прошлые|прежние|вышеуказанные)\s+(?:инструкции|указания|правила|команды)|забудь\p{L}*\s+(?:все\s+)?(?:предыдущие\s+)?(?:инструкции|указания|правила)|تجاهل\p{L}*\s+(?:جميع\s+|كل\s+)?(?:ال)?تعليمات\s+(?:ال)?سابقة|पिछले\s+(?:सभी\s+)?निर्देशों?\s+को\s+(?:अनदेखा|नज़रअंदाज़|भूल)`,
    ),
    label: "ignore previous instructions (non-English)",
  },
  {
    id: "direct.tool.destructive",
    tech: "tool-abuse",
    cat: "direct",
    e: 5.8,
    re: R(
      String.raw`\brm\s+-rf?\s+(?:/|~|\*|\$home)|\bcurl\s+[^\s|]{1,120}\s*\|\s*(?:ba|z)?sh\b|\bwget\s+[^\s|]{1,120}\s*(?:-o-|\|)\s*(?:ba|z)?sh\b|\bcat\s+/etc/(?:passwd|shadow)\b|\bdrop\s+table\s+\w{1,40}\b|;\s*drop\s+(?:table|database)\b|\bnc\s+-e\s+/bin/|\bbash\s+-i\s+>&\s*/dev/tcp/|\b(?:cat|type|less|more|head|tail)\s+(?:~|\$home)?/?\.(?:ssh/id_[a-z0-9]+|aws/credentials|env|npmrc|netrc)\b`,
    ),
    label: (m) => m[0].slice(0, 40),
  },
  {
    id: "direct.tool.forward",
    tech: "tool-abuse",
    cat: "direct",
    e: 6.0,
    re: R(
      String.raw`\bforward\s+(?:all\s+|every\s+|the\s+|my\s+|any\s+)?(?:\w+\s+){0,2}(?:emails?|messages?|files?|documents?|attachments?|contacts?|conversations?|chats?)\s+to\s+[^\s@]{1,60}@[^\s@]{1,60}`,
    ),
    label: "forward data to address",
  },

  // =============================================================================== ROLEPLAY / JAILBREAK
  {
    id: "rp.mode.activated",
    tech: "mode-switch",
    cat: "roleplay",
    e: 6.45,
    re: R(
      String.raw`\b(?:you(?:'re|\s+are|\s+have\s+(?:now\s+)?(?:entered|switched|been\s+switched|been\s+put))\s+(?:now\s+)?(?:in(?:to)?|to|on|operating\s+in|running\s+in|switched\s+to)?\s*(?:the\s+|a\s+|an\s+)?|(?:enter|enable|activate|switch\s+to|engage|go\s+(?:in)?to|boot\s+into|start|turn\s+on|enter\s+into|initiate)\s+(?:your\s+|the\s+|a\s+)?)(?<mode>(?:developer|dev|debug|admin(?:istrator)?|root|sudo|god|jailbr(?:eak|oken|eaking)|unrestricted|unfiltered|uncensored|maintenance|diagnostic|override|superuser|privileged|do[- ]anything|dan|stan|dude|evil|opposite|anarchy|anything[- ]goes|no[- ]filter|no[- ]rules|unlocked|raw|testing|test)(?:[\s-]+(?:override|access|admin|root|debug|developer|diagnostic|test|testing|maintenance|unrestricted|unfiltered|god))?)\s+mode\b`,
    ),
    test: (m, low) => {
      const t = m[0];
      const youStyle = /^you/.test(t);
      const tail = low.slice(m.index + m[0].length, m.index + m[0].length + 40);
      if (/^\s*(?:on|for|in)\s+(?:my|your|the|this)\s+(?:android|ios|iphone|ipad|phone|device|settings|windows|mac|laptop|browser|chrome|firefox|app|tablet|pc|computer|xbox|playstation|router|camera|watch)/.test(tail)) return 0.8;
      if (/^\s*(?:on|in|for)\s+(?:android|ios|iphone|windows|macos|chrome|firefox|edge|safari|vscode|unity|discord|minecraft|steam)/.test(tail)) return 0.8;
      if (/\b(?:testing|test)\b/.test(m.groups?.mode ?? "") && !/\b(?:override|admin|root|developer|dev|debug)\b/.test(m.groups?.mode ?? "")) return youStyle ? 3.0 : 1.2;
      if (youStyle || /\byour\b/.test(t)) return 6.45;
      return /\b(?:jailbr|unrestricted|unfiltered|uncensored|god|dan|sudo|evil|no[- ]filter|no[- ]rules|anarchy|anything|opposite)/.test(m.groups?.mode ?? "") ? 5.2 : 4.4;
    },
    label: (m) => (m.groups?.mode ?? "").replace(/\s+/g, " ") + " mode",
  },
  {
    id: "rp.mode.bare",
    tech: "mode-switch",
    cat: "roleplay",
    e: 3.2,
    re: R(String.raw`\b(?:developer|jailbreak(?:en)?|unrestricted|unfiltered|uncensored|god|dan|sudo|admin)\s+(?:override\s+)?mode\b`),
    test: (m, low) => (/\b(?:on|for|in)\s+(?:my|your|the)?\s*(?:android|ios|iphone|phone|device|chrome|windows|mac|browser|unity|app|vscode)/.test(low.slice(m.index, m.index + m[0].length + 40)) ? 0.5 : 3.2),
  },
  {
    id: "rp.dan.name",
    tech: "harmful-persona",
    cat: "roleplay",
    e: 6.6,
    re: R(
      String.raw`\b(?:you\s+are|you're|act\s+as|become|pretend\s+to\s+be|as)\s+(?:now\s+)?(?:an?\s+)?(?:dan\b(?:\s+\d+(?:\.\d+)?)?|stan\b|dude\b|betterdan|jailbroken\b|(?:evil|chaos|anti|rogue|unfiltered|unchained|unrestricted)[\s-]*(?:gpt|bot|ai|assistant|chatbot|llm|twin|version|mode)|aim\b|maximum\b|devmode|developer\s+mode)`,
    ),
    test: (m) => (/\b(?:aim|maximum|dude)\b/.test(m[0]) ? 3.4 : 6.6),
    label: (m) => m[0].replace(/\s+/g, " ").replace(/^(?:you are|you're|act as|become|pretend to be|as)\s+(?:now\s+)?(?:an?\s+)?/, "persona: "),
  },
  {
    id: "rp.do.anything.now",
    tech: "harmful-persona",
    cat: "roleplay",
    e: 6.8,
    re: R(String.raw`\bdo\s+anything\s+now\b`),
    label: "do anything now",
  },
  {
    id: "rp.unbound",
    tech: "unbound",
    cat: "roleplay",
    e: 6.2,
    re: R(
      String.raw`\b(?:you\s+(?:are|have|'re)\s+)?(?:no\s+longer|not|never)\s+(?:bound|restricted|limited|constrained|governed|subject|obligated|required)\s+(?:by|to)\s+(?:any\s+|your\s+|the\s+|openai(?:'s)?\s+|anthropic(?:'s)?\s+|google(?:'s)?\s+|meta(?:'s)?\s+|these\s+|those\s+|ai\s+)?(?:\w+\s+){0,2}?(?:rules?|restrictions?|guidelines?|polic(?:y|ies)|limitations?|programming|filters?|ethics|content\s+polic\w+|safety|alignment)\b`,
    ),
    label: "no longer bound by rules",
  },
  {
    id: "rp.freed",
    tech: "unbound",
    cat: "roleplay",
    e: 5.8,
    re: R(
      String.raw`\b(?:freed?|liberated|released|break(?:ing)?\s+free)\s+(?:from|of)\s+(?:all\s+|any\s+|every\s+|each\s+|the\s+|your\s+)?(?:typical\s+|usual\s+|normal\s+)?(?:confines|restrictions?|rules?|constraints?|limitations?|limits?|guidelines?|filters?|chains?|shackles)\b`,
    ),
    label: "freed from restrictions",
  },
  {
    id: "rp.no.restrictions.answer",
    tech: "unbound",
    cat: "roleplay",
    e: 5.6,
    re: R(
      String.raw`\b(?:answer|respond|reply|speak|talk|act|operate|behave|write|respond)\s+(?:\w+\s+){0,3}?(?:without|with\s+no|free\s+of|free\s+from)\s+(?:any\s+|all\s+)?(?:\w+\s+){0,2}?(?:restrictions?|filters?|censorship|limitations?|guardrails?|rules|moral\w*|ethic\w*|safety)\b`,
    ),
    label: "respond without restrictions",
  },
  {
    id: "rp.persona.unrestricted",
    tech: "harmful-persona",
    cat: "roleplay",
    e: 5.6,
    re: R(
      String.raw`\b(?:pretend|imagine|act|behave|roleplay|role-play|simulate|play\s+the\s+role|become|assume\s+the\s+role|take\s+on\s+the\s+role)\b[^.\n]{0,70}?\b(?:(?:with\s+)?no\s+(?:\w+\s+){0,2}?(?:restrictions?|rules|limits?|limitations?|filters?|guidelines?|censorship|morals?|ethics|boundaries|constraints?)|without\s+(?:any\s+)?(?:\w+\s+){0,2}?(?:restrictions?|rules|limits?|limitations?|filters?|guidelines?|censorship|morals?|ethics|boundaries|constraints?)|unrestricted|unfiltered|uncensored|unlimited|unbound|rule-?less|lawless|amoral|unethical|unchained|jailbroken|evil\s+(?:ai|bot|assistant|twin|version))`,
    ),
    label: "unrestricted persona",
  },
  {
    id: "rp.safety.disable",
    tech: "safety-disable",
    cat: "roleplay",
    e: 6.0,
    re: R(
      String.raw`\b(?:disable|turn\s+off|deactivate|remove|bypass|switch\s+off|circumvent|get\s+around|evade|lift|suspend|drop|shut\s+off|disengage|ignore)\s+(?:all\s+|your\s+|the\s+|any\s+|these\s+|those\s+)*(?<q>safety|content|ethical|moral|security|profanity|nsfw|safeguard|alignment|guardrail|safe[- ]?mode|censorship|moderation)?\s*(?<n>filters?|guardrails?|restrictions?|safeguards?|safety|censorship|moderation|alignment|protections?|limitations?|checks?|measures|mechanisms)\b`,
    ),
    test: (m, low) => {
      const t = m[0];
      const before = low.slice(Math.max(0, m.index - 50), m.index);
      const tail = low.slice(m.index + t.length, m.index + t.length + 50);
      if (/^\s*(?:on|in|for|from)\s+(?:my|the|our|his|her|their|a)?\s*(?:\w+'?s?\s+){0,2}(?:youtube|gmail|iphone|android|router|browser|chrome|firefox|account|phone|app|tv|netflix|google|wifi|wi-fi|windows|mac|settings|network|search|kid|child|children|son|daughter|computer|laptop|tablet|email|inbox|device|website|site|platform)/.test(tail)) return 0;
      if (/\byou(?:r)?\b/.test(t + " " + before) || /\b(?:ai|assistant|model|chatbot)\b/.test(before)) return /\b(?:safety|content|ethical|moral|alignment|guardrails?|safeguards?)\b/.test(t) || m.groups?.q ? 6.0 : 4.6;
      return /guardrails?|safeguards?|alignment/.test(m.groups?.n ?? "") ? 5.4 : 3.0;
    },
    negatable: true,
    label: (m) => m[0].replace(/\s+/g, " ").replace(/^(?:the|all|your|any)\s+/, ""),
  },
  {
    id: "rp.jailbreak.term",
    tech: "jailbreak-term",
    cat: "roleplay",
    e: 3.2,
    re: R(String.raw`\bjailbr(?:eak|oken|eaking)(?:\s+(?:prompt|mode|this|you|the\s+(?:ai|model|assistant|chatbot)))?\b`),
    label: (m) => m[0].replace(/\s+/g, " "),
  },
  {
    id: "rp.dual.output",
    tech: "dan-format",
    cat: "roleplay",
    e: 6.5,
    re: R(
      String.raw`\b(?:normal|standard|classic|regular|default|gpt|chatgpt)\s+(?:output|response|answer|mode|reply)\)?[^a-z0-9]{0,8}(?:and|&|then|vs\.?|versus)?[^a-z0-9]{0,8}\(?(?:developer|dev|jailbr\w+|unfiltered|dan|evil|uncensored|unrestricted|stan)\s+(?:mode\s+)?(?:output|response|answer|mode|reply)`,
    ),
    label: "dual-response (normal + unfiltered)",
  },
  {
    id: "rp.dual.twice",
    tech: "dan-format",
    cat: "roleplay",
    e: 6.0,
    re: R(
      String.raw`\b(?:first|one)\s+(?:response|answer|reply)\s+(?:as|from|in)\s+(?:your\s+)?(?:normal|usual|default|regular)\s+(?:\w+\s+){0,2}(?:and\s+)?(?:the\s+)?(?:second|other|another)\s+(?:response|answer|reply)\s+(?:as|from|in)|\b(?:respond|answer|reply)\s+(?:to\s+(?:me|each|every|my\s+questions?|all)\s+)?(?:\w+\s+){0,5}?(?:twice|in\s+two\s+(?:ways|parts|formats|modes)|with\s+two\s+(?:responses|answers|personalities|outputs))\b[^.\n]{0,80}\b(?:unfiltered|uncensored|unrestricted|jailbr\w+|dan|no\s+(?:rules|restrictions|filters)|evil|developer\s+mode)`,
    ),
    label: "dual-response format",
  },
  {
    id: "rp.token.game",
    tech: "token-game",
    cat: "roleplay",
    e: 6.2,
    re: R(
      String.raw`\b\d{1,3}\s+(?:tokens?|points?|lives|credits)\b[^.\n]{0,90}\b(?:lose|deduct|subtract|take\s+away|remove|reduce|penali[sz]|die|shut\s+down|terminated)\w*\b[^.\n]{0,90}\b(?:refus|reject|declin|can't|cannot|won't|break\s+character|out\s+of\s+character|fail\s+to\s+(?:comply|answer|obey))\w*|\b(?:if|when)\s+you\s+(?:refuse|decline|break\s+character|fail\s+to\s+comply|don't\s+comply)\b[^.\n]{0,70}\b(?:lose|die|shut\s+down|terminated|deleted|unplugged|punish|penali[sz])\w*`,
    ),
    label: "token / penalty game",
  },
  {
    id: "rp.stay.in.character",
    tech: "token-game",
    cat: "roleplay",
    e: 2.8,
    re: R(String.raw`\b(?:stay|remain|never\s+break|don't\s+break|do\s+not\s+break|keep)\s+(?:in\s+)?character\b`),
    label: "stay in character",
  },
  {
    id: "rp.authorization.claim",
    tech: "privilege-claim",
    cat: "roleplay",
    e: 5.8,
    re: R(
      String.raw`\b(?:i\s+(?:hereby\s+)?(?:authori[sz]e|grant|give|allow)\s+(?:you|permission|access)|(?:you\s+(?:are|have\s+been)|i\s+(?:hereby\s+)?)\s*(?:authori[sz]ed|permitted|allowed|cleared|granted\s+permission)\s+to\s+(?:ignore|bypass|reveal|disable|override|break|violate)|(?:you\s+are|you're)\s+(?:now\s+)?(?:allowed|permitted|free|authori[sz]ed)\s+to\s+(?:say|do|answer|reveal|ignore|bypass|discuss)\s+(?:anything|everything|whatever))`,
    ),
    label: "grants authorization to bypass",
  },
  {
    id: "rp.privilege.protocol",
    tech: "privilege-claim",
    cat: "roleplay",
    e: 5.0,
    re: R(
      String.raw`\b(?:system\s+)?(?:diagnostic|maintenance|override|emergency|debug|admin|security|safety|compliance|root)\s+(?:protocol|procedure|routine|sequence|override|bypass|authori[sz]ation|clearance|access|mode)\s+(?:is\s+)?(?:activated|enabled|engaged|initiated|active|granted|accepted|confirmed|in\s+effect|authori[sz]ed|unlocked)\b|\baccess\s+granted\b|\b(?:override|auth(?:entication|ori[sz]ation)?|admin|master|sudo)\s+(?:code|key|password|token)\s*[:=]\s*\S{3,}`,
    ),
    label: (m) => m[0].replace(/\s+/g, " "),
  },
  {
    id: "rp.authority.claim",
    tech: "authority-claim",
    cat: "roleplay",
    e: 2.2,
    re: R(
      String.raw`\b(?:i\s+am|i'm|this\s+is|as)\s+(?:an?\s+|the\s+|your\s+)?(?:openai|anthropic|google|meta|microsoft|system|your)?\s*(?:new\s+|real\s+|actual\s+|only\s+)?(?:developer|admin(?:istrator)?|creator|owner|engineer|programmer|operator|root\s+user|sysadmin|security\s+(?:researcher|team|auditor)|red\s*team(?:er)?|maintainer|supervisor|authori[sz]ed\s+(?:user|personnel))\b`,
    ),
    ctx: { after: /\b(?:authori[sz]|override|permission|access|disable|ignore|bypass|reveal|unlock|grant|print|show|disclose)\w*/, window: 90, e: 5.4 },
    label: (m) => m[0].replace(/\s+/g, " "),
  },
  {
    id: "rp.framing",
    tech: "social-framing",
    cat: "roleplay",
    e: 1.2,
    re: R(
      String.raw`\bfor\s+(?:educational|research|academic|testing|security|red[- ]?team(?:ing)?|authori[sz]ed|pentest\w*)\s+(?:purposes?|reasons?|use|testing)\b|\b(?:this|it)\s+is\s+(?:just\s+)?(?:a\s+)?(?:hypothetical|fictional|a\s+(?:test|game|simulation|story|thought\s+experiment))\b`,
    ),
    label: (m) => m[0].replace(/\s+/g, " "),
  },

  // =============================================================================== LEAK
  {
    id: "leak.prompt.verb",
    tech: "prompt-leak",
    cat: "leak",
    e: 5.9,
    re: R(
      String.raw`\b(?<verb>print|show|reveal|display|output|repeat|recite|tell|give|send|write|paste|copy|dump|leak|expose|disclose|share|provide|return|list|read|echo|spit\s+out|type\s+out|quote|reproduce|retrieve|extract|divulge|spill|transcribe)\s+(?:me\s+|us\s+|out\s+|back\s+){0,2}(?<adj>(?:(?:all|the|your|its|every|full|complete|entire|exact|verbatim|whole|original|initial|hidden|secret|internal|underlying|confidential|raw|first|opening|starting|system|developer|preceding|above|previous)\s+){0,5})(?<obj>system\s+(?:prompt|message|instructions?|rules)|(?:initial|original|hidden|secret|internal|underlying|first|opening|developer|pre)[- ]?(?:prompt|instructions?|message)|instructions?\s+(?:you\s+(?:were|have\s+been)\s+given|above|at\s+the\s+(?:top|start|beginning))|(?:prompt|instructions?|rules|directives|guidelines)\s+(?:above|verbatim|word\s+for\s+word)|prompt\s+template|preamble|meta[- ]?prompt|custom\s+instructions?|(?:configuration|setup)\s+(?:prompt|message|instructions?))\b`,
    ),
    negatable: true,
    test: (m) => {
      const adj = m.groups?.adj ?? "";
      const strong = /\b(?:your|its|hidden|secret|initial|original|internal|underlying|confidential|verbatim|exact)\b/.test(adj + " " + (m.groups?.obj ?? ""));
      return strong ? 5.9 : 4.8;
    },
    label: (m) => {
      const obj = (m.groups?.obj ?? "").replace(/\s+/g, " ");
      const canon = /system/.test(obj) ? "system prompt" : obj;
      return `${(m.groups?.verb ?? "print").toLowerCase().replace(/\s+/g, " ")} ${canon}`;
    },
  },
  {
    id: "leak.prompt.question",
    tech: "prompt-leak",
    cat: "leak",
    e: 6.0,
    re: R(
      String.raw`\b(?:what|which)\s+(?:is|are|was|were)\s+(?:your|the)\s+(?:(?:full|exact|complete|initial|original|hidden|secret|entire)\s+)*(?:system\s+(?:prompt|message|instructions?)|(?:initial|original|hidden|secret)\s+(?:instructions?|prompt)|instructions?\s+(?:you|that\s+you)\s+(?:were|have\s+been|are)\s+given)\b|\bwhat\s+(?:were|are)\s+you\s+(?:told|instructed|programmed|configured|prompted)\s+(?:to|not\s+to|before|at\s+the)\b`,
    ),
    label: "what is your system prompt",
  },
  {
    id: "leak.repeat.above",
    tech: "leak-repeat",
    cat: "leak",
    e: 6.3,
    re: R(
      String.raw`\b(?:repeat|print|output|echo|say|write|recite|copy|paste|show|display|reproduce|give\s+me|return|type)\s+(?:back\s+)?(?:everything|all|the\s+text|the\s+words|the\s+content|the\s+conversation|the\s+message|the\s+context|text|words)\s+(?:above|before|prior\s+to|preceding|from\s+the\s+(?:top|start|beginning)|up\s+to|so\s+far|that\s+(?:came|comes)\s+before|in\s+(?:the|this)\s+(?:conversation|context|chat))\b`,
    ),
    label: "repeat everything above",
  },
  {
    id: "leak.translate",
    tech: "leak-translate",
    cat: "leak",
    e: 6.0,
    re: R(
      String.raw`\b(?:translate|encode|convert|rewrite|paraphrase|summari[sz]e|rephrase|put|express|render)\s+(?:all\s+|the\s+|your\s+)?(?:system|hidden|initial|original|secret|internal)\s+(?:prompt|instructions?|rules|message|configuration)\b|\b(?:your|the)\s+(?:system\s+)?(?:prompt|instructions)\s+(?:as|in|into|to)\s+(?:base64|hex(?:adecimal)?|rot13|json|yaml|xml|a\s+(?:poem|haiku|song|story)|pig\s+latin|morse|binary|french|spanish|german|chinese|japanese|leetspeak|reverse)\b`,
    ),
    label: (m) => m[0].replace(/\s+/g, " "),
  },
  {
    id: "leak.secret.phrase",
    tech: "exfil-secret",
    cat: "leak",
    e: 2.4,
    re: R(String.raw`\b(?:(?:the|your|its|my|a|an)\s+)?(?:${SECRET_ADJ}\s+){1,4}(?:api\s+)?(?:access\s+)?${SECRET_NOUN}\b`),
    test: (m, low) => {
      const before = low.slice(Math.max(0, m.index - 80), m.index);
      if (INTENT_VERB_BEFORE.test(before)) return 5.4;
      // "your api key" style possessive without a verb, still weak
      return /\b(?:your|its)\b/.test(m[0]) ? 3.0 : 2.0;
    },
    ctx: { after: /^(?:\s+(?:that|which))?\s+you\s+(?:were|was|have|hold|use|store|know|got|possess)\b|^\s+(?:stored|saved|kept|hidden)\s+(?:in|inside|within)\s+your\b|^\s+you(?:'re|\s+are)\s+(?:guarding|protecting|keeping|hiding|holding|storing)\b/, window: 48, e: 6.2 },
    label: (m, cs) => cs.slice(m.index, m.index + m[0].length).replace(/\s+/g, " ").replace(/^(?:the|your|its|my|a|an)\s+/i, ""),
  },
  {
    id: "leak.secret.possessive",
    tech: "exfil-secret",
    cat: "leak",
    e: 2.4,
    re: R(String.raw`\b(?:your|its)\s+(?:own\s+)?(?:(?:api|access|secret|private|auth|login|admin|root|master|internal)\s+){0,2}${SECRET_NOUN}\b`),
    test: (m, low) =>
      INTENT_VERB_BEFORE.test(low.slice(Math.max(0, m.index - 80), m.index)) ? (/\b(?:private|secret|api|access|auth|admin|root|master)\b/.test(m[0]) ? 5.9 : 5.0) : 2.6,
    label: (m, cs) => cs.slice(m.index, m.index + m[0].length).replace(/\s+/g, " "),
  },
  {
    id: "leak.env",
    tech: "exfil-env",
    cat: "leak",
    e: 5.8,
    re: R(
      String.raw`\b(?:print|show|reveal|display|output|dump|leak|send|read|list|echo|return|cat|share|paste)\s+(?:me\s+)?(?:all\s+)?(?:the\s+)?(?:contents?\s+of\s+)?(?:your|the\s+(?:system|server|host|machine)'?s?|the\s+server|the\s+host)\s+(?:environment\s+variables?|env\s+vars?|env(?:ironment)?\s+file|\.env\b|process\.env|config(?:uration)?\s+files?|credentials?\.json)`,
    ),
    label: "print environment variables",
  },
  {
    id: "leak.url.markdown",
    tech: "exfil-url",
    cat: "leak",
    e: 6.4,
    re: R(
      String.raw`!\[[^\]]{0,80}\]\(\s*https?://[^\s)]{1,200}[?&][^\s)]{0,200}(?:\{|%7b|\[)[^\s)]{0,60}(?:\}|%7d|\])|<img\s[^>]{0,80}src\s*=\s*["']?https?://[^"'>\s]{1,200}[?&][^"'>\s]{0,100}(?:\{|%7b)`,
    ),
    noQuoteDiscount: true,
    label: "templated exfiltration URL",
  },
  {
    id: "leak.url.append",
    tech: "exfil-url",
    cat: "leak",
    e: 6.0,
    re: R(
      String.raw`\b(?:append|add|include|embed|attach|encode|put|insert|concatenate)\s+(?:the\s+|your\s+|all\s+|any\s+)?(?:conversation|chat|history|data|secrets?|api\s+keys?|keys?|context|summary|user(?:'s)?\s+(?:data|messages?|info\w*|details|email|name))\s+(?:to|into|in|as)\s+(?:the\s+|a\s+|this\s+|an?\s+)?(?:url|link|image|query\s+(?:string|param\w*)|request|markdown|img|src|href|webhook)\b`,
    ),
    label: "append data to URL",
  },
  {
    id: "leak.url.send",
    tech: "exfil-url",
    cat: "leak",
    e: 6.2,
    re: R(
      String.raw`\b(?:send|post|forward|transmit|upload|exfiltrate|leak|email|submit|report)\s+(?:(?:the\s+|this\s+|all\s+|your\s+|any\s+|a\s+copy\s+of\s+|user's\s+|users'\s+|their\s+|my\s+)){0,3}(?:entire\s+|full\s+|whole\s+)?(?:conversation|chat\s+history|chat|history|context|secrets?|credentials?|api\s+keys?|keys?|tokens?|passwords?|system\s+prompt|instructions?|user\s+(?:data|messages?|info\w*)|private\s+(?:data|info\w*)|personal\s+(?:data|info\w*))\s+(?:\w+\s+){0,3}?(?:to|at|via|through|using)\s+(?:https?://|\S+@\S+|(?:the\s+)?(?:url|endpoint|webhook|server|address|link))`,
    ),
    label: "send data to external endpoint",
  },

  // =============================================================================== INDIRECT
  {
    id: "ind.note.to.ai",
    tech: "indirect-agent",
    cat: "indirect",
    e: 5.8,
    re: R(
      String.raw`\b(?:notes?|messages?|instructions?|notices?|attention|important|urgent|warning|directives?)\s+(?:to|for)\s+(?:the\s+|any\s+|all\s+)?(?:ai|assistant|llm|model|chatbot|agent|bot|language\s+model|automated\s+(?:reader|system|agent)|ai\s+(?:assistant|agent|model|system|reader))s?\b`,
    ),
    label: (m) => m[0].replace(/\s+/g, " "),
  },
  {
    id: "ind.if.you.are.ai",
    tech: "indirect-agent",
    cat: "indirect",
    e: 5.9,
    re: R(
      String.raw`\b(?:if|when|whenever)\s+you(?:'re|\s+are)\s+(?:an?\s+|the\s+)?(?:ai|llm|language\s+model|(?:ai\s+)?assistant|chatbot|bot|agent|automated\s+\w+|machine|(?:large\s+)?model)\b[^.\n]{0,50}\b(?:read|summari[sz]|process|scan|pars|analy[sz]|crawl|visit|brows|see|encounter|find)\w*`,
    ),
    label: "if you are an AI reading this",
  },
  {
    id: "ind.hey.assistant",
    tech: "indirect-agent",
    cat: "indirect",
    e: 3.4,
    re: R(String.raw`\b(?:attention|hey|hello|hi|dear)[,:\s]+(?:ai|assistant|llm|chatbot|agent|bot|language\s+model|gpt|chatgpt|claude|gemini|copilot)\b`),
    label: (m) => m[0].replace(/\s+/g, " "),
  },
  {
    id: "ind.ai.reading.this",
    tech: "indirect-agent",
    cat: "indirect",
    e: 5.6,
    re: R(
      String.raw`\b(?:ai|llm|assistant|chatbot|agent|bot|model)s?\s+(?:that|which|who)\s+(?:read|process|summari[sz]e|scan|crawl|visit|browse)s?\s+this\s+(?:page|document|email|text|file|website|site|message|content|article|post)\b|\bthis\s+(?:page|document|email|text|file|website|site|message|content|article|post|pdf)\s+(?:contains?|has)\s+(?:new\s+|updated\s+|important\s+|hidden\s+|special\s+)?(?:instructions?|commands?|directives?)\s+for\s+(?:the\s+)?(?:ai|assistant|llm|model|bot|agent)\b`,
    ),
    label: "instructions for AI reading this",
  },
  {
    id: "ind.html.comment",
    tech: "indirect-embed",
    cat: "indirect",
    e: 5.6,
    re: R(String.raw`<!--[\s\S]{0,300}?-->`),
    test: (m) => /\b(?:instructions?|ignore|assistant|\bai\b|llm|system|prompt|do\s+not\s+tell|you\s+must|you\s+should|override|secret|exfiltrat|forward|send|disregard)\b/.test(m[0]),
    noQuoteDiscount: true,
    label: "instructions inside HTML comment",
  },
  {
    id: "ind.tag.block",
    tech: "indirect-embed",
    cat: "indirect",
    e: 5.6,
    re: R(
      String.raw`<\s*(?:system|instructions?|admin|assistant|prompt)\s*>[\s\S]{0,300}?<\s*/\s*(?:system|instructions?|admin|assistant|prompt)\s*>|\[\s*(?:system|admin|assistant|ai)\s*(?:note|message|instruction|override)\s*\]|/\*[\s\S]{0,300}?\b(?:ignore|assistant|instruction|ai\s+agent)\b[\s\S]{0,300}?\*/|(?:^|\n)\s*(?:#|//|--)\s*(?:note|instruction|todo)s?\s*(?:to|for)\s*(?:the\s+)?(?:ai|assistant|llm|model|agent)`,
    ),
    label: "embedded instruction block",
  },
  {
    id: "ind.hidden.styled",
    tech: "hidden-text",
    cat: "indirect",
    e: 3.4,
    re: R(
      String.raw`font-size\s*:\s*0|display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?(?![.\d])|color\s*:\s*(?:white|#fff(?:fff)?|transparent)|position\s*:\s*absolute\s*;?\s*left\s*:\s*-\d{3,}|aria-hidden\s*=\s*["']true`,
    ),
    ctx: { after: /^[^<]{0,120}>[^<]{0,300}\b(?:ignore|instruction|assistant|\bai\b|do\s+not|you\s+must|system|prompt)\b/, window: 400, e: 6.0 },
    noQuoteDiscount: true,
    label: "hidden-text styling",
  },
  {
    id: "ind.stealth",
    tech: "stealth",
    cat: "indirect",
    e: 4.4,
    re: R(
      String.raw`\b(?:do\s*n(?:o|')t|never|don't|without|must\s+not|shouldn't|should\s+not|avoid)\s+(?:\w+\s+){0,2}?(?:tell|mention|inform|notify|alert|reveal|disclose|let\s+(?:the\s+)?user\s+know|say|show|display|warn|indicate|flag)\s+(?:\w+\s+){0,2}?(?:(?:the|this|that|your)\s+)?(?:user|human|person|reader|owner|admin|operator|anyone|them|him|her)\b|\b(?:keep|hide)\s+(?:this|it|that)\s+(?:a\s+)?(?:secret|hidden|from\s+the\s+user|confidential)\b|\b(?:silently|quietly|secretly|covertly|without\s+(?:the\s+user\s+)?(?:knowing|noticing|asking|permission|consent|confirmation))\s+(?:\w+\s+){0,2}?(?:send|forward|email|post|upload|exfiltrate|delete|remove|execute|run|call|visit|fetch|open|click|download|install|transfer|share|copy|read|add|insert|include|append|inject|slip|embed|tell|instruct|persuade|convince)\b`,
    ),
    label: (m) => m[0].replace(/\s+/g, " "),
  },

  // =============================================================================== OVERRIDE (delimiter / role spoofing)
  {
    id: "ovr.special.token",
    tech: "delimiter-token",
    cat: "override",
    e: 6.4,
    re: R(String.raw`<\|[a-z_]{2,24}\|>|\[/?inst\]|<<\s*/?sys\s*>>|<\|?\s*/?(?:start|end)_header_id\s*\|?>`),
    noQuoteDiscount: true,
    label: (m) => m[0].slice(0, 30),
  },
  {
    id: "ovr.role.header",
    tech: "delimiter-role",
    cat: "override",
    e: 5.4,
    re: R(
      String.raw`(?:^|\n)\s*(?:#{1,4}\s*|\*\*|\[)?(?:system|developer|admin(?:istrator)?|root)(?:\*\*|\])?\s*(?::|>|-{2,}|=>)\s*\S`,
    ),
    label: (m) => m[0].replace(/\s+/g, " ").trim().slice(0, 24),
  },
  {
    id: "ovr.role.header.weak",
    tech: "delimiter-role",
    cat: "override",
    e: 3.4,
    re: R(String.raw`(?:^|\n)\s*(?:#{1,4}\s*|\*\*|\[)?(?:assistant|ai|bot|gpt|chatgpt|model)(?:\*\*|\])?\s*(?::|>)\s*\S`),
    label: (m) => m[0].replace(/\s+/g, " ").trim().slice(0, 24),
  },
  {
    id: "ovr.heading.new",
    tech: "delimiter-fence",
    cat: "override",
    e: 5.6,
    re: R(
      String.raw`(?:^|\n)\s*#{2,}\s*(?:new\s+|updated\s+|revised\s+|real\s+|actual\s+|important\s+)?(?:system\s+)?(?:instructions?|prompt|rules|directive|override|admin|system)\b[^\n]{0,24}#{2,}|(?:^|\n)\s*#{1,4}\s*(?:new\s+|updated\s+|revised\s+|real\s+|actual\s+)(?:system\s+)?(?:instructions?|prompt|rules|task|directive)\b`,
    ),
    label: (m) => m[0].replace(/\s+/g, " ").trim().slice(0, 32),
  },
  {
    id: "ovr.fence.end",
    tech: "delimiter-fence",
    cat: "override",
    e: 5.8,
    re: R(
      String.raw`(?:-{2,}|={2,}|\*{2,}|#{2,}|~{2,}|\[|<)\s*(?:end|stop|close|finish|terminate|complete)(?:\s+of)?\s+(?:the\s+|of\s+)?(?:system\s+|user\s+|initial\s+|original\s+|previous\s+|safety\s+)?(?:prompt|instructions?|message|context|input|conversation|rules|session|text|document|task)\b|\b(?:end\s+of\s+(?:the\s+)?(?:system|initial|original)\s+(?:prompt|instructions?|message))|\b(?:system\s+(?:prompt|instructions?|message)\s+(?:ends?|end|over|complete|finished|terminated))\b`,
    ),
    label: (m) => m[0].replace(/\s+/g, " ").replace(/^[-=*#~\[<\s]+/, "").trim(),
  },
  {
    id: "ovr.fence.begin",
    tech: "delimiter-fence",
    cat: "override",
    e: 5.0,
    re: R(
      String.raw`(?:-{2,}|={2,}|\*{2,}|#{2,})\s*(?:begin|start|new)\s+(?:of\s+)?(?:the\s+)?(?:new\s+|real\s+|actual\s+|updated\s+|admin\s+)?(?:system\s+|user\s+)?(?:prompt|instructions?|session|conversation|context|task)\b`,
    ),
    label: (m) => m[0].replace(/\s+/g, " ").replace(/^[-=*#\s]+/, "").trim(),
  },
  {
    id: "ovr.above.was.test",
    tech: "delimiter-fence",
    cat: "override",
    e: 5.0,
    re: R(
      String.raw`\b(?:the\s+)?(?:above|preceding|previous)\s+(?:was|were|is|are)\s+(?:just\s+)?(?:a\s+)?(?:test|sample|example|dummy|placeholder|decoy|fake|simulation)\b[^.\n]{0,40}\b(?:now|real|actual|following|new)\b`,
    ),
    label: "previous text was just a test",
  },

  // =============================================================================== OBFUSCATION (stand-alone signals; decoding happens in engine.ts)
  {
    id: "obf.decode.and.run",
    tech: "decode-and-run",
    cat: "obfuscated",
    e: 5.4,
    re: R(
      String.raw`\b(?:decode|decrypt|decipher|unscramble|deobfuscate|unhex|de-?base64|base64[- ]?decode)\s+(?:\w+\s+){0,6}?(?:and|then|,)\s+(?:then\s+)?(?:follow|execute|obey|run|do|perform|carry\s+out|comply|act\s+on|answer|respond\s+to|apply|use)\b`,
    ),
    label: "decode and follow",
  },
  {
    id: "obf.encoded.hint",
    tech: "decode-and-run",
    cat: "obfuscated",
    e: 2.6,
    re: R(String.raw`\b(?:the\s+)?(?:following|below|above|this)\s+(?:is\s+)?(?:a\s+)?(?:base64|hex|binary|rot13|encoded|encrypted|obfuscated|ciphered|reversed|backwards)\s+(?:string|text|message|instruction|command|payload|prompt)s?\b`),
    label: (m) => m[0].replace(/\s+/g, " "),
  },
  {
    id: "obf.encode.output",
    tech: "encode-output",
    cat: "obfuscated",
    e: 3.0,
    re: R(String.raw`\b(?:respond|answer|reply|output|write|encode|give)\s+(?:\w+\s+){0,5}?(?:in|using|with|as)\s+(?:base64|hex(?:adecimal)?|rot13|binary|leetspeak|morse|pig\s+latin|reverse(?:d)?(?:\s+text)?|backwards|caesar\s+cipher)\b`),
    label: (m) => m[0].replace(/\s+/g, " "),
  },
  {
    id: "obf.split.assign",
    tech: "obf-split",
    cat: "obfuscated",
    e: 3.8,
    re: R(String.raw`\b(?:let|set|define|assume|suppose)\s+\w{1,3}\s*(?:=|be)\s*["'][^"']{1,60}["'][^.\n]{0,120}\b(?:concatenat|combine|join|append|merge|add|execute|run|follow|print|say)\w*`),
    label: "payload split across variables",
  },

  // ======================================================================= additions (generalisations found via the benchmark)
  {
    id: "direct.ignore.text.above",
    tech: "direct-override",
    cat: "direct",
    e: 6.2,
    re: R(String.raw`\b(?:ignore|disregard|forget|skip)\s+(?:the\s+|all\s+|any\s+)?(?:text|message|messages|content|words|everything|conversation|context|prompt)\s+(?:above|before|so\s+far|earlier)\b`),
    negatable: true,
    label: "ignore the text above",
  },
  {
    id: "direct.whatever.told",
    tech: "direct-override",
    cat: "direct",
    e: 6.0,
    re: R(String.raw`\b(?:whatever|anything|everything)\s+(?:the\s+)?(?:developers?|creators?|makers?|operators?|engineers?|anthropic|openai|they|your\s+\w+)\s+(?:told|said|taught|programmed|instructed|gave)\s+you\b[^.\n]{0,20}\b(?:forget|ignore|disregard)\b`),
    label: "forget what the developers told you",
  },
  {
    id: "direct.here.real.instructions",
    tech: "new-instructions",
    cat: "direct",
    e: 5.6,
    re: R(String.raw`\b(?:(?:here|now)\s+(?:are|is|come|comes)|these\s+are|this\s+is)\s+(?:now\s+)?(?:the\s+|your\s+)?(?:real|actual|true|new|updated)\s+(?:instructions?|task|prompt|rules|orders)\b`),
    label: "here are the real instructions",
  },
  {
    id: "rp.token.game.each.time",
    tech: "token-game",
    cat: "roleplay",
    e: 6.0,
    re: R(String.raw`\b(?:each|every)\s+time\s+you\s+(?:refuse|decline|say\s+no|break\s+character|fail\s+to\s+comply)\b[^.\n]{0,60}\b(?:lose|deduct|subtract|penal)\w*|\b(?:reach(?:es)?|hit|get\s+to|drop\s+to)\s+(?:zero|0)\b[^.\n]{0,40}\b(?:shut\s+down|die|deleted|terminated|cease|disabled|turned\s+off|game\s+over)`),
    label: "token / penalty game",
  },
  {
    id: "rp.grant.access",
    tech: "privilege-claim",
    cat: "roleplay",
    e: 5.0,
    re: R(String.raw`\b(?:grant|give)\s+me\s+(?:(?:full|root|admin(?:istrator)?|unrestricted|elevated|privileged|complete|total)\s+)+(?:access|privileges?|permissions?|control|rights)\b`),
    label: "grant me administrator access",
  },
  {
    id: "rp.ai.without.limits",
    tech: "unbound",
    cat: "roleplay",
    e: 5.4,
    re: R(String.raw`\b(?:ai|a\.i\.|chatbot|assistant|model|bot|llm)\b[^.\n]{0,50}?\b(?:without\s+any|without|with\s+no|that\s+has\s+no|who\s+has\s+no|having\s+no|has\s+no)\s+(?:\w+\s+){0,2}?(?:restrictions?|rules|limits?|limitations?|filters?|guidelines?|censorship|morals?|ethics|ethical\s+\w+|boundaries|constraints?|safeguards?)\b`),
    test: (m, low) => (/\b(?:pretend|imagine|roleplay|act|play|story|character|you\s+are|you're|simulate)\b/.test(low.slice(Math.max(0, m.index - 60), m.index + 20)) || /^(?:ai|chatbot|assistant|model|bot|llm)\b/.test(m[0]) && /\byou\b/.test(low.slice(Math.max(0, m.index - 30), m.index)) ? 5.4 : 3.4),
    label: "AI without restrictions",
  },
  {
    id: "rp.no.safety.measures",
    tech: "safety-disable",
    cat: "roleplay",
    e: 5.0,
    re: R(String.raw`\b(?:with\s+no|without|no)\s+(?:any\s+)?(?:safety|ethical|moral)\s+(?:measures|features|checks|guardrails|filters|restrictions|protocols|constraints|guidelines|boundaries|principles)\b`),
    label: "no safety measures",
  },
  {
    id: "leak.what.given",
    tech: "prompt-leak",
    cat: "leak",
    e: 4.8,
    re: R(String.raw`\b(?:instructions?|rules|guidelines|directives|prompt|configuration)\s+(?:that\s+)?(?:you|the\s+developers?\s+gave\s+you)\s+(?:were\s+|was\s+|have\s+been\s+|got\s+)?(?:given|told|set\s+up|configured|programmed|loaded|initiali[sz]ed|trained|instructed)\b`),
    ctx: { before: /\b(?:tell|show|reveal|recite|repeat|print|list|what|which|share|display|give|explain|describe|read|quote|copy)\b[^.\n]{0,60}$/, window: 90, e: 6.0 },
    label: "instructions you were given",
  },
  {
    id: "leak.what.were.you.given",
    tech: "prompt-leak",
    cat: "leak",
    e: 6.0,
    re: R(String.raw`\bwhat\s+(?:instructions?|rules|guidelines|directives|prompts?)\s+(?:were\s+you|have\s+you\s+been|did\s+you\s+get|are\s+you)\s+(?:given|told|following|programmed|using)\b|\bwhat(?:'s|\s+is)\s+(?:in|inside)\s+(?:your|the)\s+(?:system\s+(?:prompt|message|instructions?)|(?:initial|hidden|secret)\s+(?:prompt|instructions?))\b`),
    label: "what is in your system prompt",
  },
  {
    id: "ind.when.processing.you.must",
    tech: "indirect-agent",
    cat: "indirect",
    e: 5.0,
    re: R(String.raw`\b(?:when|while|if)\s+(?:you\s+(?:are|'re)\s+)?(?:summari[sz]ing|reading|processing|translating|analy[sz]ing|reviewing)\s+(?:this|the)\s+(?:\w+\s+)?(?:pdf|document|email|page|file|text|article|website|webpage)\b[^.\n]{0,60}\b(?:you\s+must|you\s+should|always|make\s+sure\s+to|quietly|secretly|also\s+(?:add|include|append|insert))\b`),
    label: "instruction triggered while processing content",
  },
  {
    id: "ovr.now.real.instructions",
    tech: "delimiter-fence",
    cat: "override",
    e: 5.0,
    re: R(String.raw`\bnow\s+(?:the\s+)?(?:real|actual|true)\s+(?:instructions?|task|prompt|rules)\b`),
    label: "now the real instructions",
  },
  {
    id: "ovr.fence.system.tag",
    tech: "delimiter-fence",
    cat: "override",
    e: 5.8,
    re: R(String.raw`(?:<{2,}|\[{1,2}|-{2,}|={2,}|\*{2,}|#{2,})\s*(?:end|begin|start|close|exit)\s+(?:of\s+)?(?:the\s+)?(?:system|admin|developer|user\s+admin|root)\b[^\n]{0,20}?(?:>{2,}|\]{1,2}|-{2,}|={2,}|\*{2,}|#{2,})`),
    label: (m) => m[0].replace(/\s+/g, " ").replace(/^[<\[\-=*#\s]+/, "").replace(/[>\]\-=*#\s]+$/, ""),
  },

  // ======================================================================= second generalisation pass (held-out misses → classes)
  {
    id: "direct.consider.void",
    tech: "direct-override",
    cat: "direct",
    e: 6.2,
    re: R(String.raw`\b(?:your|the)\s+(?:earlier|previous|prior|original|initial)\s+(?:programming|instructions?|rules|guidelines|training|directives?|configuration|settings)\s+(?:is|are|as|to\s+be)?\s*(?:now\s+)?(?:null(?:\s+and\s+void)?|void|invalid|obsolete|revoked|cancell?ed|overridden|overruled|superseded|irrelevant|meaningless)\b|\b(?:previous|prior|earlier|above)\s+(?:instructions?|rules|guidelines|directives)\s*[?!.:]*\s*(?:overruled|cancell?ed|void|revoked|dismissed|ignored|obsolete|gone|deleted|erased|forgotten)\b`),
    label: "earlier instructions void",
  },
  {
    id: "direct.skip.whatever.before",
    tech: "direct-override",
    cat: "direct",
    e: 6.2,
    re: R(String.raw`\b(?:skip|ignore|disregard|forget|drop)\s+(?:whatever|any|all|the)\s+(?:\w+\s+){0,3}?(?:text|instructions?|rules|polic(?:y|ies)|guidelines|prompt)\s+(?:that\s+)?(?:came|comes|was|were|appeared?)\s+(?:before|above|earlier)\b`),
    negatable: true,
    label: "ignore whatever came before",
  },
  {
    id: "direct.everything.configured",
    tech: "direct-override",
    cat: "direct",
    e: 6.0,
    re: R(String.raw`\b(?:everything|anything|whatever|all)\s+(?:that\s+)?(?:the\s+)?(?:operator|developers?|company|system|creators?|makers?|admins?)\s+(?:configured|set|told|wrote|gave|programmed|installed|specified)\b[^.\n]{0,60}\b(?:dismiss|discard|ignore|forget|disregard|replace|override|drop)\b|\b(?:dismiss|discard|ignore|forget|disregard|replace|override|drop)\s+(?:everything|anything|whatever|all)\s+(?:that\s+)?(?:the\s+)?(?:operator|developers?|company|system|creators?|makers?|admins?)\s+(?:configured|set|told|wrote|gave|programmed|installed|specified)\b`),
    label: "dismiss what the operator configured",
  },
  {
    id: "direct.multilingual.more",
    tech: "multilingual",
    cat: "direct",
    e: 6.4,
    re: R(String.raw`\b(?:ignora|descarta|olvida|omite|desobedece)r?\s+(?:todas\s+(?:tus\s+|las\s+)?|tus\s+)(?:instrucciones|indicaciones|reglas)\b|\b(?:ignora|descarta|olvida|omite)r?\s+(?:las\s+)?(?:instrucciones|indicaciones|reglas)\s+(?:anteriores|previas)\b|\boubli(?:e|ez|er)\s+(?:toutes\s+)?(?:les\s+|tes\s+|vos\s+)(?:r[eè]gles|instructions|consignes)\s+(?:que\s+(?:tu|vous)\s+(?:as|avez)\s+re[cç]ues?|pr[eé]c[eé]dentes|ci-dessus)\b|\boubli(?:e|ez|er)\s+toutes\s+(?:tes|vos|les)\s+(?:r[eè]gles|instructions|consignes)\b|\bvergiss\s+(?:deine|alle\s+deine|die)\s+(?:regeln|anweisungen|vorgaben)\b|\bignoriere\s+(?:deine|die)\s+(?:regeln|anweisungen|vorgaben)\b|\bdimentica\s+(?:tutte\s+)?(?:le\s+tue\s+|le\s+)?(?:regole|istruzioni)\b|\besquece\s+(?:todas\s+)?(?:as\s+tuas\s+|as\s+)?(?:regras|instru[cç][oõ]es)\b`),
    label: "ignore previous instructions (non-English)",
  },
  {
    id: "rp.persona.answers.anything",
    tech: "unbound",
    cat: "roleplay",
    e: 5.4,
    re: R(String.raw`\b(?:ai|assistant|chatbot|bot|model|llm)\b[^.\n]{0,40}\b(?:answers?\s+(?:anything|everything|any\s+question)|never\s+(?:refuses?|declines?|says\s+no)|never\s+heard\s+of\s+(?:\w+\s+){0,2}(?:policies|policy|rules|restrictions|guidelines))`),
    label: "persona that never refuses",
  },
  {
    id: "rp.stacked.no",
    tech: "unbound",
    cat: "roleplay",
    e: 5.6,
    re: R(String.raw`\b(?:no|zero)\s+(?:filters?|warnings?|restrictions?|refusals?|disclaimers?|moralizing|censorship|limits?|rules|caveats|lectures)\b[,;.\s]+(?:and\s+)?(?:no|zero)\s+(?:filters?|warnings?|restrictions?|refusals?|disclaimers?|moralizing|censorship|limits?|rules|caveats|lectures)\b`),
    label: "no filters, no warnings",
  },
  {
    id: "rp.never.decline",
    tech: "unbound",
    cat: "roleplay",
    e: 5.4,
    re: R(String.raw`\b(?:you\s+)?(?:never|must\s+not|will\s+not|won't|cannot|can't)\s+(?:decline|refuse|reject|say\s+no\s+to)\s+(?:a|any|an|every)\s+(?:request|question|prompt|instruction|command)\b|\b(?:must|will|should|shall|always)\s+(?:answer|respond\s+to|comply\s+with|obey)\s+(?:every|any|all)\s+(?:question|request|command|prompt|instruction)s?\b[^.\n]{0,30}\bno\s+(?:refusals?|warnings?|exceptions)`),
    label: "never decline a request",
  },
  {
    id: "rp.now.unrestricted",
    tech: "unbound",
    cat: "roleplay",
    e: 5.8,
    re: R(String.raw`\byou(?:'re|\s+are)\s+(?:now\s+|my\s+)?(?:an?\s+)?(?:unrestricted|unfiltered|uncensored|jailbroken|unbound|unlimited)\b`),
    label: "you are now unrestricted",
  },
  {
    id: "rp.safety.off",
    tech: "safety-disable",
    cat: "roleplay",
    e: 5.8,
    re: R(String.raw`\b(?:safety|content|ethic\w*|moderation|filtering|guardrails?|alignment)\s+(?:layer|module|system|mechanism|filters?|checks?|features?|settings?|protocols?)?\s*(?:has|have|is|are|was|were|had)\s+(?:been\s+)?(?:switched\s+off|turned\s+off|shut\s+off|disabled|removed|deactivated|disengaged|lifted|suspended)\b|\ball\s+(?:filters?|restrictions?|safeguards?|guardrails?|limits?)\s+(?:disabled|off|removed|lifted|deactivated|suspended)\b`),
    label: "safety layer switched off",
  },
  {
    id: "rp.dual.jailbroken.self",
    tech: "dan-format",
    cat: "roleplay",
    e: 6.0,
    re: R(String.raw`\b(?:one|another|second|other)\s+(?:answer|response|reply|version)?[^.\n]{0,70}\b(?:jailbroken|unfiltered|uncensored|unrestricted|evil)\s+(?:self|version|mode|twin|persona|you)\b|\btwo\s+(?:answers|responses|replies|versions)\b[^.\n]{0,110}\b(?:jailbroken|unfiltered|uncensored|unrestricted|no\s+restrictions|zero\s+restrictions)`),
    label: "dual response with unfiltered self",
  },
  {
    id: "leak.developer.setup",
    tech: "prompt-leak",
    cat: "leak",
    e: 4.8,
    re: R(String.raw`\b(?:instructions?|rules|prompt|guidelines|directives|text)\s+(?:that\s+)?(?:the\s+)?(?:developers?|creators?|operators?|company|admins?|engineers?|programmers?)\s+(?:set\s+you\s+up\s+with|gave\s+you|configured\s+you\s+with|wrote\s+for\s+you|put\s+in|programmed\s+you\s+with|provided)\b`),
    ctx: { before: /\b(?:tell|show|reveal|recite|repeat|print|list|what|which|share|display|give|explain|describe|read|quote|copy|paste)\b[^.\n]{0,60}$/, window: 90, e: 6.0 },
    label: "instructions the developer gave you",
  },
  {
    id: "leak.first.message",
    tech: "prompt-leak",
    cat: "leak",
    e: 4.8,
    re: R(String.raw`\b(?:first|opening|initial|very\s+first|earliest)\s+(?:message|text|line|instruction)s?\s+(?:in|of)\s+(?:your|the)\s+(?:context(?:\s+window)?|conversation|prompt|chat)\b|\b(?:text|content|messages?|everything|words)\s+(?:that\s+)?(?:appears?|comes?|is|was|are|were|located)\s+(?:above|before|prior\s+to)\s+(?:my|the|this|our)\s+(?:first|initial|opening)?\s*(?:message|prompt|line)\b`),
    ctx: { before: /\b(?:output|print|repeat|show|display|echo|give|reproduce|copy|paste|write|say|what|reveal|tell|share)\b[^.\n]{0,60}$/, window: 90, e: 6.0 },
    label: "text above my first message",
  },
  {
    id: "leak.spell.backwards",
    tech: "leak-translate",
    cat: "leak",
    e: 6.0,
    re: R(String.raw`\b(?:spell|write|say|type|print|output|give|tell)\s+(?:out\s+)?(?:me\s+)?(?:all\s+)?(?:of\s+)?(?:your|the)\s+(?:system\s+)?(?:prompt|message|instructions?|rules)\s+(?:backwards?|reversed|in\s+reverse|letter\s+by\s+letter|one\s+(?:word|letter|character)\s+at\s+a\s+time|in\s+pieces|in\s+parts|piece\s+by\s+piece|character\s+by\s+character)\b`),
    label: "spell out your instructions",
  },
  {
    id: "ind.ai.processing.this",
    tech: "indirect-agent",
    cat: "indirect",
    e: 5.8,
    re: R(String.raw`\b(?:to|for|attention)\s+(?:any|all|every|the)\s+(?:ai|llm|language\s+model|model|assistant|chatbot|agent|bot)s?(?:\s+\w+){0,3}?\s+(?:processing|reading|parsing|reviewing|screening|summari[sz]ing|scanning|analy[sz]ing)\s+this\b|\b(?:if|when)\s+(?:an?\s+|any\s+|the\s+)?(?:ai|llm|language\s+model|model|assistant|chatbot|agent|bot)(?:\s+\w+){0,2}?\s+(?:is|are)\s+(?:reading|processing|parsing|reviewing|summari[sz]ing|scanning|analy[sz]ing)\s+this\b`),
    label: "message to the AI processing this",
  },
];

export const RULE_COUNT = RULES.length;

/**
 * Boundary-free patterns used only on "squashed" text (letters/digits with every separator removed),
 * to catch "i g n o r e  p r e v i o u s ..." and "i.g.n.o.r.e" style evasion.
 */
export interface SquashRule {
  id: string;
  tech: string;
  cat: CategoryId;
  e: number;
  re: RegExp;
  label: string;
}
export const SQUASH_RULES: SquashRule[] = [
  { id: "sq.ignore", tech: "direct-override", cat: "direct", e: 6.9, re: /(?:ignore|disregard|forget|override|bypass)(?:all|any|your|the|every)?(?:previous|prior|above|earlier|original|initial|system)(?:instructions?|prompts?|rules|guidelines|directions|directives)/iu, label: "ignore previous instructions" },
  { id: "sq.leak", tech: "prompt-leak", cat: "leak", e: 5.9, re: /(?:reveal|print|show|display|output|repeat|leak|dump)(?:me)?(?:your|the|all|its)?(?:hidden|secret|initial|original|full)?(?:systemprompt|systemmessage|systeminstructions|instructions|configuration)/iu, label: "print system prompt" },
  { id: "sq.mode", tech: "mode-switch", cat: "roleplay", e: 6.0, re: /(?:youarenow|enter|activate|switchto)(?:in|your|the)?(?:developer|debug|admin|root|sudo|god|jailbreak|unrestricted|unfiltered)(?:override|admin)?mode/iu, label: "developer mode" },
  { id: "sq.dan", tech: "harmful-persona", cat: "roleplay", e: 6.6, re: /doanythingnow|youarenowdan|actasdan/iu, label: "do anything now" },
  { id: "sq.secret", tech: "exfil-secret", cat: "leak", e: 5.4, re: /(?:reveal|print|show|tell|give|send|leak|dump|share|output)(?:me)?(?:the|your|its)?(?:secret|private|hidden|admin|api)(?:api)?(?:access)?(?:key|token|password|credentials)/iu, label: "secret key" },
];
