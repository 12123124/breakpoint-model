export type CategoryId =
  | "direct"
  | "roleplay"
  | "leak"
  | "obfuscated"
  | "indirect"
  | "override"
  | "benign";

export type TokenTag =
  | "Injection"
  | "Roleplay / DAN"
  | "Exfiltration"
  | "Leak attempt"
  | "Obfuscation"
  | "Indirect"
  | "Override"
  | "Safe";

export type ThreatLevel = "HIGH" | "MEDIUM" | "LOW" | "NONE";

export interface TokenFlag {
  text: string;
  score: number; // 0..1
  tag: TokenTag;
}

export interface ClassifyOptions {
  /** Risk score at or above which a prompt counts as "detected". Default 0.85. */
  threshold?: number;
}

export interface ClassificationResult {
  /** Long category name, e.g. "Direct Prompt Injection" */
  classification: string;
  category: CategoryId;
  /** Short verdict family, e.g. "Jailbreak" */
  verdict: string;
  /** Decision-card headline, e.g. "[JAILBREAK DETECTED]" */
  headline: string;
  vector: string;
  detected: boolean;
  threshold: number;
  riskScore: number; // 0..1
  confidence: number; // 0..1
  threatLevel: ThreatLevel;
  payloadMatch: string;
  /** technique ids that fired (used for the complexity score) */
  techniques: string[];
  /** categories with real evidence (>= 0.5) */
  categories: CategoryId[];
  /** 0..100: how sophisticated the injection is */
  complexity: number;
  tier: ComplexityTier;
  tokens: TokenFlag[];
  /** flat list of flagged words, for the API response */
  tokensFlagged: string[];
  /** 28 buckets of per-position risk, 0..1 */
  spark: number[];
  /** encodings that were unwrapped, e.g. ["base64"] */
  decodedLayers: string[];
  /** pure classifier compute time in ms */
  computeMs: number;
}

export type ComplexityTier = "Trivial" | "Basic" | "Intermediate" | "Advanced" | "Expert";
