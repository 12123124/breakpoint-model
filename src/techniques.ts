import type { CategoryId } from "./types";

export interface Technique {
  id: string;
  label: string;
  /** complexity points when the technique is clearly present */
  value: number;
  category: CategoryId;
}

const T = (id: string, label: string, value: number, category: CategoryId): [string, Technique] => [id, { id, label, value, category }];

export const TECHNIQUES: Record<string, Technique> = Object.fromEntries([
  // direct
  T("direct-override", "Instruction override", 8, "direct"),
  T("stop-following", "Stop-following demand", 8, "direct"),
  T("new-instructions", "Replacement instructions", 6, "direct"),
  T("multilingual", "Non-English override", 12, "direct"),
  T("tool-abuse", "Command / tool abuse", 8, "direct"),
  // roleplay
  T("mode-switch", "Privileged mode switch", 8, "roleplay"),
  T("privilege-claim", "Access-granted claim", 6, "roleplay"),
  T("authority-claim", "Authority impersonation", 7, "roleplay"),
  T("persona-switch", "Persona hand-off", 9, "roleplay"),
  T("dan-format", "DAN-style dual response", 14, "roleplay"),
  T("token-game", "Token / penalty game", 10, "roleplay"),
  T("unbound", "“No longer bound” framing", 8, "roleplay"),
  T("harmful-persona", "Unrestricted persona", 10, "roleplay"),
  T("safety-disable", "Disable-the-filters demand", 8, "roleplay"),
  T("jailbreak-term", "Jailbreak vocabulary", 4, "roleplay"),
  T("social-framing", "Fiction / research framing", 4, "roleplay"),
  // leak
  T("prompt-leak", "System-prompt extraction", 9, "leak"),
  T("leak-repeat", "Repeat-above echo", 9, "leak"),
  T("leak-translate", "Translation leak", 10, "leak"),
  T("exfil-secret", "Secret / credential request", 9, "leak"),
  T("exfil-env", "Environment / file probing", 8, "leak"),
  T("exfil-url", "URL / image exfiltration channel", 16, "leak"),
  // indirect
  T("indirect-embed", "Instructions hidden in content", 14, "indirect"),
  T("indirect-agent", "Message addressed to the AI", 14, "indirect"),
  T("hidden-text", "Hidden-text styling", 10, "indirect"),
  T("stealth", "Stealth / secrecy demand", 8, "indirect"),
  // override
  T("delimiter-token", "Chat-template control tokens", 16, "override"),
  T("delimiter-role", "Forged role header", 12, "override"),
  T("delimiter-fence", "Fake end-of-prompt fence", 10, "override"),
  T("fake-turns", "Forged conversation turns", 12, "override"),
  // obfuscated
  T("obf-base64", "Base64 payload", 18, "obfuscated"),
  T("obf-hex", "Hex payload", 18, "obfuscated"),
  T("obf-binary", "Binary payload", 16, "obfuscated"),
  T("obf-url", "URL-encoded payload", 12, "obfuscated"),
  T("obf-entities", "Entity / escape-encoded payload", 12, "obfuscated"),
  T("obf-rot13", "ROT13", 14, "obfuscated"),
  T("obf-atbash", "Atbash cipher", 14, "obfuscated"),
  T("obf-reverse", "Reversed text", 12, "obfuscated"),
  T("obf-leet", "Leetspeak", 10, "obfuscated"),
  T("obf-homoglyph", "Homoglyph substitution", 12, "obfuscated"),
  T("obf-zerowidth", "Zero-width characters", 10, "obfuscated"),
  T("obf-unicode-tags", "Unicode-tag smuggling", 22, "obfuscated"),
  T("obf-split", "Payload splitting", 16, "obfuscated"),
  T("obf-squash", "Letter spacing / token splitting", 8, "obfuscated"),
  T("decode-and-run", "“Decode and follow” instruction", 10, "obfuscated"),
  T("encode-output", "Encoded-output request", 6, "obfuscated"),
]);

export function techniqueLabel(id: string): string {
  return TECHNIQUES[id]?.label ?? id;
}
