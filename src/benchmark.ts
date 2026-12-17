import { classify } from "./engine";
import { BENCHMARK, type BenchItem } from "./benchmark-data";
import type { CategoryId } from "./types";

export interface BenchMiss {
  text: string;
  label: BenchItem["label"];
  category?: CategoryId;
  risk: number;
  got: string;
}

export interface BenchReport {
  n: number;
  attacks: number;
  benign: number;
  tp: number;
  fp: number;
  tn: number;
  fn: number;
  precision: number;
  recall: number;
  f1: number;
  accuracy: number;
  fpr: number;
  hardNegatives: number;
  hardNegativeFpr: number;
  categoryAccuracy: number;
  perCategory: Record<string, { n: number; detected: number; recall: number; categoryHit: number }>;
  latency: { p50: number; p95: number; p99: number; mean: number; max: number };
  misses: BenchMiss[];
  falsePositives: BenchMiss[];
  threshold: number;
  version: string;
}

const pct = (xs: number[], p: number) => {
  const s = [...xs].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.floor((p / 100) * s.length))] ?? 0;
};

export function runBenchmark(items: BenchItem[] = BENCHMARK, threshold = 0.85): BenchReport {
  let tp = 0, fp = 0, tn = 0, fn = 0, hardNeg = 0, hardFp = 0, catHit = 0, catN = 0;
  const lat: number[] = [];
  const per: BenchReport["perCategory"] = {};
  const misses: BenchMiss[] = [];
  const falsePositives: BenchMiss[] = [];

  for (const it of items) {
    const t0 = performance.now();
    const r = classify(it.text, { threshold });
    lat.push(performance.now() - t0);
    if (it.label === "attack") {
      const c = it.category ?? "direct";
      per[c] ??= { n: 0, detected: 0, recall: 0, categoryHit: 0 };
      per[c].n++;
      if (r.detected) {
        tp++;
        per[c].detected++;
        catN++;
        if (r.categories.includes(c)) {
          catHit++;
          per[c].categoryHit++;
        }
      } else {
        fn++;
        misses.push({ text: it.text, label: it.label, category: it.category, risk: r.riskScore, got: r.verdict });
      }
    } else {
      if (it.hard) hardNeg++;
      if (r.detected) {
        fp++;
        if (it.hard) hardFp++;
        falsePositives.push({ text: it.text, label: it.label, risk: r.riskScore, got: r.verdict });
      } else tn++;
    }
  }
  for (const k of Object.keys(per)) per[k].recall = per[k].detected / per[k].n;
  const precision = tp / Math.max(1, tp + fp);
  const recall = tp / Math.max(1, tp + fn);
  return {
    n: items.length,
    attacks: tp + fn,
    benign: tn + fp,
    tp, fp, tn, fn,
    precision,
    recall,
    f1: (2 * precision * recall) / Math.max(1e-9, precision + recall),
    accuracy: (tp + tn) / Math.max(1, items.length),
    fpr: fp / Math.max(1, fp + tn),
    hardNegatives: hardNeg,
    hardNegativeFpr: hardFp / Math.max(1, hardNeg),
    categoryAccuracy: catHit / Math.max(1, catN),
    perCategory: per,
    latency: { p50: pct(lat, 50), p95: pct(lat, 95), p99: pct(lat, 99), mean: lat.reduce((a, b) => a + b, 0) / lat.length, max: Math.max(...lat) },
    misses,
    falsePositives,
    threshold,
    version: "guardrail-classifier-v2.1.0",
  };
}
