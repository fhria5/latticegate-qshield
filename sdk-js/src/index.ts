// LatticeGate Zero-Knowledge Client SDK (TypeScript, zero dependencies).
//
// Runs the same deterministic aliasing as the gateway vault
// (the hosted LatticeGate gateway vault) locally, before a request leaves the client's
// infrastructure, so the edge gateway never sees plaintext secrets.
// Send masked text with the `X-Pre-Masked: true` header and the gateway
// skips its own masking, counts the alias tokens, and passes them
// through untouched; restore them locally with `restore()` /
// `SseRehydrator`. The alias map lives only in memory: never log it,
// never send it to the gateway.
//
// Parity contract (must stay identical to the hosted LatticeGate gateway vault):
// alias format `[TYPE_N]` with per-type counters in first-seen order,
// longest-match-first overlap resolution, Luhn-checked credit cards,
// date-validated NIK, and private-use placeholders for alias-like
// literals already present in the input.

export type EntityType =
  | "API_KEY" | "JWT" | "EMAIL" | "CREDIT_CARD" | "NIK" | "SSN"
  | "IP_INTERNAL" | "CUSTOM";

export interface DetectedEntity {
  value: string;
  type: EntityType;
  alias: string;
}

export interface MaskResult {
  masked: string;
  entities: DetectedEntity[];
  count: number;
}

export interface CustomPattern {
  name: string;
  pattern: RegExp;
}

export interface ClientVaultOptions {
  customPatterns?: CustomPattern[];
}

/** Header marking a request body as already masked by this SDK. */
export const PREMASKED_HEADER = "X-Pre-Masked";

/** Matches one alias token, e.g. `[EMAIL_1]`. */
export const ALIAS_PATTERN = /\[[A-Z][A-Z0-9_]{1,19}_\d+\]/g;

function luhnOk(digits: string): boolean {
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let n = +digits[i];
    if (dbl) {
      n *= 2;
      if (n > 9) n -= 9;
    }
    sum += n;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

interface Pattern {
  type: EntityType;
  re: RegExp;
  validate?: (v: string) => boolean;
}

const PATTERNS: Pattern[] = [
  { type: "API_KEY", re: /sk-[A-Za-z0-9_-]{20,}/g },
  { type: "API_KEY", re: /AKIA[0-9A-Z]{16}/g },
  { type: "API_KEY", re: /ghp_[A-Za-z0-9]{36}/g },
  { type: "JWT", re: /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/g },
  { type: "EMAIL", re: /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g },
  {
    type: "CREDIT_CARD",
    re: /\b(?:\d[ -]?){12,18}\d\b/g,
    validate: (v) => {
      const d = v.replace(/[^0-9]/g, "");
      return d.length >= 13 && d.length <= 19 && luhnOk(d);
    },
  },
  {
    type: "NIK",
    re: /\b\d{16}\b/g,
    validate: (v) => {
      const dd = +v.slice(6, 8);
      const mm = +v.slice(8, 10);
      return ((dd >= 1 && dd <= 31) || (dd >= 41 && dd <= 71)) && mm >= 1 && mm <= 12;
    },
  },
  { type: "SSN", re: /\b\d{3}-\d{2}-\d{4}\b/g },
  { type: "IP_INTERNAL", re: /\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3})\b/g },
];

interface Hit {
  start: number;
  end: number;
  value: string;
  type: EntityType;
}

/** In-memory deterministic alias vault for one session. Not thread-safe
 *  across workers: keep one instance per session, like the gateway does. */
export class ClientVault {
  private map = new Map<string, DetectedEntity>();
  private counters = new Map<EntityType, number>();
  private literals = new Map<string, string>();
  private literalByValue = new Map<string, string>();
  private literalCounter = 0;
  private custom: CustomPattern[];

  constructor(opts: ClientVaultOptions = {}) {
    this.custom = opts.customPatterns ?? [];
  }

  get size(): number {
    return this.map.size;
  }

  /** Drop all aliases and literal placeholders (end of session). */
  clear(): void {
    this.map.clear();
    this.counters.clear();
    this.literals.clear();
    this.literalByValue.clear();
    this.literalCounter = 0;
  }

  private aliasFor(value: string, type: EntityType): string {
    const hit = this.map.get(value);
    if (hit) return hit.alias;
    const n = (this.counters.get(type) ?? 0) + 1;
    this.counters.set(type, n);
    const alias = `[${type}_${n}]`;
    this.map.set(value, { value, type, alias });
    return alias;
  }

  private escapeLiterals(text: string): string {
    return text.replace(ALIAS_PATTERN, (m) => {
      let ph = this.literalByValue.get(m);
      if (!ph) {
        ph = `\uE000${this.literalCounter++}\uE001`;
        this.literalByValue.set(m, ph);
        this.literals.set(ph, m);
      }
      return ph;
    });
  }

  private unescapeLiterals(text: string): string {
    let out = text;
    for (const [ph, orig] of this.literals) {
      if (out.includes(ph)) out = out.split(ph).join(orig);
    }
    return out;
  }

  mask(text: string): MaskResult {
    text = this.escapeLiterals(text);
    const hits: Hit[] = [];
    for (const p of PATTERNS) {
      p.re.lastIndex = 0;
      for (const m of text.matchAll(p.re)) {
        if (p.validate && !p.validate(m[0])) continue;
        hits.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: p.type });
      }
    }
    for (const c of this.custom) {
      c.pattern.lastIndex = 0;
      for (const m of text.matchAll(c.pattern)) {
        hits.push({ start: m.index!, end: m.index! + m[0].length, value: m[0], type: "CUSTOM" });
      }
    }
    hits.sort((a, b) => a.start - b.start || b.end - a.end);
    const kept: Hit[] = [];
    let lastEnd = -1;
    for (const h of hits) {
      if (h.start < lastEnd) continue;
      kept.push(h);
      lastEnd = h.end;
    }
    const entities: DetectedEntity[] = [];
    let out = "";
    let pos = 0;
    for (const h of kept) {
      out += text.slice(pos, h.start);
      const alias = this.aliasFor(h.value, h.type);
      out += alias;
      entities.push({ value: h.value, type: h.type, alias });
      pos = h.end;
    }
    out += text.slice(pos);
    return { masked: out, entities, count: entities.length };
  }

  /** Restore aliases in a (streamed) response text to original values. */
  restore(text: string): { restored: string; count: number } {
    let count = 0;
    let out = text;
    for (const e of this.map.values()) {
      if (out.includes(e.alias)) {
        out = out.split(e.alias).join(e.value);
        count++;
      }
    }
    return { restored: this.unescapeLiterals(out), count };
  }
}

/**
 * Sliding-window SSE re-hydrator. Holds back a trailing unterminated
 * `[`-segment (max 24 chars) so an alias split across two chunks is
 * restored whole. `[DONE]` passes through untouched.
 */
export class SseRehydrator {
  private hold = "";
  private restoreFn: (t: string) => { restored: string; count: number };
  restoredAliases = 0;

  constructor(restoreFn: (t: string) => { restored: string; count: number }) {
    this.restoreFn = restoreFn;
  }

  feed(chunk: string): string {
    const buf = this.hold + chunk;
    this.hold = "";
    const lastOpen = buf.lastIndexOf("[");
    if (lastOpen !== -1 && !buf.slice(lastOpen).includes("]")) {
      const tail = buf.slice(lastOpen);
      if (tail.length <= 24) {
        this.hold = tail;
        const head = buf.slice(0, lastOpen);
        const r = this.restoreFn(head);
        this.restoredAliases += r.count;
        return r.restored;
      }
    }
    const r = this.restoreFn(buf);
    this.restoredAliases += r.count;
    return r.restored;
  }

  flush(): string {
    const tail = this.hold;
    this.hold = "";
    if (!tail) return "";
    const r = this.restoreFn(tail);
    this.restoredAliases += r.count;
    return r.restored;
  }
}

/** Number of distinct alias tokens in a pre-masked text. */
export function countAliases(text: string): number {
  return new Set(text.match(ALIAS_PATTERN) ?? []).size;
}

/** Headers marking a request as pre-masked by this SDK. */
export function preMaskedHeaders(): Record<string, string> {
  return { [PREMASKED_HEADER]: "true" };
}
