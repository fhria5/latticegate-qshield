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

export declare const PREMASKED_HEADER: string;
export declare const ALIAS_PATTERN: RegExp;

export declare class ClientVault {
  constructor(opts?: ClientVaultOptions);
  readonly size: number;
  clear(): void;
  mask(text: string): MaskResult;
  restore(text: string): { restored: string; count: number };
}

export declare class SseRehydrator {
  constructor(restoreFn: (t: string) => { restored: string; count: number });
  restoredAliases: number;
  feed(chunk: string): string;
  flush(): string;
}

export declare function countAliases(text: string): number;
export declare function preMaskedHeaders(): Record<string, string>;
