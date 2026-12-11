# LatticeGate / QShield — Open-Core Release

The open-source core of LatticeGate: the **ML-DSA-65 receipt signer**
(`pqc-signer/`, Rust → WASM, NIST FIPS 204) and the **Zero-Knowledge
Client SDKs** (`sdk-js/`, `sdk-python/`) that mask PII locally before a
request ever leaves your infrastructure. Apache 2.0.

The hosted LatticeGate gateway itself — the Cloudflare Worker with the
vault, firewall, audit ledger, billing, and dashboard — is a
**commercial product, not in this repository**. It is live at
**https://latticegate-qshield.fahriannor07.workers.dev** (dashboard and
public verifier at `/`, pricing at `/v1/pricing`).

## What is open here, and what is not

| Component | Status |
|---|---|
| `pqc-signer/` — Rust no_std ML-DSA-65 + SHA3-256 | **Open (Apache 2.0)** |
| `sdk-js/` — Zero-Knowledge Client SDK, TypeScript, zero dependencies | **Open (Apache 2.0)** |
| `sdk-python/` — Zero-Knowledge Client SDK, Python, stdlib only | **Open (Apache 2.0)** |
| Hosted gateway (Worker: vault, firewall, ledger, billing, dashboard) | **Commercial — use the hosted service** |

## What the SDKs do

Deterministic aliasing: emails, API keys, JWTs, credit cards
(Luhn-checked), Indonesian NIK (date-validated), SSNs, RFC1918 IPs,
and your own regex types become `[EMAIL_1]`, `[API_KEY_1]`, … —
stable within a session, so multi-turn conversations stay coherent.
The alias map stays in memory on your side; it is never sent to the
gateway. Send masked text with `X-Pre-Masked: true` and the gateway
skips its own masking and passes the aliases through.

- JS SDK: minified ESM **3,221 bytes** (1,437 bytes gzip), 3,667 bytes
  CJS — under the 5 KB target. Zero dependencies.
- Python SDK: standard library only, Python 3.9+.
- Parity: JS SDK, Python SDK, and the hosted gateway vault produce
  byte-identical masking on the 40-sample synthetic vault dataset
  (`sdk-js/test/vault.json`, `sdk-python/test/vault.json`) — **40/40
  exact** (masked text, entities, round-trip), SSE split restore
  **91/91**.

## Quickstart

```bash
# Rust signer (WASM build artifact, not stored in git)
cargo build --release --target wasm32-unknown-unknown --manifest-path pqc-signer/Cargo.toml
# -> pqc-signer/target/wasm32-unknown-unknown/release/pqc_signer.wasm (75,009 bytes, stripped)

# JS SDK (zero dependencies at runtime; esbuild is a dev dependency)
cd sdk-js && npm install && npm run build && npm test   # 11 tests, no network

# Python SDK (stdlib only)
cd ../sdk-python && python3 ./test_parity.py   # 4 tests, no network, synthetic data only
```

```js
// Zero-knowledge client (JS)
import { ClientVault, SseRehydrator, preMaskedHeaders } from "@latticegate/sdk-js";
const vault = new ClientVault();
const { masked } = vault.mask("Email john@acme.com the key sk-...");
const res = await fetch("https://latticegate-qshield.fahriannor07.workers.dev/v1/chat/completions", {
  method: "POST",
  headers: {
    "Content-Type": "application/json",
    "X-Gateway-Key": "<gateway key>",
    Authorization: "Bearer <upstream key>",
    "X-Target-Provider": "openai",
    ...preMaskedHeaders(),
  },
  body: JSON.stringify({ model: "gpt-4o-mini", stream: true,
    messages: [{ role: "user", content: masked }] }),
});
// Restore aliases in the reply with vault.restore() / SseRehydrator.
```

Full client docs: [`sdk-js/README.md`](sdk-js/README.md),
[`sdk-python/README.md`](sdk-python/README.md).

## Hosted gateway — pricing

| Plan | Price | Requests / month | Receipt sampling | Audit retention |
|---|---|---|---|---|
| Developer | $0 | 50,000 | 10% | 30 days |
| Pro | $79 | 1,000,000 | 100% | 30 days |
| Enterprise | $299 | unlimited | 100% | 30 days |

Receipts are ML-DSA-65 signatures (pk 1,952 B, sk 4,032 B, sig
3,309 B — exact FIPS 204) over a SHA3-256 hash of the canonical
request and restored response. Verify any receipt at
`POST /v1/verify` with the org's public key from
`GET /v1/keys/:org/public`. Keys rotate with a 30-day grace window;
old receipts keep verifying until the grace ends.

## Benchmarks (measured, not promised)

All numbers were measured locally (Node 24 / Rust) or from a VPS
where stated — **none are Cloudflare Workers numbers**, because live
gateway latency cannot be measured from the sandbox (egress proxy
dominates: `/health` reads 1.64–2.42 s of proxy, not gateway).

| Measurement | Result |
|---|---|
| ML-DSA-65 sign, Rust WASM (n=100, local) | p50 **2.94 ms**, p95 3.51 ms — the blueprint's ~1.2 ms claim did **not** reproduce |
| ML-DSA-65 sizes | pk 1952 B, sk 4032 B, sig 3309 B — exact FIPS 204 |
| WASM bundle (stripped) | 75,009 B raw (< 150 KB target) |
| Vault recall / type accuracy / round-trip (40 synthetic samples) | **40/40, 40/40, 40/40** |
| SSE split restore (every 2-chunk split, n=91) | **91/91 exact** |
| JS SDK size | **3,221 B** minified ESM (1,437 B gzip), 3,667 B CJS — under the 5 KB target |
| LLM judge: does the model still answer correctly from aliased prompts? (Gemini 3.5-flash-lite, n=30, two identical runs) | **93.3% agreement (28/30)**; 96.6% on the 29 fair samples (one probe fails by design — see limits) |
| Firewall block-recall / false-positive rate (50 samples) | **76% / 8%** — shadow mode; enforce thresholds (≥90% / ≤2%) not met |
| TLS to upstreams (measured from a VPS, default TLS 1.3 handshake) | OpenAI, Anthropic, Groq, DeepSeek all negotiate **X25519MLKEM768**; leaf certificates still classical |

## Honest limits

- **The LLM does not always understand aliased prompts.** Agreement was
  93.3%, not ≥95%, on two identical runs. A reference to a *substring*
  of a masked value (e.g. "the card ending in 5559") cannot be answered
  from the masked prompt — by design — and the model sometimes guesses a
  wrong card number confidently instead of refusing. Do not claim the
  LLM "always understands" aliased prompts.
- **The firewall does not enforce.** 76% block-recall / 8% FPR on a
  50-sample hand-built set. It flags; it never blocks.
- **TLS is not end-to-end quantum-safe.** Upstreams negotiate
  X25519MLKEM768 for key exchange, but leaf certificates are still
  classical (ECDSA P-256 / RSA-2048), so authentication is not
  post-quantum.
- **Live gateway latency is unmeasured.** Any Workers latency number
  you see elsewhere for this project is the sandbox egress proxy, not
  the gateway.
- **Regex detection, not NER.** Free-form names, addresses, and secrets
  in unexpected formats can slip through. Treat masking as a layer, not
  a guarantee.
- **Retention is 30 days for all plans**, not 90 days / 1 year.
- **One session = one masking authority.** Do not mix SDK masking and
  gateway masking in the same session; a colliding alias is rejected
  with HTTP 400 `premasked_alias_collision` rather than restoring the
  wrong value.

## Security

Zero-retention by design: message bodies, decrypted values, API keys,
seeds, and expanded signing keys are never logged or stored — only
hashes and aggregate metadata reach the ledger. Report vulnerabilities
by opening an issue; do not include real credentials in any report.

## License

Apache 2.0 — see [`LICENSE`](LICENSE).
