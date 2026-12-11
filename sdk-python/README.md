# LatticeGate Zero-Knowledge Client SDK — Python

Deterministic PII aliasing that runs **locally**, before a request leaves
your infrastructure — so the LatticeGate edge gateway never sees
plaintext secrets. Standard library only, no dependencies. Python 3.9+.

Parity: the masking algorithm is byte-for-byte the same as the hosted
LatticeGate gateway vault and the JavaScript SDK
(`sdk-js/src/index.ts`) — same patterns, same `[TYPE_N]` alias format
with per-type counters in first-seen order, same Luhn-checked credit
cards, same date-validated NIK, same literal-alias escaping, and the
same sliding-window SSE re-hydrator. Verified by
`python3 ./test_parity.py` (40-sample synthetic vault dataset in
`test/vault.json`).

## Install

```bash
pip install latticegate-sdk   # not published yet
```

Or vendor `src/latticegate/__init__.py` directly (single file, stdlib only).

## Usage

```python
import json, urllib.request
from latticegate import ClientVault, SseRehydrator, pre_masked_headers

vault = ClientVault(
    # Optional: your own entity types, e.g. employee IDs.
    custom_patterns=[CustomPattern("EMP", re.compile(r"EMP-\d{5}"))]
)

# 1. Mask locally. The alias map stays in memory — never log it,
#    never send it to the gateway.
result = vault.mask("Email the report to john@acme.com, key sk-abc... (redacted in docs)")
masked = result.masked  # "Email the report to [EMAIL_1], key [API_KEY_1]"

# 2. Send the masked text to the gateway with the pre-masked header.
#    The gateway skips its own masking, counts the alias tokens, and
#    passes them through untouched.
req = urllib.request.Request(
    "https://<your-gateway>/v1/chat/completions",
    data=json.dumps({
        "model": "gpt-4o-mini",
        "stream": True,
        "messages": [{"role": "user", "content": masked}],
    }).encode(),
    headers={
        "Content-Type": "application/json",
        "X-Gateway-Key": "<gateway key>",
        "Authorization": "Bearer <upstream key>",
        "X-Target-Provider": "openai",
        **pre_masked_headers(),  # {"X-Pre-Masked": "true"}
    },
)
resp = urllib.request.urlopen(req)

# 3a. Non-streaming: restore aliases in the reply.
# data = json.loads(resp.read())
# reply = vault.restore(data["choices"][0]["message"]["content"])[0]

# 3b. Streaming: restore split-safe across SSE chunks.
rehydrator = SseRehydrator(vault.restore)
for chunk in resp:
    text = rehydrator.feed(chunk.decode())
    # ... parse `data:` lines, use restored delta.content ...
tail = rehydrator.flush()
```

One `ClientVault` per session: aliases are stable within a session
(the same value always maps to the same alias), and `clear()` ends the
session. Create a new instance for a new session — aliases from one
session must never leak into another.

## Detected entities

| Type | Pattern |
|---|---|
| `API_KEY` | `sk-…` (20+ chars), `AKIA…`, `ghp_…` |
| `JWT` | `eyJ….eyJ….…` |
| `EMAIL` | standard email addresses |
| `CREDIT_CARD` | 13–19 digits (spaces/dashes allowed), Luhn-checked |
| `NIK` | Indonesian 16-digit ID, date-validated (DD 01–31 / 41–71, MM 01–12) |
| `SSN` | US `123-45-6789` |
| `IP_INTERNAL` | RFC1918 IPv4 (`10/8`, `172.16/12`, `192.168/16`) |
| `CUSTOM` | your `custom_patterns` (compiled regex) |

## Known limits (honest)

- Regex-based detection, not NER: it cannot catch free-form names,
  addresses, or secrets in unexpected formats. False negatives are
  possible; treat the SDK as a layer, not a guarantee.
- A reference to a *substring* of a masked value cannot be answered
  from the masked prompt (e.g. asking for "the card ending in 5559"
  when the full card is aliased). By design — see the benchmark notes.
- Alias-like literals already in the input (`[EMAIL_1]`) are escaped
  to private-use placeholders before masking and restored afterwards,
  so they are never confused with real aliases.
- One session = one masking authority. Do not mix SDK masking and
  gateway masking in the same `X-Session-Id`: if a pre-masked alias
  collides with a server-side alias the gateway rejects the request
  (HTTP 400 `premasked_alias_collision`) rather than restoring the
  wrong value. Pick the SDK or the gateway per session, not both.
- The gateway firewall still runs (shadow mode) on the masked text.

## API

- `ClientVault(custom_patterns=None)` — `mask(text) -> MaskResult`
  (`.masked`, `.entities`, `.count`), `restore(text) -> (restored, count)`,
  `.size`, `clear()`
- `SseRehydrator(restore_fn)` — `feed(chunk)`, `flush()`, `.restored_aliases`
- `count_aliases(text) -> int` — distinct alias tokens in a masked text
- `pre_masked_headers() -> {"X-Pre-Masked": "true"}`
- `PREMASKED_HEADER`, `ALIAS_PATTERN`, `CustomPattern`,
  `DetectedEntity`, `MaskResult`

## Development

```bash
python3 ./test_parity.py   # stdlib unittest — vault dataset + SSE splits, no network
```

## License

Apache 2.0 — see `../LICENSE`.
