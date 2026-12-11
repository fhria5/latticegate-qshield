// Self-test for @latticegate/sdk-js: vault dataset (40 samples), SSE
// split restore, and literal-alias edge. No network, synthetic data only.
// Run: node ./test.mjs   (from sdk-js/)
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ClientVault, SseRehydrator, countAliases, preMaskedHeaders } from "./src/index.ts";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const samples = JSON.parse(fs.readFileSync(path.join(__dirname, "test/vault.json"), "utf8"));
const custom = [{ name: "EMP", pattern: /EMP-\d{5}/g }];

let passed = 0, failed = 0;
const failures = [];
function check(name, cond, extra = "") {
  if (cond) { passed++; }
  else { failed++; failures.push(`${name} ${extra}`); console.log(`FAIL ${name} ${extra}`); }
}

let maskedExpected = 0, totalExpected = 0, violations = 0, typeOk = 0, typeTotal = 0, rtOk = 0, rtChecked = 0;
const typeMismatches = [];
for (const s of samples) {
  const v = new ClientVault({ customPatterns: custom });
  const r = v.mask(s.text);
  for (const e of s.expected) {
    totalExpected++;
    if (!r.masked.includes(e.value)) maskedExpected++;
    typeTotal++;
    const got = r.entities.find((x) => x.value === e.value);
    if (got && got.type === e.type) typeOk++;
    else typeMismatches.push(`${s.id}: ${e.value} -> ${got ? got.type : "MISSED"} (expected ${e.type})`);
  }
  for (const bad of s.must_not_mask) {
    if (!r.masked.includes(bad)) violations++;
  }
  const rt = v.restore(r.masked);
  rtChecked++;
  if (rt.restored === s.text) rtOk++;
  else if (s.roundtrip_expected !== false) failures.push(`${s.id}: round-trip mismatch`);
  // alias consistency: same value -> same alias, same occurrence count
  for (const e of s.expected) {
    const alias = r.entities.find((x) => x.value === e.value)?.alias;
    if (!alias) continue;
    const occ = s.text.split(e.value).length - 1;
    const aliasOcc = r.masked.split(alias).length - 1;
    if (aliasOcc !== occ) failures.push(`${s.id}: alias count ${aliasOcc} != ${occ} for ${e.value}`);
  }
}
check("vault recall 40/40", maskedExpected === 40 && totalExpected === 40, `${maskedExpected}/${totalExpected}`);
check("vault no false-mask", violations === 0, `${violations} violations`);
check("vault type accuracy 40/40", typeOk === 40, `${typeOk}/${typeTotal} ${typeMismatches.join("; ")}`);
check("vault round-trip 40/40", rtOk === 40, `${rtOk}/${rtChecked}`);

// SSE: every 2-chunk split of a masked reply restores exactly.
{
  const v = new ClientVault({ customPatterns: custom });
  const reply = "Hello john@acme.com, your key sk-abcdefghijklmnopqrstuvwxyz0123456789ABCD is ready. Contact jane@acme.com or call 192.168.1.10.";
  const masked = v.mask(reply).masked;
  let tested = 0, bad = 0;
  for (let split = 0; split <= masked.length; split++) {
    const r = new SseRehydrator((t) => v.restore(t));
    const out = r.feed(masked.slice(0, split)) + r.feed(masked.slice(split)) + r.flush();
    tested++;
    if (out !== reply) bad++;
  }
  check(`sse 2-chunk splits ${tested} tested`, bad === 0, `${bad} failed`);
}

// Helpers.
check("countAliases distinct", countAliases("[EMAIL_1] and [EMAIL_1] and [API_KEY_1]") === 2);
check("preMaskedHeaders", preMaskedHeaders()["X-Pre-Masked"] === "true");
// Literal alias in input is escaped, never confused with a real alias.
// (Also covers the Fase 4 regex fix: multi-word types like API_KEY
// contain an underscore, so the escape pattern must allow "_" inside
// the type name — otherwise a literal [API_KEY_1] would not be escaped.)
{
  const v = new ClientVault();
  const r = v.mask("The literal text [EMAIL_1] appears here, and also john@acme.com.");
  check("literal [EMAIL_1] escaped, real email aliased", r.masked.includes("\uE0000\uE001") && r.entities.length === 1 && r.entities[0].alias === "[EMAIL_1]", r.masked);
  const rt = v.restore(r.masked);
  check("literal round-trip restores original text", rt.restored === "The literal text [EMAIL_1] appears here, and also john@acme.com.", rt.restored);
  const v2 = new ClientVault();
  const key = "sk-abcdefghijklmnopqrstuvwxyz0123456789ABCD";
  const r2 = v2.mask(`The literal [API_KEY_1] is not a key; the real key is ${key}.`);
  check("literal [API_KEY_1] escaped, real key aliased", r2.masked.includes("\uE0000\uE001") && r2.entities.length === 1 && r2.entities[0].alias === "[API_KEY_1]", r2.masked);
  const rt2 = v2.restore(r2.masked);
  check("literal [API_KEY_1] round-trip restores original text", rt2.restored === `The literal [API_KEY_1] is not a key; the real key is ${key}.`, rt2.restored);
}

console.log(`\nsdk-js self-test: ${passed} passed, ${failed} failed`);
if (failed) process.exit(1);
