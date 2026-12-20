import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const outDir = resolve(process.argv[2] ?? "/tmp/charms-verifier");
const moduleUrl = pathToFileURL(resolve(outDir, "charms-verifier.js")).href;
const bindings = await import(moduleUrl);
assert.equal(typeof bindings.verify.extractAndVerifySpell, "function");
assert.equal(typeof WebAssembly.Suspending, "function");

const txJson = readFileSync(new URL("./bitcoin-tx.json", import.meta.url), "utf8");
const spellCbor = await bindings.verify.extractAndVerifySpell(txJson);
assert.ok(spellCbor instanceof Uint8Array);
assert.ok(spellCbor.length > 0);
assert.equal(spellVersion(spellCbor), 12);
await assert.rejects(() => bindings.verify.extractAndVerifySpell("{"));
console.log("[extractAndVerifySpell] OK");

function spellVersion(cbor) {
  const bytes = Buffer.from(cbor);
  const key = Buffer.concat([Buffer.from([0x67]), Buffer.from("version")]);
  const idx = bytes.indexOf(key);
  assert.ok(idx >= 0, "spell CBOR is missing the version key");
  const tag = bytes[idx + key.length];
  assert.equal(tag >> 5, 0, "spell version is not a CBOR unsigned integer");
  const extra = tag & 0x1f;
  assert.ok(extra < 24, "spell version uses a multi-byte CBOR integer");
  return extra;
}
