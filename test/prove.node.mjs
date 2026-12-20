import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const outDir = resolve(process.argv[2] ?? "/tmp/charms-prove");
const moduleUrl = pathToFileURL(resolve(outDir, "charms-prove.js")).href;
const bindings = await import(moduleUrl);
assert.equal(typeof bindings.api.prove, "function");
assert.equal(typeof bindings.api.extractAndVerifySpell, "function");
assert.equal(bindings.verify, undefined);
assert.equal(typeof WebAssembly.Suspending, "function");

await assert.rejects(() =>
  bindings.api.prove("{", { tag: "ed25519", val: new Uint8Array(32) }),
);

const txJson = readFileSync(
  new URL("../charms-verifier/test/bitcoin-tx.json", import.meta.url),
  "utf8",
);
const spellCbor = await bindings.api.extractAndVerifySpell(txJson);
assert.ok(spellCbor instanceof Uint8Array);
assert.ok(spellCbor.length > 0);
await assert.rejects(() => bindings.api.extractAndVerifySpell("{"));
console.log("[prove] OK");
