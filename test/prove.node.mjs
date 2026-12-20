import assert from "node:assert/strict";
import { pathToFileURL } from "node:url";
import { resolve } from "node:path";

const outDir = resolve(process.argv[2] ?? "/tmp/charms-prove");
const moduleUrl = pathToFileURL(resolve(outDir, "charms-prove.js")).href;
const bindings = await import(moduleUrl);
assert.equal(typeof bindings.api.prove, "function");
assert.equal(bindings.verify, undefined);
assert.equal(typeof WebAssembly.Suspending, "function");

await assert.rejects(() =>
  bindings.api.prove("{", { tag: "ed25519", val: new Uint8Array(32) }),
);
console.log("[prove] OK");
