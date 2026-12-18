/*
 Simple Node.js test for the wasm-bindgen module's extractAndVerifySpell
 To run:
   node charms-lib/test/extractAndVerifySpell.node.test.js
*/

const assert = require('assert');
const path = require('path');
const fs = require('fs');

function main() {
    const wasmModulePath = path.resolve(__dirname, '../target/wasm-bindgen-nodejs/charms_lib.js');
    // Ensure wasm artifacts exist
    assert.ok(fs.existsSync(wasmModulePath), `Wasm JS glue not found at ${wasmModulePath}`);

    const wasm = require(wasmModulePath);
    assert.ok(typeof wasm.extractAndVerifySpell === 'function', 'extractAndVerifySpell export not found');

    const txJsonPath = path.resolve(__dirname, './bitcoin-tx.json');
    assert.ok(fs.existsSync(txJsonPath), `Sample tx JSON not found at ${txJsonPath}`);

    const tx = JSON.parse(fs.readFileSync(txJsonPath, 'utf8'));

    // The fixture is a released v12 spell. Its Groth16 proof verifies only in `pre-v16-groth16`
    // builds, which this Wasm build is not.
    assert.throws(() => wasm.extractAndVerifySpell(tx), (err) => {
        console.log('rejected: %s', err);
        return String(err).includes('pre-v16-groth16');
    });
    console.log('[extractAndVerifySpell.test] OK');
}

if (require.main === module) {
    try {
        main();
    } catch (err) {
        console.error('[extractAndVerifySpell.test] FAILED');
        console.error(err);
        process.exit(1);
    }
}
