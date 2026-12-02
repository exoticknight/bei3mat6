const { readFileSync } = require("node:fs");
const { webcrypto } = require("node:crypto");
const { runInNewContext } = require("node:vm");
const assert = require("node:assert/strict");
const test = require("node:test");

test("native business replies require the expected authenticated envelope and body", async () => {
  const ctx = {
    crypto: webcrypto, chrome: { runtime: { onMessage: { addListener() {} } } },
    atob, btoa, TextEncoder, TextDecoder
  };
  runInNewContext(readFileSync(require("node:path").join(__dirname, "background.js"), "utf8"), ctx);
  const key = await webcrypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  const pairId = "synthetic-pair", seq = 4, op = "list_matches";
  const payload = { matches: [] };
  const makeReply = async (body, name = op) => {
    const ct = await webcrypto.subtle.encrypt(
      { name: "AES-GCM", iv: ctx.makeNonce(2, seq), additionalData: ctx.makeAAD(pairId, name, seq, 2) },
      key, new TextEncoder().encode(JSON.stringify(body)));
    return { ok: true, pairId, seq, ciphertext: ctx.b64Encode(ct) };
  };
  const conduct = resp => ctx.decodeBusinessResponse(resp, key, pairId, op, seq);
  const valid = await makeReply(payload);
  assert.equal((await conduct(valid)).ok, true);
  const invalid = [
    { ok: true, pairId, seq, data: payload },
    { ...valid, seq: 5 },
    { ...valid, pairId: "different-pair" },
    await makeReply(payload, "fill_credential"),
    await makeReply({ matches: [{ id: "x" }] })
  ];
  for (const reply of invalid) {
    assert.equal((await conduct(reply)).errorCode, "err_unauthenticated_response");
  }
});
