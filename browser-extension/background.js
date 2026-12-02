// bei3mat6 MV3 Background Worker — Native Messaging + X25519/AES-256-GCM pairing
const HOST_NAME = "dev.bei3mat6.host";
const api = typeof browser !== "undefined" ? browser : chrome;

let port = null;
let pendingResolve = null;
let nativeQueue = Promise.resolve();
let pairState = { pairId: "", key: null, sasCode: "", seq: 0, confirmed: false };

function enqueueNative(fn) {
  const next = nativeQueue.then(fn, fn);
  nativeQueue = next.catch(() => {});
  return next;
}

function ensurePort() {
  if (port) return port;
  port = api.runtime.connectNative(HOST_NAME);
  port.onMessage.addListener((msg) => {
    if (pendingResolve) {
      const fn = pendingResolve;
      pendingResolve = null;
      fn(msg);
    }
  });
  port.onDisconnect.addListener(() => {
    port = null;
    if (pendingResolve) {
      const fn = pendingResolve;
      pendingResolve = null;
      fn({ ok: false, errorCode: "err_disconnected", error: "Native host disconnected" });
    }
  });
  return port;
}

function sendNativeLocked(msg) {
  return new Promise((resolve) => {
    const p = ensurePort();
    pendingResolve = resolve;
    p.postMessage(msg);
  });
}

function b64Encode(bytes) {
  const arr = new Uint8Array(bytes);
  let binary = "";
  const chunk = 8192;
  for (let i = 0; i < arr.length; i += chunk) {
    binary += String.fromCharCode(...arr.subarray(i, Math.min(i + chunk, arr.length)));
  }
  return btoa(binary);
}

function b64Decode(str) {
  return Uint8Array.from(atob(str), (c) => c.charCodeAt(0));
}

function makeNonce(direction, seq) {
  const buf = new ArrayBuffer(12);
  const view = new DataView(buf);
  view.setUint8(0, direction);
  view.setBigUint64(4, BigInt(seq), true);
  return new Uint8Array(buf);
}

function makeAAD(pairId, op, seq, direction) {
  const enc = new TextEncoder();
  const pBytes = enc.encode(pairId);
  const oBytes = enc.encode(op);
  const out = new Uint8Array(1 + pBytes.length + 1 + oBytes.length + 8);
  out[0] = direction;
  out.set(pBytes, 1);
  out[1 + pBytes.length] = 0;
  out.set(oBytes, 2 + pBytes.length);
  new DataView(out.buffer).setBigUint64(2 + pBytes.length + oBytes.length, BigInt(seq), true);
  return out;
}

async function computeSAS(pairId, hostPubBytes, extPubBytes) {
  const prefix = new TextEncoder().encode("B3NM-SAS-v1:" + pairId);
  const data = new Uint8Array(prefix.length + hostPubBytes.length + extPubBytes.length);
  data.set(prefix, 0);
  data.set(hostPubBytes, prefix.length);
  data.set(extPubBytes, prefix.length + hostPubBytes.length);
  const digest = await crypto.subtle.digest("SHA-256", data);
  const num = new DataView(digest).getUint32(0, false) % 1000000;
  return String(num).padStart(6, "0");
}

function beginPairing() {
  return enqueueNative(async () => {
    const kp = await crypto.subtle.generateKey({ name: "X25519" }, true, ["deriveBits"]);
    const extPub = new Uint8Array(await crypto.subtle.exportKey("raw", kp.publicKey));
    const resp = await sendNativeLocked({
      v: 1,
      op: "pair_begin",
      extPub: b64Encode(extPub),
      extensionId: api.runtime.id,
      browser: navigator.userAgent.includes("Firefox") ? "firefox" : "chromium",
    });
    if (!resp.ok) return resp;
    if (!resp.pairId || typeof resp.pairId !== "string" || !resp.hostPub) {
      return { ok: false, errorCode: "err_invalid_response", error: "Invalid pairing response" };
    }
    const hostPubBytes = b64Decode(resp.hostPub);
    if (hostPubBytes.length !== 32) {
      return { ok: false, errorCode: "err_invalid_response", error: "Invalid host public key length" };
    }
    const localSas = await computeSAS(resp.pairId, hostPubBytes, extPub);
    if (resp.sasCode && resp.sasCode !== localSas) {
      return { ok: false, errorCode: "err_sas_mismatch", error: "Pairing SAS mismatch" };
    }
    const hostPub = await crypto.subtle.importKey("raw", hostPubBytes, { name: "X25519" }, false, []);
    const shared = await crypto.subtle.deriveBits({ name: "X25519", public: hostPub }, kp.privateKey, 256);
    const hkdfKey = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    const infoPrefix = new TextEncoder().encode("B3NM-KEY-v1:" + resp.pairId);
    const info = new Uint8Array(infoPrefix.length + hostPubBytes.length + extPub.length);
    info.set(infoPrefix, 0);
    info.set(hostPubBytes, infoPrefix.length);
    info.set(extPub, infoPrefix.length + hostPubBytes.length);
    const aesKey = await crypto.subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info },
      hkdfKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
    pairState = { pairId: resp.pairId, key: aesKey, sasCode: localSas, seq: 0, confirmed: false };
    return { ok: true, pairId: resp.pairId, sasCode: localSas };
  });
}

function validBusinessResponse(op, data) {
  if (!data || typeof data !== "object" || Array.isArray(data)) return false;
  switch (op) {
    case "list_matches":
      return Array.isArray(data.matches) && data.matches.every(row =>
        row && typeof row.id === "string" && typeof row.title === "string" &&
        typeof row.username === "string" && typeof row.hasTotp === "boolean");
    case "fill_credential":
      return typeof data.username === "string" && typeof data.password === "string" &&
        (data.totpCode === undefined || (typeof data.totpCode === "string" && /^[0-9]{6,8}$/.test(data.totpCode)));
    case "save_credential":
      return data.queued === true && typeof data.notice === "string";
    case "revoke_pairing":
      return data.revoked === true;
    default:
      return false;
  }
}

async function decodeBusinessResponse(resp, key, pairId, op, seq) {
  const rejected = { ok: false, errorCode: "err_unauthenticated_response", error: "桌面响应未经验证" };
  if (resp?.ok === false) {
    return { ok: false, errorCode: resp.errorCode === "err_unauthorized" ? "err_unauthorized" : "err_native_rejected" };
  }
  if (resp?.ok !== true || resp.pairId !== pairId || resp.seq !== seq ||
      typeof resp.ciphertext !== "string" || !resp.ciphertext) return rejected;
  try {
    const dec = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv: makeNonce(2, seq), additionalData: makeAAD(pairId, op, seq, 2) },
      key,
      b64Decode(resp.ciphertext)
    );
    const data = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(dec));
    return validBusinessResponse(op, data) ? { ok: true, data } : rejected;
  } catch {
    return rejected;
  }
}

function sendAuthenticated(op, payload) {
  return enqueueNative(async () => {
    if (!pairState.pairId || !pairState.key) {
      return { ok: false, errorCode: "err_unauthorized", error: "Not paired" };
    }
    pairState.seq += 1;
    const seq = pairState.seq;
    const pt = new TextEncoder().encode(JSON.stringify(payload || {}));
    const ct = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv: makeNonce(1, seq), additionalData: makeAAD(pairState.pairId, op, seq, 1) },
      pairState.key,
      pt
    );
    const resp = await sendNativeLocked({
      v: 1,
      op,
      pairId: pairState.pairId,
      seq,
      ciphertext: b64Encode(ct),
    });
    return decodeBusinessResponse(resp, pairState.key, pairState.pairId, op, seq);
  });
}

api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      if (!sender || sender.id !== api.runtime.id) {
        sendResponse({ ok: false, errorCode: "err_unauthorized_sender" });
        return;
      }
      const isExtensionPage = !sender.tab;
      switch (msg.type) {
        case "ping":
          if (!isExtensionPage) {
            sendResponse({ ok: false, errorCode: "err_unauthorized_sender" });
            return;
          }
          sendResponse(await enqueueNative(() => sendNativeLocked({ v: 1, op: "ping" })));
          break;
        case "pair_begin":
          if (!isExtensionPage) {
            sendResponse({ ok: false, errorCode: "err_unauthorized_sender" });
            return;
          }
          sendResponse(await beginPairing());
          break;
        case "list_matches":
          if (!isExtensionPage) {
            sendResponse({ ok: false, errorCode: "err_unauthorized_sender" });
            return;
          }
          sendResponse(await sendAuthenticated("list_matches", { pageUrl: msg.pageUrl, frameUrl: msg.frameUrl || "" }));
          break;
        case "fill_credential":
          if (!isExtensionPage) {
            sendResponse({ ok: false, errorCode: "err_unauthorized_sender" });
            return;
          }
          sendResponse(
            await sendAuthenticated("fill_credential", {
              entryId: msg.entryId,
              pageUrl: msg.pageUrl,
              frameUrl: msg.frameUrl || "",
              userGesture: Boolean(msg.userGesture),
              includeTotp: Boolean(msg.includeTotp),
            })
          );
          break;
        case "save_credential":
          if (!sender.tab?.url || sender.frameId !== 0 || sender.url !== sender.tab.url) {
            sendResponse({ ok: false, errorCode: "err_unauthorized_sender" });
            return;
          }
          sendResponse(
            await sendAuthenticated("save_credential", {
              pageUrl: sender.tab.url,
              title: msg.title || "",
              username: msg.username || "",
              password: msg.password || "",
            })
          );
          break;
        default:
          sendResponse({ ok: false, errorCode: "err_unknown_message" });
      }
    } catch (err) {
      sendResponse({ ok: false, errorCode: "err_internal", error: String(err && err.message ? err.message : err) });
    }
  })();
  return true;
});
