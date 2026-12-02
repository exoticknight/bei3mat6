// bei3mat6 Content Script — explicit user-gesture autofill & trusted submit capture only
(() => {
  const api = typeof browser !== "undefined" ? browser : chrome;
  const documentToken = Array.from(crypto.getRandomValues(new Uint8Array(16)), b =>
    b.toString(16).padStart(2, "0")).join("");

  function isVisibleEditable(el) {
    return Boolean(el && !el.disabled && !el.readOnly && el.offsetParent !== null);
  }

  function setInputValue(el, value) {
    if (!isVisibleEditable(el) || value == null) return;
    el.focus();
    el.value = value;
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  }

  function queryFirstEditable(root, selectors) {
    for (const sel of selectors) {
      const candidates = root.querySelectorAll(sel);
      for (const el of candidates) {
        if (isVisibleEditable(el)) return el;
      }
    }
    return null;
  }

  function findLoginFields() {
    const pw = queryFirstEditable(document, ['input[type="password"]']);
    const scope = (pw && pw.form) || document;
    const user = queryFirstEditable(scope, [
      'input[autocomplete="username"]',
      'input[type="email"]',
      'input[type="text"]',
    ]);
    const otp = queryFirstEditable(scope, [
      'input[autocomplete="one-time-code"]',
      'input[name*="otp" i]',
      'input[name*="totp" i]',
    ]);
    return { user, pw, otp };
  }

  api.runtime.onMessage.addListener((msg, sender, sendResponse) => {
    if (sender.id !== api.runtime.id || window.top !== window) return;
    if (msg.type === "document_identity") {
      sendResponse({ documentToken, url: window.location.href });
      return;
    }
    if (msg.type === "apply_fill" && msg.credential) {
      if (msg.documentToken !== documentToken || msg.expectedURL !== window.location.href ||
          !msg.expectedOrigin || window.location.origin !== msg.expectedOrigin) {
        sendResponse({ ok: false, errorCode: "err_origin_mismatch" });
        return;
      }
      const { user, pw, otp } = findLoginFields();
      if (user && msg.credential.username) setInputValue(user, msg.credential.username);
      if (pw && msg.credential.password) setInputValue(pw, msg.credential.password);
      if (otp && msg.credential.totpCode) setInputValue(otp, msg.credential.totpCode);
      sendResponse({ ok: true });
    }
  });

  document.addEventListener(
    "submit",
    (ev) => {
      if (!ev.isTrusted || window.top !== window) return;
      const form = ev.target;
      if (!(form instanceof HTMLFormElement)) return;
      const pw = form.querySelector('input[type="password"]');
      if (!pw || !pw.value) return;
      const user =
        form.querySelector('input[autocomplete="username"]') ||
        form.querySelector('input[type="email"]') ||
        form.querySelector('input[type="text"]');
      api.runtime.sendMessage({
        type: "save_credential",
        title: document.title || window.location.hostname,
        username: user ? user.value : "",
        password: pw.value,
      });
    },
    true
  );
})();
