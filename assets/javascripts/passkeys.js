// Passkeys: signing in from the login page, and adding them on My account.
// The server sends WebAuthn options with base64url strings; the browser wants bytes, and gives bytes back.
(function () {
  "use strict";

  var supported = !!(window.PublicKeyCredential && navigator.credentials && navigator.credentials.get);

  function toBytes(b64url) {
    var b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
    var bin = atob(b64 + "===".slice((b64.length + 3) % 4));
    var bytes = new Uint8Array(bin.length);
    for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  function toB64url(buffer) {
    if (!buffer) return null;
    var bytes = new Uint8Array(buffer), bin = "";
    for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function withIds(list) {
    return (list || []).map(function (c) { return Object.assign({}, c, { id: toBytes(c.id) }); });
  }

  function credentialJSON(cred) {
    var r = cred.response, response = { clientDataJSON: toB64url(r.clientDataJSON) };
    if (r.attestationObject) {
      response.attestationObject = toB64url(r.attestationObject);
      if (r.getTransports) response.transports = r.getTransports();
    } else {
      response.authenticatorData = toB64url(r.authenticatorData);
      response.signature = toB64url(r.signature);
      response.userHandle = toB64url(r.userHandle);
    }
    return {
      type: cred.type, id: cred.id, rawId: toB64url(cred.rawId), response: response,
      authenticatorAttachment: cred.authenticatorAttachment || null,
      clientExtensionResults: cred.getClientExtensionResults ? cred.getClientExtensionResults() : {}
    };
  }

  function post(url, body) {
    var token = document.querySelector('meta[name="csrf-token"]');
    return fetch(url, {
      method: "POST", credentials: "same-origin",
      headers: { "Content-Type": "application/json", "Accept": "application/json",
                 "X-CSRF-Token": token ? token.content : "" },
      body: JSON.stringify(body || {})
    }).then(function (res) {
      return res.json().catch(function () { return {}; }).then(function (data) {
        if (!res.ok) { var e = new Error(data.error || res.statusText); e.data = data; throw e; }
        return data;
      });
    });
  }

  // The user cancelled, or the prompt was replaced: not worth an error message
  function cancelled(e) { return e && (e.name === "NotAllowedError" || e.name === "AbortError"); }

  // --- Login page -------------------------------------------------------------------------------------------------

  function setupLogin(box) {
    if (!supported) return;
    var form = document.getElementById("login-form");
    var button = box.querySelector(".passkey-login-button");
    var error = box.querySelector(".passkey-login-error");
    var username = document.getElementById("username");
    var conditional = null;

    // At the top of the login box, above the username and password
    var target = form && form.querySelector("form");
    if (target) target.parentNode.insertBefore(box, target);
    box.hidden = false;

    function showError(msg) { error.textContent = msg; error.hidden = !msg; }

    function field(name) {
      var el = form && form.querySelector('[name="' + name + '"]');
      if (!el) return null;
      return el.type === "checkbox" ? (el.checked ? "1" : null) : el.value;
    }

    function signIn(mediation, signal) {
      return post(box.dataset.optionsUrl).then(function (options) {
        var publicKey = Object.assign({}, options, {
          challenge: toBytes(options.challenge), allowCredentials: withIds(options.allowCredentials)
        });
        var request = { publicKey: publicKey };
        if (mediation) request.mediation = mediation;
        if (signal) request.signal = signal;
        return navigator.credentials.get(request);
      }).then(function (cred) {
        button.disabled = true;
        return post(box.dataset.loginUrl, {
          credential: credentialJSON(cred), back_url: field("back_url"), autologin: field("autologin")
        }).catch(function (e) {
          // A passkey removed in Redmine: ask the device to stop offering it
          var id = e.data && e.data.unknown_credential;
          if (id && PublicKeyCredential.signalUnknownCredential) {
            PublicKeyCredential.signalUnknownCredential({ rpId: location.hostname, credentialId: id }).catch(function () {});
          }
          throw e;
        });
      }).then(function (data) {
        window.location.assign(data.redirect);
      }).catch(function (e) {
        button.disabled = false;
        if (!cancelled(e)) showError(e.message);
        throw e;
      });
    }

    // Passkeys offered in the username field's autofill, where the browser supports it
    function startConditional() {
      if (!username || !PublicKeyCredential.isConditionalMediationAvailable) return;
      PublicKeyCredential.isConditionalMediationAvailable().then(function (ok) {
        if (!ok) return;
        username.setAttribute("autocomplete", "username webauthn");
        conditional = new AbortController();
        signIn("conditional", conditional.signal).catch(function () {});
      });
    }

    button.addEventListener("click", function () {
      showError("");
      if (conditional) { conditional.abort(); conditional = null; }
      signIn(null, null).catch(function () { startConditional(); });
    });

    startConditional();
  }

  // --- My account -------------------------------------------------------------------------------------------------

  function setupMyAccount(box) {
    var button = box.querySelector(".passkey-add");
    var nameField = box.querySelector(".passkey-name");
    var status = box.querySelector(".passkey-status");

    function showStatus(msg, isError) {
      status.textContent = msg;
      status.classList.toggle("error", !!isError);
    }

    if (!supported || !navigator.credentials.create) {
      button.disabled = true;
      nameField.disabled = true;
      showStatus(box.dataset.unsupported, true);
      return;
    }

    function add() {
      showStatus("");
      button.disabled = true;
      post(box.dataset.optionsUrl).then(function (options) {
        var publicKey = Object.assign({}, options, {
          challenge: toBytes(options.challenge),
          user: Object.assign({}, options.user, { id: toBytes(options.user.id) }),
          excludeCredentials: withIds(options.excludeCredentials)
        });
        return navigator.credentials.create({ publicKey: publicKey });
      }).then(function (cred) {
        return post(box.dataset.createUrl, { credential: credentialJSON(cred), name: nameField.value });
      }).then(function () {
        window.location.reload();
      }).catch(function (e) {
        button.disabled = false;
        // InvalidStateError: this device already has a passkey here (excludeCredentials)
        if (e.name === "InvalidStateError") showStatus(box.dataset.duplicate || e.message, true);
        else if (!cancelled(e)) showStatus(e.message, true);
      });
    }

    button.addEventListener("click", add);
    // The name field sits inside the My account form: Enter adds the passkey instead of saving the form
    nameField.addEventListener("keydown", function (e) {
      if (e.key === "Enter") { e.preventDefault(); add(); }
    });
  }

  function init() {
    var login = document.getElementById("passkey-login");
    if (login) setupLogin(login);
    var mine = document.getElementById("my-passkeys");
    if (mine) setupMyAccount(mine);
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
