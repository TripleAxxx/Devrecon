// interceptor v2 — logs fetch / XHR traffic and token storage writes in the console.
// Paste into the console on a page you are authorised to test. Remove with __interceptor.stop().
(function () {
  'use strict';

  if (window.__interceptor) {
    console.warn('[interceptor] already active — call __interceptor.stop() first, then re-paste.');
    return;
  }

  const CONFIG = {
    include: null,                 // e.g. /\/api\//  — only log matching URLs
    exclude: /\.(?:png|jpe?g|gif|svg|webp|ico|css|woff2?|ttf|map)(?:[?#]|$)/i,
    sameOriginOnly: false,
    redact: true,                  // mask tokens / cookies / passwords in what is printed
    maxBodyChars: 2000,
    logResponseBodies: true,
    watchStorage: true,
    storageKeyPattern: /token|auth|session|jwt|secret|password|key/i,
  };

  const C = { fetch: '#4CAF50', xhr: '#FF9800', res: '#2196F3', xhrRes: '#9C27B0', err: '#F44336', store: '#E91E63' };
  const log = (color, label, data) => {
    if (data === undefined) console.log(`%c${label}`, `color:${color};font-weight:bold;font-size:12px`);
    else console.log(`%c${label}`, `color:${color};font-weight:bold;font-size:12px`, data);
  };

  /* ---------------- helpers ---------------- */
  const SENSITIVE_HEADER = /^(?:authorization|cookie|set-cookie|x-api-key|x-auth-token|proxy-authorization)$/i;

  function mask(value) {
    const s = String(value);
    return s.length <= 8 ? '[REDACTED]' : `${s.slice(0, 4)}…[REDACTED ${s.length} chars]`;
  }

  function redactText(text) {
    if (!CONFIG.redact) return text;
    return String(text)
      .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
      .replace(/([?&](?:token|access_token|api_key|apikey|secret|password)=)[^&\s]+/gi, '$1[REDACTED]')
      .replace(/("(?:password|passwd|token|access_token|refresh_token|secret|api_key)"\s*:\s*")[^"]*"/gi, '$1[REDACTED]"');
  }

  function headersToObject(headers) {
    const out = {};
    try {
      if (!headers) return out;
      if (typeof Headers !== 'undefined' && headers instanceof Headers) headers.forEach((v, k) => { out[k] = v; });
      else if (Array.isArray(headers)) headers.forEach(([k, v]) => { out[k] = v; });
      else Object.assign(out, headers);
    } catch {}
    if (CONFIG.redact) for (const k of Object.keys(out)) if (SENSITIVE_HEADER.test(k)) out[k] = mask(out[k]);
    return out;
  }

  function describeBody(body) {
    if (body == null) return null;
    try {
      if (typeof body === 'string') {
        const text = redactText(body.slice(0, CONFIG.maxBodyChars));
        try { return JSON.parse(text); } catch { return text; }
      }
      if (typeof URLSearchParams !== 'undefined' && body instanceof URLSearchParams) return redactText(body.toString().slice(0, CONFIG.maxBodyChars));
      if (typeof FormData !== 'undefined' && body instanceof FormData) {
        const fields = {};
        for (const [k, v] of body.entries()) fields[k] = typeof v === 'string' ? redactText(v.slice(0, 200)) : `[File ${v.name}, ${v.size} bytes]`;
        return fields;
      }
      if (typeof Blob !== 'undefined' && body instanceof Blob) return `[Blob ${body.size} bytes]`;
      if (body instanceof ArrayBuffer || ArrayBuffer.isView(body)) return `[binary ${body.byteLength} bytes]`;
    } catch {}
    return '[unreadable body]';
  }

  function shouldLog(url) {
    try {
      const u = new URL(url, location.href);
      if (CONFIG.sameOriginOnly && u.origin !== location.origin) return false;
      if (CONFIG.exclude && CONFIG.exclude.test(u.href)) return false;
      if (CONFIG.include && !CONFIG.include.test(u.href)) return false;
      return true;
    } catch { return true; }
  }

  // Read at most `max` chars from a cloned response without waiting for the stream to end.
  async function readCapped(response, max, timeoutMs = 3000) {
    const reader = response.body && response.body.getReader ? response.body.getReader() : null;
    if (!reader) return (await response.text()).slice(0, max);
    const decoder = new TextDecoder();
    const deadline = Date.now() + timeoutMs;
    let out = '';
    try {
      while (out.length < max) {
        const remaining = deadline - Date.now();
        if (remaining <= 0) break;
        const result = await Promise.race([reader.read(), new Promise((r) => setTimeout(() => r(null), remaining))]);
        if (!result || result.done) break;
        out += decoder.decode(result.value, { stream: true });
      }
    } finally {
      try { reader.cancel(); } catch {}
    }
    return out.slice(0, max);
  }

  function printBody(color, text, contentType) {
    if (/json/i.test(contentType)) {
      try { log(color, '  Response Body', JSON.parse(redactText(text))); return; } catch {}
    }
    log(color, '  Response Body' + (text.length >= CONFIG.maxBodyChars ? ' (truncated)' : ''), redactText(text));
  }

  /* ---------------- fetch ---------------- */
  const originalFetch = window.fetch;
  window.fetch = function __interceptorFetch(input, init) {
    // Never construct a Request here: that would consume the caller's body.
    let url = '', method = 'GET', headers = {}, body = null;
    try {
      const isRequest = typeof Request !== 'undefined' && input instanceof Request;
      url = new URL(isRequest ? input.url : String(input), location.href).href;
      method = String((init && init.method) || (isRequest && input.method) || 'GET').toUpperCase();
      headers = headersToObject((init && init.headers) || (isRequest ? input.headers : null));
      body = init && init.body != null ? describeBody(init.body) : (isRequest ? '[Request body not captured]' : null);
    } catch {}

    const wanted = shouldLog(url);
    const started = performance.now();
    if (wanted) {
      log(C.fetch, 'FETCH ' + method, redactText(url));
      if (Object.keys(headers).length) log(C.fetch, '  Headers', headers);
      if (body != null) log(C.fetch, '  Body', body);
    }

    const pending = originalFetch.apply(this, arguments);
    if (wanted) {
      pending.then((response) => {
        try {
          const elapsed = Math.round(performance.now() - started);
          log(C.res, `${response.status} ${response.statusText} (${elapsed}ms)`, redactText(url));
          log(C.res, '  Response Headers', headersToObject(response.headers));
          const type = response.headers.get('content-type') || '';
          if (CONFIG.logResponseBodies && /json|text|xml|javascript/i.test(type) && !/event-stream/i.test(type)) {
            readCapped(response.clone(), CONFIG.maxBodyChars).then((text) => printBody(C.res, text, type)).catch(() => {});
          }
        } catch {}
      }, (error) => log(C.err, 'FETCH FAILED', error && error.message));
    }
    return pending; // returned immediately — logging never delays the page
  };

  /* ---------------- XHR ---------------- */
  const proto = XMLHttpRequest.prototype;
  const originalOpen = proto.open;
  const originalSend = proto.send;
  const originalSetHeader = proto.setRequestHeader;

  proto.open = function __interceptorOpen(method, url) {
    this.__icept = { method: String(method || 'GET').toUpperCase(), url: String(url), headers: {} };
    return originalOpen.apply(this, arguments);
  };

  proto.setRequestHeader = function __interceptorSetHeader(name, value) {
    try { if (this.__icept) this.__icept.headers[name] = value; } catch {}
    return originalSetHeader.apply(this, arguments);
  };

  proto.send = function __interceptorSend(body) {
    const meta = this.__icept;
    if (meta && shouldLog(meta.url)) {
      const started = performance.now();
      const headers = headersToObject(meta.headers);
      log(C.xhr, 'XHR ' + meta.method, redactText(meta.url));
      if (Object.keys(headers).length) log(C.xhr, '  Headers', headers);
      const b = describeBody(body);
      if (b != null) log(C.xhr, '  Body', b);

      this.addEventListener('load', function () {
        try {
          log(C.xhrRes, `${this.status} (${Math.round(performance.now() - started)}ms)`, redactText(meta.url));
          if (this.responseURL && this.responseURL !== meta.url) log(C.xhrRes, '  Redirected to', redactText(this.responseURL));
          const type = this.getResponseHeader('content-type') || '';
          if (CONFIG.logResponseBodies && (this.responseType === '' || this.responseType === 'text') && typeof this.responseText === 'string') {
            printBody(C.xhrRes, this.responseText.slice(0, CONFIG.maxBodyChars), type);
          }
        } catch {}
      });
      this.addEventListener('error', () => log(C.err, 'XHR FAILED', redactText(meta.url)));
    }
    return originalSend.apply(this, arguments);
  };

  /* ---------------- token storage writes ---------------- */
  const originalSetItem = Storage.prototype.setItem;
  if (CONFIG.watchStorage) {
    Storage.prototype.setItem = function __interceptorSetItem(key, value) {
      // Logging must never throw: setItem accepts non-string keys and values.
      try {
        const k = String(key);
        if (CONFIG.storageKeyPattern.test(k)) {
          const v = String(value);
          const store = this === window.localStorage ? 'localStorage' : 'sessionStorage';
          log(C.store, store + '.setItem', { key: k, value: CONFIG.redact ? mask(v) : v.slice(0, 200) });
        }
      } catch {}
      return originalSetItem.apply(this, arguments);
    };
  }

  /* ---------------- control ---------------- */
  window.__interceptor = {
    config: CONFIG,
    stop() {
      window.fetch = originalFetch;
      proto.open = originalOpen;
      proto.send = originalSend;
      proto.setRequestHeader = originalSetHeader;
      Storage.prototype.setItem = originalSetItem;
      delete window.__interceptor;
      console.log('%c Interceptor removed', 'color:#888;font-weight:bold');
    },
  };

  console.log('%c Interceptor active — __interceptor.stop() removes it; __interceptor.config tunes it', 'color:#00FF00;font-size:13px;font-weight:bold');
  console.log('%c Green = Fetch | Orange = XHR | Blue/Purple = Responses | Pink = Token storage', 'color:#888;font-size:11px');
})();
