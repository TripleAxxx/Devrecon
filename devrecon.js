// DEVRECON v8.1.0 — paste into the browser console on a page you are authorised to test.
(async function DEVRECON() {
  'use strict';

  if (window.devrecon && window.devrecon.version) {
    console.warn('[DEVRECON] already running — call devrecon.stop() first, then re-paste.');
    return;
  }

  /*
   * ============================================================================
   * DEVRECON — unified in-page recon
   * ============================================================================
   * Pipeline:
   *   Discovery -> Regex analysis -> AST analysis (Acorn, optional)
   *   -> Runtime instrumentation (network / perf / memory / taint)
   *   -> Correlation -> Risk scoring -> Findings
   *
   * Honest limits:
   *   - location.* getters are unforgeable and cannot be hooked. Runtime taint
   *     for URL sources compares sink writes against the current URL instead.
   *   - AST taint is a name-based, scope-aware heuristic, not a full dataflow
   *     engine. Treat results as candidates to confirm by hand.
   *   - The priority score is a hand-weighted sort key, not a trained model.
   *   - Cannot inspect heap object contents (needs a devtools extension).
   *
   * For authorised security testing only.
   * ============================================================================
   */

  const VERSION = '8.1.0';
  const STARTED_AT = Date.now();
  const ORIGIN = location.origin;
  const HOST = location.host;

  const CONFIG = {
    sameOriginOnly: true,
    maxScripts: 300,
    maxScriptBytes: 8 * 1024 * 1024,
    maxRequests: 1500,
    maxResponseBytes: 512 * 1024,
    maxObservations: 10000,
    maxFindings: 2000,
    maxEvidencePerFinding: 25,
    maxGraphNodes: 10000,
    maxGraphEdges: 20000,
    queueLimit: 10000,
    entropyThreshold: 4.25,
    entropyMinLength: 24,
    yieldEvery: 6,
    longTaskThresholdMs: 50,
    taintWindowMs: 50,
    taintRingBufferSize: 50,
    ambientMinLength: 6,
    reportUnconfirmedTaint: false,
    keepScriptText: false,
    memorySampleIntervalMs: 5000,
    // Pinned on purpose: this code runs inside the target page's context.
    astCdnAcorn: 'https://cdn.jsdelivr.net/npm/acorn@8.14.0/dist/acorn.mjs',
    astCdnWalk: 'https://cdn.jsdelivr.net/npm/acorn-walk@8.3.4/dist/walk.mjs',
  };

  /* ============================================================================
   * LOGGING
   * ============================================================================ */
  const LOG = {
    info: (...a) => console.log('%c[DEVRECON]', 'color:#00e5ff;font-weight:bold', ...a),
    ok: (...a) => console.log('%c[DEVRECON OK]', 'color:#69ff47;font-weight:bold', ...a),
    warn: (...a) => console.warn('%c[DEVRECON]', 'color:#ffb300;font-weight:bold', ...a),
    error: (...a) => console.error('%c[DEVRECON]', 'color:#ff5252;font-weight:bold', ...a),
    section: (t) => console.group(`%c[DEVRECON] ${t}`, 'color:#00e5ff;font-weight:bold'),
    end: () => console.groupEnd(),
  };

  /* ============================================================================
   * UTILITIES
   * ============================================================================ */
  const timestamp = () => new Date().toISOString();
  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const clamp = (v, min, max) => Math.max(min, Math.min(max, v));

  function safeString(value, max = 1000) {
    try { return String(value).slice(0, max); } catch { return ''; }
  }

  function hashString(input) {
    const text = safeString(input, 1000000);
    let hash = 2166136261;
    for (let i = 0; i < text.length; i++) {
      hash ^= text.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
    return (hash >>> 0).toString(16);
  }

  function safeURL(value, base) {
    try { return new URL(value, base || location.href); } catch { return null; }
  }

  function sameOrigin(value) {
    const u = safeURL(value);
    return Boolean(u && u.origin === ORIGIN);
  }

  function isInterestingPath(path) {
    return /(?:api|graphql|admin|auth|login|oauth|token|session|user|account|profile|upload|file|import|payment|billing|checkout|settings|internal)/i.test(path);
  }

  function normalizeEndpointPath(path) {
    if (!path) return '/';
    return path
      .replace(/\/[0-9]{1,16}(?=\/|$)/g, '/{numeric-id}')
      .replace(/\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?=\/|$)/gi, '/{uuid}')
      .replace(/\/[0-9a-f]{24}(?=\/|$)/gi, '/{object-id}')
      .replace(/\/[A-Za-z0-9_-]{28,}(?=\/|$)/g, '/{opaque-id}');
  }

  function endpointKey(method, url) {
    const parsed = safeURL(url);
    if (!parsed) return `${String(method || 'GET').toUpperCase()} INVALID`;
    return [String(method || 'GET').toUpperCase(), parsed.origin, normalizeEndpointPath(parsed.pathname)].join(' ');
  }

  function redact(text) {
    return safeString(text, 4000)
      .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
      .replace(/([?&](?:token|access_token|api_key|apikey|secret|password)=)[^&\s]+/gi, '$1[REDACTED]');
  }

  function contentType(headers) {
    if (!headers) return '';
    try {
      if (typeof Headers !== 'undefined' && headers instanceof Headers) return headers.get('content-type') || '';
      const key = Object.keys(headers).find((k) => k.toLowerCase() === 'content-type');
      return key ? headers[key] : '';
    } catch { return ''; }
  }

  function getEntropy(str) {
    if (!str || str.length < CONFIG.entropyMinLength) return 0;
    const freq = {};
    for (const c of str) freq[c] = (freq[c] || 0) + 1;
    let entropy = 0;
    for (const c in freq) {
      const p = freq[c] / str.length;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  function classifyParameter(name) {
    const lower = String(name).toLowerCase();
    if (/(?:token|secret|password|authorization|api[_-]?key)/i.test(lower)) return 'CREDENTIAL';
    if (/(?:url|uri|redirect|return|next|dest|destination|callback|target|proxy|host)/i.test(lower)) return 'URL_OR_REDIRECT';
    if (/(?:id|user|account|owner|profile|role)/i.test(lower)) return 'RESOURCE_OR_AUTHZ';
    if (/(?:file|path|filename|upload|import)/i.test(lower)) return 'FILE_OR_PATH';
    return 'GENERAL';
  }

  function jsonShape(value, depth = 0) {
    if (depth > 5) return 'depth';
    if (value === null) return 'null';
    if (Array.isArray(value)) return { type: 'array', length: value.length, item: value.length ? jsonShape(value[0], depth + 1) : 'empty' };
    if (typeof value === 'object') {
      const result = {};
      Object.keys(value).slice(0, 100).sort().forEach((k) => { result[k] = jsonShape(value[k], depth + 1); });
      return result;
    }
    return typeof value;
  }

  function fingerprintResponse(body, status, headers) {
    const text = safeString(body, CONFIG.maxResponseBytes);
    let parsed = null;
    try { parsed = JSON.parse(text); } catch { parsed = null; }
    return {
      status,
      contentType: contentType(headers),
      length: text.length,
      sizeBucket: Math.floor(text.length / 500) * 500,
      prefixHash: hashString(text.slice(0, 2000)),
      json: parsed !== null ? {
        shape: jsonShape(parsed),
        topLevelKeys: typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed) ? Object.keys(parsed).slice(0, 100) : [],
      } : null,
    };
  }

  // Call stack at the point of invocation, minus DEVRECON's own hook frames.
  function captureInitiator() {
    const stack = new Error().stack || '';
    return stack.split('\n').slice(1)
      .filter((line) => line.trim() && !/devrecon|captureInitiator/i.test(line))
      .slice(0, 6)
      .map((line) => line.trim());
  }

  // Read at most `max` characters of a response body without waiting for the
  // stream to finish, so long-lived responses never pile up in memory.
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

  /* ============================================================================
   * BINARY MAX HEAP (priority queue)
   * ============================================================================ */
  class MaxHeap {
    constructor() { this.items = []; this.sequence = 0; }
    get size() { return this.items.length; }
    compare(a, b) { return a.priority !== b.priority ? a.priority > b.priority : a.sequence < b.sequence; }
    enqueue(value, priority = 0) {
      if (this.items.length >= CONFIG.queueLimit) return false;
      const node = { value, priority, sequence: this.sequence++ };
      this.items.push(node);
      let index = this.items.length - 1;
      while (index > 0) {
        const parent = Math.floor((index - 1) / 2);
        if (this.compare(this.items[parent], node)) break;
        this.items[index] = this.items[parent];
        index = parent;
      }
      this.items[index] = node;
      return true;
    }
    dequeue() {
      if (!this.items.length) return null;
      const root = this.items[0];
      const last = this.items.pop();
      if (this.items.length) {
        let index = 0;
        while (true) {
          const left = index * 2 + 1, right = index * 2 + 2;
          let largest = index;
          if (left < this.items.length && this.compare(this.items[left], this.items[largest])) largest = left;
          if (right < this.items.length && this.compare(this.items[right], this.items[largest])) largest = right;
          if (largest === index) break;
          this.items[index] = this.items[largest];
          index = largest;
        }
        this.items[index] = last;
      }
      return root;
    }
    clear() { this.items.length = 0; }
  }

  // Fixed-size FIFO for the runtime taint correlator.
  class RingBuffer {
    constructor(capacity) { this.capacity = capacity; this.items = []; }
    push(item) { this.items.push(item); if (this.items.length > this.capacity) this.items.shift(); }
    recentWithin(nowTs, windowMs) {
      const out = [];
      for (let i = this.items.length - 1; i >= 0; i--) {
        const item = this.items[i];
        if (nowTs - item.ts > windowMs) break;
        out.push(item);
      }
      return out;
    }
    all() { return [...this.items]; }
  }

  /* ============================================================================
   * OBSERVATION STORE — facts, NOT vulnerabilities
   * ============================================================================ */
  class ObservationStore {
    constructor() { this.items = new Map(); this.byType = new Map(); this.byTarget = new Map(); }
    add(observation) {
      const canonical = hashString(JSON.stringify([observation.type, observation.target, observation.evidence]));
      if (this.items.has(`OBS-${canonical}`)) return this.items.get(`OBS-${canonical}`);
      if (this.items.size >= CONFIG.maxObservations) return null;
      const item = { id: `OBS-${canonical}`, timestamp: timestamp(), ...observation };
      this.items.set(item.id, item);
      if (!this.byType.has(item.type)) this.byType.set(item.type, new Set());
      this.byType.get(item.type).add(item.id);
      if (item.target) {
        if (!this.byTarget.has(item.target)) this.byTarget.set(item.target, new Set());
        this.byTarget.get(item.target).add(item.id);
      }
      return item;
    }
    get(id) { return this.items.get(id); }
    type(t) { return [...(this.byType.get(t) || [])].map((id) => this.items.get(id)); }
    target(t) { return [...(this.byTarget.get(t) || [])].map((id) => this.items.get(id)); }
    all() { return [...this.items.values()]; }
  }

  /* ============================================================================
   * KNOWLEDGE GRAPH
   * ============================================================================ */
  class KnowledgeGraph {
    constructor() {
      this.nodes = new Map(); this.edges = new Map();
      this.outgoing = new Map(); this.incoming = new Map();
    }
    addNode(type, key, metadata = {}) {
      const id = `${type}:${key}`;
      if (this.nodes.size >= CONFIG.maxGraphNodes && !this.nodes.has(id)) return null;
      if (!this.nodes.has(id)) {
        this.nodes.set(id, { id, type, key, metadata: { ...metadata }, createdAt: timestamp(), updatedAt: timestamp() });
      } else {
        const node = this.nodes.get(id);
        Object.assign(node.metadata, metadata);
        node.updatedAt = timestamp();
      }
      return this.nodes.get(id);
    }
    addEdge(from, relation, to, metadata = {}) {
      if (!from || !to) return null;
      const id = hashString(`${from}|${relation}|${to}`);
      if (this.edges.has(id)) return this.edges.get(id);
      if (this.edges.size >= CONFIG.maxGraphEdges) return null;
      const edge = { id, from, relation, to, metadata, createdAt: timestamp() };
      this.edges.set(id, edge);
      if (!this.outgoing.has(from)) this.outgoing.set(from, new Set());
      if (!this.incoming.has(to)) this.incoming.set(to, new Set());
      this.outgoing.get(from).add(id);
      this.incoming.get(to).add(id);
      return edge;
    }
    neighbors(nodeId, relation = null) {
      const out = [];
      for (const edgeId of this.outgoing.get(nodeId) || []) {
        const edge = this.edges.get(edgeId);
        if (!edge) continue;
        if (relation && edge.relation !== relation) continue;
        out.push(edge);
      }
      return out;
    }
    endpoint(method, url, metadata = {}) {
      const parsed = safeURL(url);
      if (!parsed) return null;
      return this.addNode('ENDPOINT', endpointKey(method, url), {
        method: String(method || 'GET').toUpperCase(),
        origin: parsed.origin, path: parsed.pathname,
        template: normalizeEndpointPath(parsed.pathname), ...metadata,
      });
    }
    script(url, metadata = {}) { return this.addNode('SCRIPT', url, { url, ...metadata }); }
    parameter(name, metadata = {}) { return this.addNode('PARAMETER', name, { name, ...metadata }); }
    technology(name, metadata = {}) { return this.addNode('TECHNOLOGY', name, { name, ...metadata }); }
  }

  /* ============================================================================
   * FINDING STORE
   * Key = type | endpoint | parameter | source, so give distinct findings of
   * the same type a distinct `parameter` (header name, sink@offset, ...).
   * ============================================================================ */
  class FindingStore {
    constructor() { this.items = new Map(); }
    canonicalKey(input) { return hashString([input.type, input.endpoint || '', input.parameter || '', input.source || ''].join('|')); }
    add(input) {
      const key = this.canonicalKey(input);
      if (this.items.has(key)) {
        const existing = this.items.get(key);
        existing.confidence = Math.max(existing.confidence, input.confidence || 0);
        existing.evidence = [...new Set([...existing.evidence, ...(input.evidence || [])])].slice(-CONFIG.maxEvidencePerFinding);
        existing.updatedAt = timestamp();
        return existing;
      }
      if (this.items.size >= CONFIG.maxFindings) return null;
      const finding = {
        id: `FND-${key}`, createdAt: timestamp(), updatedAt: timestamp(),
        type: input.type || 'UNKNOWN', title: input.title || input.type || 'Security observation',
        owasp: input.owasp || null, severity: input.severity || 'INFO',
        confidence: clamp(input.confidence || 0, 0, 1),
        endpoint: input.endpoint || null, parameter: input.parameter || null, source: input.source || null,
        evidence: [...(input.evidence || [])].slice(0, CONFIG.maxEvidencePerFinding),
        description: input.description || '', remediation: input.remediation || '',
      };
      this.items.set(key, finding);
      return finding;
    }
    all() { return [...this.items.values()]; }
  }

  /* ============================================================================
   * GLOBAL STATE
   * ============================================================================ */
  const STATE = {
    startedAt: timestamp(), stopped: false,
    queue: new MaxHeap(), observations: new ObservationStore(), graph: new KnowledgeGraph(), findings: new FindingStore(),
    scripts: new Map(), requests: [], websockets: [], technologies: new Map(), responseFingerprints: new Map(),
    storage: { local: {}, session: {}, cookies: [] },
    taintBuffer: new RingBuffer(CONFIG.taintRingBufferSize), memorySamples: [],
    statistics: {
      scriptsDiscovered: 0, scriptsAnalyzed: 0, requestsObserved: 0, websocketObserved: 0,
      endpointsDiscovered: 0, parametersDiscovered: 0, observations: 0, findings: 0,
      technologies: 0, sourceMaps: 0, entropyCandidates: 0, longTasks: 0, taintFlows: 0,
      memorySamples: 0, astModulesAnalyzed: 0, astTaintFlows: 0,
    },
    // Everything that must be undone by stop().
    restore: { fetch: null, xhrOpen: null, xhrSend: null, WebSocket: null, taint: [], observers: [], timers: [] },
  };

  function observe(type, target, evidence, metadata = {}) {
    const item = STATE.observations.add({ type, target, evidence, ...metadata });
    STATE.statistics.observations = STATE.observations.items.size;
    return item;
  }

  /* ============================================================================
   * PRIORITY MODEL
   * ============================================================================ */
  function scriptPriority(url) {
    let score = 10;
    const path = safeURL(url)?.pathname || url;
    if (/(?:main|app|index|bundle|entry)/i.test(path)) score += 15;
    if (/(?:runtime|chunk)/i.test(path)) score += 8;
    if (/(?:admin|auth|account|user|payment|upload|graphql)/i.test(path)) score += 25;
    return score;
  }

  function endpointPriority(method, path) {
    let score = 10;
    if (/(?:auth|login|oauth|token|session)/i.test(path)) score += 30;
    if (/(?:admin|management|internal)/i.test(path)) score += 35;
    if (/(?:user|account|profile)/i.test(path)) score += 20;
    if (/(?:upload|file|import)/i.test(path)) score += 25;
    if (/(?:payment|billing|checkout)/i.test(path)) score += 30;
    if (/graphql/i.test(path)) score += 20;
    if (/[?&](?:id|user|account|role|url|path|redirect|next)=/i.test(path)) score += 15;
    if (String(method).toUpperCase() !== 'GET') score += 5;
    return score;
  }

  /* ============================================================================
   * STATIC ANALYZERS (regex pass — fast, first line, framework-aware)
   * ============================================================================ */
  const SECRET_PATTERNS = [
    { type: 'AWS_ACCESS_KEY_CANDIDATE', regex: /\bAKIA[0-9A-Z]{16}\b/g, confidence: 0.85 },
    { type: 'GOOGLE_API_KEY_CANDIDATE', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g, confidence: 0.75 },
    { type: 'STRIPE_LIVE_KEY_CANDIDATE', regex: /\bsk_live_[A-Za-z0-9]{16,}\b/g, confidence: 0.90 },
    { type: 'PRIVATE_KEY_MARKER', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g, confidence: 0.95 },
    { type: 'JWT_CANDIDATE', regex: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g, confidence: 0.70 },
    { type: 'GITHUB_TOKEN', regex: /\bgh[pousr]_[A-Za-z0-9]{36,255}\b/g, confidence: 0.90 },
    { type: 'SLACK_WEBHOOK', regex: /https:\/\/hooks\.slack\.com\/services\/[A-Za-z0-9/]+/g, confidence: 0.85 },
    { type: 'DATABASE_URL', regex: /(?:mongodb(?:\+srv)?|postgres|mysql|redis|amqp):\/\/[^\s"'<>]{10,}/g, confidence: 0.90 },
  ];

  function scanSecrets(text, source) {
    for (const rule of SECRET_PATTERNS) {
      const matches = text.match(rule.regex) || [];
      for (const match of matches.slice(0, 10)) {
        observe('SECRET_CANDIDATE', source, '[REDACTED]', { detector: rule.type, confidence: rule.confidence, sampleHash: hashString(match) });
        STATE.statistics.entropyCandidates++;
        STATE.findings.add({
          type: rule.type, title: rule.type.replace(/_/g, ' '), owasp: 'A02',
          severity: rule.confidence >= 0.9 ? 'HIGH' : 'MEDIUM', confidence: rule.confidence, source,
          parameter: hashString(match),
          evidence: [`Pattern: ${rule.type}`, `Source hash: ${hashString(source)}`, 'Value redacted'],
          description: 'A credential-like value was identified in client-delivered source. Requires verification.',
          remediation: 'Do not embed credentials client-side. Rotate if exposed.',
        });
      }
    }

    const tokenRegex = /["'`]([A-Za-z0-9+/_=-]{24,})["'`]/g;
    let match, count = 0;
    while ((match = tokenRegex.exec(text)) && count < 20) {
      const candidate = match[1];
      if (candidate.length > 4096) continue;
      const entropy = getEntropy(candidate);
      if (entropy >= CONFIG.entropyThreshold) {
        observe('HIGH_ENTROPY_STRING', source, '[REDACTED]', { entropy: Number(entropy.toFixed(3)), length: candidate.length, hash: hashString(candidate) });
        STATE.statistics.entropyCandidates++;
        count++;
      }
    }
  }

  const ENDPOINT_REGEXES = [
    /["'`]((?:\/api\/)[A-Za-z0-9_./:{}?&=%@~+\-]+)["'`]/gi,
    /["'`]((?:\/graphql)[A-Za-z0-9_./:{}?&=%@~+\-]*)["'`]/gi,
    /["'`]((?:\/admin|\/administrator|\/management|\/internal)[A-Za-z0-9_./:{}?&=%@~+\-]*)["'`]/gi,
    /["'`]((?:\/(?:auth|login|logout|signin|oauth|token|session))[A-Za-z0-9_./:{}?&=%@~+\-]*)["'`]/gi,
  ];

  // Words that, when found in a function name on a request's initiator stack,
  // suggest the request is gated by client-side logic.
  const DECISION_WORDS = new Set([
    'valid', 'validate', 'validation', 'check', 'verify', 'permission', 'role', 'admin',
    'price', 'discount', 'amount', 'calc', 'calculate', 'sign', 'hash', 'encrypt', 'auth', 'authorize',
  ]);

  function decisionFunctionNames(stack) {
    const hits = [];
    for (const line of stack || []) {
      const m = line.match(/at\s+(?:async\s+)?(?:new\s+)?([A-Za-z_$][\w$.]*)/);
      if (!m) continue;
      const words = m[1].replace(/([a-z0-9])([A-Z])/g, '$1 $2').split(/[\s._$]+/).map((w) => w.toLowerCase());
      if (words.some((w) => DECISION_WORDS.has(w))) hits.push(m[1]);
    }
    return hits;
  }

  function discoverEndpoint(raw, source) {
    const url = safeURL(raw);
    if (!url) return;
    if (CONFIG.sameOriginOnly && url.origin !== ORIGIN) return;
    const existed = STATE.graph.nodes.has(`ENDPOINT:${endpointKey('UNKNOWN', url.href)}`);
    const node = STATE.graph.endpoint('UNKNOWN', url.href, { discoveredBy: source });
    if (!node) return;
    if (!existed) STATE.statistics.endpointsDiscovered++;
    observe('JS_ENDPOINT', node.id, redact(raw), { source, normalized: normalizeEndpointPath(url.pathname) });
    STATE.queue.enqueue({ type: 'ENDPOINT', url: url.href }, endpointPriority('UNKNOWN', url.pathname));
    for (const [name] of url.searchParams) {
      const parameter = STATE.graph.parameter(`${node.id}:${name}`, { name, valueClass: classifyParameter(name) });
      STATE.graph.addEdge(node.id, 'USES_PARAMETER', parameter?.id);
      STATE.statistics.parametersDiscovered++;
      observe('QUERY_PARAMETER', parameter?.id, { name, valueClass: classifyParameter(name) });
    }
  }

  function analyzeEndpoints(text, source) {
    for (const regex of ENDPOINT_REGEXES) {
      let match;
      while ((match = regex.exec(text))) discoverEndpoint(match[1], source);
    }
    const genericFetchRegex = /\b(?:fetch|axios\.(?:get|post|put|patch|delete)|XMLHttpRequest)\s*\(\s*["'`]([^"'`]+)["'`]/gi;
    let match;
    while ((match = genericFetchRegex.exec(text))) discoverEndpoint(match[1], source);
  }

  const SINK_RULES = [
    { type: 'DOM_SINK_INNERHTML', regex: /\.\s*innerHTML\s*=/g, confidence: 0.45 },
    { type: 'DOM_SINK_OUTERHTML', regex: /\.\s*outerHTML\s*=/g, confidence: 0.45 },
    { type: 'DOM_SINK_INSERTADJACENTHTML', regex: /\.insertAdjacentHTML\s*\(/g, confidence: 0.50 },
    { type: 'DOM_SINK_DOCUMENT_WRITE', regex: /document\.write(?:ln)?\s*\(/g, confidence: 0.50 },
    { type: 'CODE_EXECUTION_EVAL', regex: /\beval\s*\(/g, confidence: 0.55 },
    { type: 'CODE_EXECUTION_FUNCTION', regex: /\bnew\s+Function\s*\(/g, confidence: 0.55 },
    { type: 'DYNAMIC_SCRIPT_CREATION', regex: /createElement\s*\(\s*["']script["']\s*\)/gi, confidence: 0.40 },
    { type: 'POSTMESSAGE_USAGE', regex: /\.postMessage\s*\(/g, confidence: 0.30 },
  ];

  const SOURCE_RULES = [
    { type: 'SOURCE_LOCATION', regex: /\blocation\.(?:href|search|hash|pathname)\b/g },
    { type: 'SOURCE_URLSEARCHPARAMS', regex: /\bnew\s+URLSearchParams\s*\(/g },
    { type: 'SOURCE_DOCUMENT_REFERRER', regex: /\bdocument\.referrer\b/g },
    { type: 'SOURCE_POSTMESSAGE_EVENT', regex: /\bMessageEvent\b|\bevent\.data\b/g },
    { type: 'SOURCE_STORAGE', regex: /\b(?:localStorage|sessionStorage)\.(?:getItem|setItem|removeItem)\b/g },
  ];

  function analyzeSourcesAndSinks(text, source) {
    for (const rule of SOURCE_RULES) {
      const matches = text.match(rule.regex) || [];
      if (matches.length) observe(rule.type, source, { occurrences: matches.length });
    }
    for (const rule of SINK_RULES) {
      const matches = text.match(rule.regex) || [];
      if (!matches.length) continue;
      const sinkNode = STATE.graph.addNode('DOM_SINK', `${source}:${rule.type}`, { source, sink: rule.type, occurrences: matches.length });
      const scriptNode = STATE.graph.script(source);
      STATE.graph.addEdge(scriptNode?.id, 'CONTAINS', sinkNode?.id);
      observe(rule.type, sinkNode?.id, { occurrences: matches.length }, { confidence: rule.confidence });
    }
    if (/dangerouslySetInnerHTML/i.test(text)) observe('REACT_HTML_SINK', source, 'dangerouslySetInnerHTML');
    if (/v-html\s*[:=]/i.test(text)) observe('VUE_HTML_SINK', source, 'v-html');
    if (/bypassSecurityTrustHtml/i.test(text)) observe('ANGULAR_TRUST_BYPASS', source, 'bypassSecurityTrustHtml');
    if (/window\.open\s*\(/i.test(text)) observe('WINDOW_OPEN_USAGE', source, 'window.open');
  }

  const TECHNOLOGY_SIGNATURES = [
    { name: 'React', globals: ['React', 'ReactDOM'], regex: /\breact(?:-dom)?@?[\s/_-]*([0-9]+\.[0-9]+\.[0-9]+)/i },
    { name: 'Angular', globals: ['ng'], regex: /\b(?:angular|@angular\/core)[@/\s-]*([0-9]+\.[0-9]+\.[0-9]+)/i },
    { name: 'Vue', globals: ['Vue'], regex: /\bvue(?:\.js)?[@/\s-]*([0-9]+\.[0-9]+\.[0-9]+)/i },
    { name: 'jQuery', globals: ['jQuery', '$'], regex: /\bjquery[-@/]?([0-9]+\.[0-9]+\.[0-9]+)/i },
    { name: 'Next.js', globals: ['__NEXT_DATA__'], regex: /_next\//i },
    { name: 'Webpack', globals: [], regex: /webpackJsonp|webpackChunk|__webpack_require__/i },
    { name: 'Vite', globals: [], regex: /\/@vite\/client|vite\/dist/i },
  ];

  function fingerprintTechnologies(text, source) {
    for (const sig of TECHNOLOGY_SIGNATURES) {
      let detected = false;
      for (const g of sig.globals) { try { if (g in window) { detected = true; break; } } catch {} }
      if (!detected && sig.regex && sig.regex.test(text)) detected = true;
      if (!detected) continue;
      const node = STATE.graph.technology(sig.name, { source });
      STATE.technologies.set(sig.name, { name: sig.name, source, detectedAt: timestamp() });
      STATE.statistics.technologies = STATE.technologies.size;
      observe('TECHNOLOGY', node?.id, { technology: sig.name, source });
    }
  }

  function detectSourceMap(text, source) {
    const match = text.match(/[#@]\s*sourceMappingURL\s*=\s*([^\s]+)/i);
    if (!match) return;
    const raw = match[1].trim();
    const mapURL = safeURL(raw, source) || safeURL(`${source}.map`);
    observe('SOURCE_MAP_REFERENCE', source, { reference: raw });
    if (mapURL) {
      STATE.statistics.sourceMaps++;
      STATE.queue.enqueue({ type: 'SOURCE_MAP', url: mapURL.href, source }, 40);
    }
  }

  function analyzeJavaScript(text, source) {
    if (!text) return;
    const limited = text.slice(0, CONFIG.maxScriptBytes);
    scanSecrets(limited, source);
    analyzeEndpoints(limited, source);
    analyzeSourcesAndSinks(limited, source);
    fingerprintTechnologies(limited, source);
    detectSourceMap(limited, source);
  }

  /* ============================================================================
   * SCRIPT / SOURCE MAP FETCH + ANALYSIS
   * ============================================================================ */
  async function analyzeScript(url) {
    if (STATE.scripts.has(url) && STATE.scripts.get(url).analyzed) return;
    if (!sameOrigin(url)) return;
    if (STATE.scripts.size >= CONFIG.maxScripts) return;

    try {
      const response = await STATE.restore.fetch(url, { method: 'GET', credentials: 'same-origin', cache: 'no-store' });
      if (!response.ok) return;
      const type = response.headers.get('content-type') || '';
      if (type && !/javascript|ecmascript|text\/plain/i.test(type)) return;
      const text = (await response.text()).slice(0, CONFIG.maxScriptBytes);

      const node = STATE.graph.script(url, { contentType: type, bytes: text.length });
      STATE.scripts.set(url, { url, analyzed: true, bytes: text.length, text });
      STATE.statistics.scriptsAnalyzed++;
      observe('SCRIPT_ANALYZED', node?.id, { url, bytes: text.length });

      analyzeJavaScript(text, url);
    } catch (error) {
      observe('SCRIPT_ANALYSIS_ERROR', url, { error: safeString(error, 500) });
    }
  }

  async function analyzeSourceMap(url, source) {
    if (!sameOrigin(url)) return;
    try {
      const response = await STATE.restore.fetch(url, { method: 'GET', credentials: 'same-origin', cache: 'no-store' });
      if (!response.ok) return;
      const text = (await response.text()).slice(0, CONFIG.maxScriptBytes);
      let map;
      try { map = JSON.parse(text); } catch { return; }
      if (!map || !Array.isArray(map.sources)) return;
      const node = STATE.graph.addNode('SOURCE_MAP', url, { source });
      observe('SOURCE_MAP_FOUND', node?.id, { sources: map.sources.slice(0, 100) });
      for (const original of map.sources.slice(0, 200)) {
        if (/(?:auth|admin|api|internal|secret|config|password|token|payment)/i.test(original)) {
          observe('INTERESTING_SOURCE_MAP_PATH', url, { source: original });
        }
      }
    } catch {}
  }

  /* ============================================================================
   * SCRIPT / INLINE SCRIPT DISCOVERY
   * ============================================================================ */
  function discoverScripts() {
    const scripts = new Set();
    document.querySelectorAll('script[src]').forEach((script) => {
      const url = safeURL(script.src);
      if (url && (!CONFIG.sameOriginOnly || url.origin === ORIGIN)) scripts.add(url.href);
    });
    performance.getEntriesByType('resource').forEach((entry) => {
      if (entry.initiatorType !== 'script') return;
      const url = safeURL(entry.name);
      if (url && (!CONFIG.sameOriginOnly || url.origin === ORIGIN)) scripts.add(url.href);
    });
    STATE.statistics.scriptsDiscovered = scripts.size;
    for (const url of [...scripts].slice(0, CONFIG.maxScripts)) {
      STATE.queue.enqueue({ type: 'SCRIPT', url }, scriptPriority(url));
    }
    return scripts;
  }

  function discoverInlineScripts() {
    document.querySelectorAll('script:not([src])').forEach((script, index) => {
      const text = script.textContent || '';
      if (text.trim().length < 20) return;
      const source = `inline-script:${index}`;
      STATE.scripts.set(source, { url: source, inline: true, text });
      const node = STATE.graph.script(source, { inline: true, length: text.length });
      observe('INLINE_SCRIPT', node?.id, { length: text.length });
      analyzeJavaScript(text, source);
    });
  }

  /* ============================================================================
   * STORAGE / DOM INSPECTION
   * ============================================================================ */
  function inspectStorage() {
    try {
      for (const key of Object.keys(localStorage)) {
        STATE.storage.local[key] = '[PRESENT]';
        observe('LOCAL_STORAGE_KEY', key, { key, valuePresent: true });
        if (/(?:token|auth|session|jwt|secret|password|credential)/i.test(key)) {
          STATE.findings.add({
            type: 'SENSITIVE_STORAGE_KEY', title: 'Potential sensitive value stored in localStorage', owasp: 'A07',
            severity: 'LOW', confidence: 0.55, source: 'localStorage', parameter: key, evidence: [`Key: ${key}`],
            description: 'A storage key appears authentication- or credential-related.',
            remediation: 'Review whether the value needs browser-readable storage; prefer protected session mechanisms.',
          });
        }
      }
    } catch { observe('STORAGE_ACCESS_ERROR', 'localStorage', 'Access unavailable'); }

    try {
      for (const key of Object.keys(sessionStorage)) {
        STATE.storage.session[key] = '[PRESENT]';
        observe('SESSION_STORAGE_KEY', key, { key, valuePresent: true });
      }
    } catch { observe('STORAGE_ACCESS_ERROR', 'sessionStorage', 'Access unavailable'); }

    try {
      STATE.storage.cookies = document.cookie.split(';').map((x) => x.trim().split('=')[0]).filter(Boolean);
      for (const cookie of STATE.storage.cookies) observe('DOCUMENT_COOKIE', cookie, { name: cookie });
    } catch {}
  }

  function inspectDOM() {
    const selectors = ['form', 'input', 'textarea', 'select', '[contenteditable="true"]', 'a[href]', '[onclick]'];
    for (const selector of selectors) {
      document.querySelectorAll(selector).forEach((element) => {
        const tag = element.tagName?.toLowerCase();
        if (tag === 'form') {
          observe('FORM', location.href, { method: element.method || 'GET', action: element.action || location.href });
        }
        if (tag === 'input' || tag === 'textarea' || tag === 'select') {
          const name = element.name || element.id || '';
          if (name) observe('INPUT_FIELD', name, { type: element.type || tag, name });
        }
        if (tag === 'a') {
          const href = element.href;
          if (href && sameOrigin(href) && isInterestingPath(safeURL(href)?.pathname || '')) {
            observe('INTERESTING_LINK', redact(href), { href: redact(href) });
            discoverEndpoint(href, 'DOM');
          }
        }
      });
    }
  }

  let domObserver = null;
  function installDOMObserver() {
    if (domObserver) return;
    domObserver = new MutationObserver((mutations) => {
      if (mutations.some((m) => m.addedNodes && m.addedNodes.length)) inspectDOM();
    });
    domObserver.observe(document.documentElement || document, { childList: true, subtree: true });
  }

  const errorListeners = [];
  function installErrorObservers() {
    const onError = (event) => {
      observe('JAVASCRIPT_ERROR', location.href, { message: safeString(event.message, 500), source: event.filename || null, line: event.lineno || null });
    };
    const onRejection = (event) => {
      observe('UNHANDLED_PROMISE_REJECTION', location.href, { reason: safeString(event.reason, 500) });
    };
    window.addEventListener('error', onError);
    window.addEventListener('unhandledrejection', onRejection);
    errorListeners.push(['error', onError], ['unhandledrejection', onRejection]);
  }

  /* ============================================================================
   * RESPONSE ANALYSIS (PII / secrets / stack traces in response bodies)
   * ============================================================================ */
  const RESPONSE_PATTERNS = [
    { type: 'PII_EMAIL', regex: /\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b/gi, severity: 'LOW' },
    { type: 'JWT_RESPONSE_CANDIDATE', regex: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g, severity: 'MEDIUM' },
    { type: 'PRIVATE_KEY_RESPONSE_CANDIDATE', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g, severity: 'HIGH' },
    { type: 'STACK_TRACE_RESPONSE', regex: /(?:Traceback \(most recent call last\)|at\s+[A-Za-z0-9_$]+\.[A-Za-z0-9_$]+\s*\(|Exception in thread|Stack trace:)/i, severity: 'LOW' },
  ];

  function analyzeResponse(body, url, endpointId) {
    const text = safeString(body, CONFIG.maxResponseBytes);
    for (const rule of RESPONSE_PATTERNS) {
      const matches = text.match(rule.regex) || [];
      if (!matches.length) continue;
      observe('RESPONSE_DATA_PATTERN', endpointId, { type: rule.type, occurrences: matches.length });
      if (rule.type === 'PRIVATE_KEY_RESPONSE_CANDIDATE') {
        STATE.findings.add({
          type: rule.type, title: 'Private-key material candidate in response', owasp: 'A02', severity: 'HIGH', confidence: 0.90,
          endpoint: url, evidence: ['Private-key marker detected in response'],
          description: 'Sensitive cryptographic material appears to have been returned to the browser.',
          remediation: 'Review whether the key material is intended for client exposure and rotate it if secret.',
        });
      }
    }
  }

  const SECURITY_HEADERS = ['content-security-policy', 'strict-transport-security', 'x-content-type-options', 'referrer-policy', 'permissions-policy', 'cross-origin-opener-policy', 'cross-origin-resource-policy'];

  function analyzeSecurityHeaders(headers, url) {
    if (!headers) return;
    const present = new Set();
    try {
      if (typeof Headers !== 'undefined' && headers instanceof Headers) headers.forEach((_, name) => present.add(name.toLowerCase()));
      else Object.keys(headers).forEach((name) => present.add(name.toLowerCase()));
    } catch { return; }
    for (const header of SECURITY_HEADERS) if (!present.has(header)) observe('MISSING_SECURITY_HEADER', url, { header });
  }

  /* ============================================================================
   * PERFORMANCE OBSERVERS
   * ============================================================================ */
  function addPerfObserver(options, handler) {
    try {
      const po = new PerformanceObserver(handler);
      po.observe(options);
      STATE.restore.observers.push(po);
    } catch {}
  }

  function initPerformanceObserver() {
    if (typeof PerformanceObserver === 'undefined') { observe('PERF_OBSERVER_UNAVAILABLE', 'browser', {}, { confidence: 1 }); return; }

    addPerfObserver({ type: 'longtask', buffered: true }, (list) => {
      for (const entry of list.getEntries()) {
        if (entry.duration < CONFIG.longTaskThresholdMs) continue;
        STATE.statistics.longTasks++;
        observe('LONG_TASK', 'main-thread', {
          duration: entry.duration.toFixed(1), startTime: entry.startTime.toFixed(1),
          attribution: (entry.attribution || []).map((a) => a.name).filter(Boolean),
        }, { confidence: 0.3, severity: 'INFO' });
      }
    });

    addPerfObserver({ type: 'resource', buffered: true }, (list) => {
      for (const entry of list.getEntries()) {
        const url = safeURL(entry.name);
        if (!url || (CONFIG.sameOriginOnly && url.origin !== ORIGIN)) continue;
        if (STATE.requests.some((r) => r.url === entry.name)) continue;
        observe('RESOURCE_TIMING_ONLY', endpointKey('GET', entry.name), {
          initiatorType: entry.initiatorType, transferSize: entry.transferSize || 0, duration: entry.duration.toFixed(1),
        }, { confidence: 0.5 });
      }
    });

    addPerfObserver({ type: 'measure', buffered: true }, (list) => {
      for (const entry of list.getEntries()) {
        observe('CUSTOM_PERF_MARK', entry.name, { entryType: entry.entryType, duration: entry.duration ? entry.duration.toFixed(1) : null }, { confidence: 0.4 });
      }
    });
  }

  /* ============================================================================
   * RUNTIME TAINT CORRELATION
   * Two evidence streams:
   *   1. Hooked source reads (cookie, URLSearchParams, storage) logged to a
   *      ring buffer, then matched against sink writes within a short window.
   *   2. "Ambient" URL sources (hash, search values, referrer, window.name)
   *      compared directly against every sink write, because location.* getters
   *      cannot be hooked.
   * ============================================================================ */
  function logSourceRead(type, value) {
    const text = String(value ?? '');
    if (!text) return;
    STATE.taintBuffer.push({ type, value: text.slice(0, 200), ts: performance.now(), stack: captureInitiator() });
  }

  let ambientCache = { href: null, items: [] };
  function ambientSources() {
    const href = location.href;
    if (ambientCache.href !== href) {
      const items = [];
      const add = (type, v) => {
        if (v && v.length >= CONFIG.ambientMinLength && !items.some((i) => i.value === v)) items.push({ type, value: v.slice(0, 200) });
      };
      try {
        const hash = location.hash.slice(1);
        add('location.hash', hash);
        try { add('location.hash', decodeURIComponent(hash)); } catch {}
        for (const [, v] of new URLSearchParams(location.search)) add('location.search', v);
        add('document.referrer', document.referrer);
      } catch {}
      ambientCache = { href, items };
    }
    const out = [...ambientCache.items];
    try { if (window.name && window.name.length >= CONFIG.ambientMinLength) out.push({ type: 'window.name', value: window.name.slice(0, 200) }); } catch {}
    return out;
  }

  function recordTaintHit(src, sinkType, confirmed, deltaMs, markupLike) {
    STATE.statistics.taintFlows++;
    const observation = observe('RUNTIME_DATA_FLOW', `${src.type}->${sinkType}`, {
      source: src.type, sink: sinkType, confirmed,
      deltaMs: deltaMs === null ? null : Math.round(deltaMs), stack: src.stack,
    }, { confidence: confirmed ? 0.85 : 0.35, severity: confirmed ? 'HIGH' : 'MEDIUM', owasp: 'A03' });

    if (confirmed) {
      STATE.findings.add({
        type: 'CONFIRMED_DOM_XSS_FLOW', owasp: 'A03', endpoint: `${src.type}->${sinkType}`,
        severity: markupLike ? 'HIGH' : 'MEDIUM', confidence: markupLike ? 0.85 : 0.6,
        evidence: [observation?.id].filter(Boolean),
        description: 'A value read from a controllable source was observed inside a value written to an HTML/code sink.',
        remediation: `Sanitize/encode data from ${src.type} before writing to ${sinkType}. Prefer textContent or DOMPurify over raw HTML sinks.`,
      });
    }
  }

  function checkSinkAgainstTaint(sinkType, sinkValue) {
    const value = String(sinkValue ?? '');
    if (value.length < 4) return;
    const nowTs = performance.now();

    for (const src of STATE.taintBuffer.recentWithin(nowTs, CONFIG.taintWindowMs)) {
      const snippet = src.value.slice(0, 20);
      const confirmed = snippet.length >= 4 && value.includes(snippet);
      if (!confirmed && !CONFIG.reportUnconfirmedTaint) continue;
      recordTaintHit(src, sinkType, confirmed, nowTs - src.ts, /[<>"']/.test(snippet));
    }

    for (const amb of ambientSources()) {
      if (!value.includes(amb.value)) continue;
      recordTaintHit({ type: amb.type, value: amb.value, stack: captureInitiator() }, sinkType, true, null, /[<>"']/.test(amb.value));
    }
  }

  // Patching helpers: every patch registers its own undo for stop().
  function patchSetter(proto, prop, makeSetter) {
    const desc = Object.getOwnPropertyDescriptor(proto, prop);
    if (!desc || !desc.set || !desc.configurable) return false;
    try {
      Object.defineProperty(proto, prop, { ...desc, set: makeSetter(desc) });
      STATE.restore.taint.push(() => Object.defineProperty(proto, prop, desc));
      return true;
    } catch { return false; }
  }

  function patchGetter(proto, prop, onRead) {
    const desc = Object.getOwnPropertyDescriptor(proto, prop);
    if (!desc || !desc.get || !desc.configurable) return false;
    try {
      Object.defineProperty(proto, prop, { ...desc, get() { const v = desc.get.call(this); try { onRead(v); } catch {} return v; } });
      STATE.restore.taint.push(() => Object.defineProperty(proto, prop, desc));
      return true;
    } catch { return false; }
  }

  function patchMethod(proto, name, makeWrapper) {
    const original = proto && proto[name];
    if (typeof original !== 'function') return false;
    try {
      proto[name] = makeWrapper(original);
      STATE.restore.taint.push(() => { proto[name] = original; });
      return true;
    } catch { return false; }
  }

  function initTaintHooks() {
    for (const prop of ['innerHTML', 'outerHTML']) {
      patchSetter(Element.prototype, prop, (desc) => function (value) {
        try { checkSinkAgainstTaint(prop, value); } catch {}
        return desc.set.call(this, value);
      });
    }

    for (const fn of ['write', 'writeln']) {
      patchMethod(Document.prototype, fn, (original) => function (...args) {
        try { checkSinkAgainstTaint(`document.${fn}`, args.join('')); } catch {}
        return original.apply(this, args);
      });
    }

    patchMethod(Element.prototype, 'insertAdjacentHTML', (original) => function (position, html) {
      try { checkSinkAgainstTaint('insertAdjacentHTML', html); } catch {}
      return original.call(this, position, html);
    });

    // location.search / location.hash are [LegacyUnforgeable]: they live on the
    // instance, are non-configurable, and cannot be hooked. Covered by
    // ambientSources() above and by the AST pass instead.
    patchGetter(Document.prototype, 'cookie', (v) => logSourceRead('document.cookie', v));

    for (const name of ['get', 'getAll']) {
      patchMethod(URLSearchParams.prototype, name, (original) => function (...args) {
        const result = original.apply(this, args);
        try { logSourceRead('URLSearchParams.' + name, Array.isArray(result) ? result.join(',') : result); } catch {}
        return result;
      });
    }

    // Must patch the prototype: assigning localStorage.getItem = fn does not
    // replace the method on a Storage instance.
    patchMethod(Storage.prototype, 'getItem', (original) => function (key) {
      const v = original.call(this, key);
      try {
        let name = 'storage';
        try { name = this === window.localStorage ? 'localStorage' : this === window.sessionStorage ? 'sessionStorage' : 'storage'; } catch {}
        logSourceRead(name, v);
      } catch {}
      return v;
    });
  }

  /* ============================================================================
   * MEMORY PRESSURE MODULE — heap size deltas only (Chrome: performance.memory)
   * ============================================================================ */
  function sampleMemory(label) {
    if (!performance.memory) return null;
    const sample = {
      label, ts: timestamp(),
      usedMB: +(performance.memory.usedJSHeapSize / 1048576).toFixed(2),
      totalMB: +(performance.memory.totalJSHeapSize / 1048576).toFixed(2),
      limitMB: +(performance.memory.jsHeapSizeLimit / 1048576).toFixed(2),
    };
    STATE.memorySamples.push(sample);
    STATE.statistics.memorySamples = STATE.memorySamples.length;
    observe('MEMORY_SAMPLE', label, sample, { confidence: 0.2 });
    return sample;
  }

  async function watchForLeak(actionFn, cycles = 5, settleMs = 200) {
    const samples = [];
    for (let i = 0; i < cycles; i++) {
      await actionFn();
      await sleep(settleMs);
      const s = sampleMemory(`leak-watch-cycle-${i}`);
      if (s) samples.push(s.usedMB);
    }
    const growth = samples.length > 1 ? samples[samples.length - 1] - samples[0] : 0;
    if (growth > 1) {
      observe('POSSIBLE_MEMORY_LEAK', 'repeated-action', { growthMB: growth.toFixed(2), samples }, { confidence: 0.5, severity: 'LOW', owasp: 'A05' });
    }
    return { samples, growthMB: growth };
  }

  function initMemorySampling() {
    if (!performance.memory) return;
    sampleMemory('baseline');
    STATE.restore.timers.push(setInterval(() => sampleMemory('interval'), CONFIG.memorySampleIntervalMs));
  }

  /* ============================================================================
   * NETWORK OBSERVATION — fetch / XHR / WebSocket hooks
   * Hooks never delay the page: response bodies are read from a clone,
   * asynchronously, with a size cap, and event streams are skipped.
   * ============================================================================ */
  function observeRequest(request) {
    const parsed = safeURL(request.url);
    if (!parsed) return;
    if (CONFIG.sameOriginOnly && parsed.origin !== ORIGIN) return;

    STATE.statistics.requestsObserved++;
    if (STATE.requests.length < CONFIG.maxRequests) STATE.requests.push(request);

    const endpoint = STATE.graph.endpoint(request.method, request.url, { status: request.status, contentType: request.contentType });
    if (!endpoint) return;

    observe('NETWORK_REQUEST', endpoint.id, {
      method: request.method, url: redact(request.url), status: request.status,
      normalized: endpoint.metadata.template, initiatorStack: request.initiatorStack || [],
    });

    analyzeSecurityHeaders(request.responseHeaders, request.url);

    if (request.responseBody) {
      const fp = fingerprintResponse(request.responseBody, request.status, request.responseHeaders);
      STATE.responseFingerprints.set(endpoint.id, fp);
      observe('RESPONSE_FINGERPRINT', endpoint.id, fp);
      analyzeResponse(request.responseBody, request.url, endpoint.id);
    }

    if (parsed.search) {
      for (const [name] of parsed.searchParams) {
        const parameter = STATE.graph.parameter(`${endpoint.id}:${name}`, { name, classification: classifyParameter(name) });
        STATE.graph.addEdge(endpoint.id, 'USES_PARAMETER', parameter?.id);
        observe('REQUEST_PARAMETER', parameter?.id, { name, classification: classifyParameter(name) });
      }
    }

    if (request.responseHeaders?.['access-control-allow-origin'] === '*') {
      observe('CORS_WILDCARD', endpoint.id, { header: 'access-control-allow-origin: *' });
    }
    if (/[?&](token|api_key|apikey|secret|auth|access_token)=/i.test(request.url)) {
      observe('CREDENTIAL_IN_URL', endpoint.id, { url: redact(request.url) });
    }

    STATE.queue.enqueue({ type: 'ENDPOINT_CORRELATION', endpoint: endpoint.id }, endpointPriority(request.method, parsed.pathname + parsed.search));
  }

  function observeFetchResponse(response, meta) {
    const headers = {};
    response.headers.forEach((value, key) => { headers[key] = value; });
    const type = headers['content-type'] || '';
    const length = Number(headers['content-length'] || 0);
    const base = {
      method: meta.method, url: meta.url, status: response.status, elapsed: performance.now() - meta.started,
      contentType: type, responseHeaders: headers, initiatorStack: meta.initiatorStack,
    };

    const readable = /json|text|javascript|xml/i.test(type) && !/event-stream/i.test(type)
      && (!length || length <= CONFIG.maxResponseBytes * 4);
    if (!readable) { observeRequest({ ...base, responseBody: '' }); return; }

    let clone;
    try { clone = response.clone(); } catch { observeRequest({ ...base, responseBody: '' }); return; }
    readCapped(clone, CONFIG.maxResponseBytes)
      .then((responseBody) => observeRequest({ ...base, responseBody }))
      .catch(() => observeRequest({ ...base, responseBody: '' }));
  }

  function installFetchHook() {
    if (STATE.restore.fetch) return;
    const originalFetch = window.fetch;
    STATE.restore.fetch = originalFetch.bind(window);
    STATE.restore.fetchOriginal = originalFetch;

    window.fetch = function __devreconFetch(input, init) {
      // Never construct a Request here: that would consume the caller's body.
      let url = '', method = 'GET';
      try {
        const isRequest = typeof Request !== 'undefined' && input instanceof Request;
        url = new URL(isRequest ? input.url : String(input), location.href).href;
        method = String((init && init.method) || (isRequest && input.method) || 'GET').toUpperCase();
      } catch {}
      const initiatorStack = captureInitiator();
      const started = performance.now();

      const pending = originalFetch.apply(this, arguments);
      pending.then(
        (response) => { try { observeFetchResponse(response, { method, url, started, initiatorStack }); } catch {} },
        (error) => { try { observe('NETWORK_ERROR', url, { method, error: safeString(error, 500) }); } catch {} }
      );
      return pending;
    };
    LOG.ok('fetch observation installed');
  }

  function installXHRHook() {
    if (STATE.restore.xhrOpen) return;
    const proto = XMLHttpRequest.prototype;
    const open = proto.open;
    const send = proto.send;
    STATE.restore.xhrOpen = open;
    STATE.restore.xhrSend = send;

    proto.open = function __devreconOpen(method, url, ...rest) {
      this.__devrecon = { method: String(method || 'GET').toUpperCase(), url: safeURL(url)?.href || String(url) };
      return open.call(this, method, url, ...rest);
    };

    proto.send = function __devreconSend(body) {
      const xhr = this;
      const meta = xhr.__devrecon;
      if (meta) meta.initiatorStack = captureInitiator();
      const started = performance.now();

      xhr.addEventListener('loadend', function () {
        if (!meta) return;
        let responseBody = '';
        try {
          if ((xhr.responseType === '' || xhr.responseType === 'text') && typeof xhr.responseText === 'string') {
            responseBody = xhr.responseText.slice(0, CONFIG.maxResponseBytes);
          }
        } catch {}
        const headers = {};
        try {
          xhr.getAllResponseHeaders().trim().split(/\r?\n/).forEach((line) => {
            const idx = line.indexOf(':');
            if (idx <= 0) return;
            headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
          });
        } catch {}
        try {
          observeRequest({
            method: meta.method, url: meta.url, status: xhr.status, elapsed: performance.now() - started,
            contentType: headers['content-type'] || '', responseHeaders: headers, responseBody, initiatorStack: meta.initiatorStack,
          });
        } catch {}
      });

      return send.call(this, body);
    };
    LOG.ok('XMLHttpRequest observation installed');
  }

  function installWebSocketHook() {
    if (STATE.restore.WebSocket) return;
    const OriginalWebSocket = window.WebSocket;
    STATE.restore.WebSocket = OriginalWebSocket;

    function DevReconWebSocket(url, protocols) {
      const ws = protocols === undefined ? new OriginalWebSocket(url) : new OriginalWebSocket(url, protocols);
      const entry = { id: `WS-${hashString(String(url) + Date.now())}`, url: redact(url), createdAt: timestamp(), messages: [] };
      STATE.websockets.push(entry);
      STATE.statistics.websocketObserved++;
      observe('WEBSOCKET_CONNECTION', entry.id, { url: entry.url });

      const originalSend = ws.send.bind(ws);
      ws.send = function (data) {
        if (entry.messages.length < 200) entry.messages.push({ direction: 'outgoing', timestamp: timestamp(), type: typeof data, length: typeof data === 'string' ? data.length : undefined });
        observe('WEBSOCKET_MESSAGE', entry.id, { direction: 'outgoing', length: typeof data === 'string' ? data.length : undefined });
        return originalSend(data);
      };

      ws.addEventListener('message', (event) => {
        const data = typeof event.data === 'string' ? event.data.slice(0, 500) : '';
        if (entry.messages.length < 200) entry.messages.push({ direction: 'incoming', timestamp: timestamp(), type: typeof event.data, length: typeof event.data === 'string' ? event.data.length : undefined });
        observe('WEBSOCKET_MESSAGE', entry.id, { direction: 'incoming', length: typeof event.data === 'string' ? event.data.length : undefined });
        // Store hashes and lengths only, never the secret-looking content itself.
        const jwt = data.match(/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/);
        if (jwt) observe('JWT_IN_WEBSOCKET', entry.id, { hash: hashString(jwt[0]), length: jwt[0].length });
        if (/password|passwd|secret|api[_-]?key|token/i.test(data)) observe('SENSITIVE_WEBSOCKET_DATA', entry.id, { messageHash: hashString(data), length: data.length });
      });

      return ws;
    }
    DevReconWebSocket.prototype = OriginalWebSocket.prototype;
    Object.defineProperties(DevReconWebSocket, {
      CONNECTING: { value: OriginalWebSocket.CONNECTING }, OPEN: { value: OriginalWebSocket.OPEN },
      CLOSING: { value: OriginalWebSocket.CLOSING }, CLOSED: { value: OriginalWebSocket.CLOSED },
    });
    window.WebSocket = DevReconWebSocket;
    LOG.ok('WebSocket observation installed');
  }

  function installAllHooks() {
    installFetchHook();
    installXHRHook();
    installWebSocketHook();
    installDOMObserver();
    installErrorObservers();
  }

  /* ============================================================================
   * AST MODULE — Acorn parser, module graph, scope-aware taint heuristic
   * Degrades gracefully: if the CDN load fails (CSP etc.) the regex analysis
   * above still ran. You can also hand in a parser yourself:
   *   devrecon.useParser(acornModule, acornWalkModule)
   * ============================================================================ */
  let acorn = null, acornWalk = null;

  async function loadAcorn() {
    try {
      acorn = await import(CONFIG.astCdnAcorn);
      acornWalk = await import(CONFIG.astCdnWalk);
      LOG.ok('Acorn loaded — AST mode active.');
      return true;
    } catch (err) {
      acorn = acornWalk = null;
      LOG.warn('Acorn failed to load (CSP or network) — regex-only mode. Use devrecon.useParser() to supply one.', err);
      return false;
    }
  }

  function useParser(acornModule, walkModule) {
    acorn = acornModule; acornWalk = walkModule;
    LOG.ok('Custom parser installed.');
    return !!(acorn && acornWalk);
  }

  function tryParse(source, url) {
    if (!acorn) return null;
    try {
      return acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'module', allowImportExportEverywhere: true, allowAwaitOutsideFunction: true, allowReturnOutsideFunction: true });
    } catch (e1) {
      try {
        return acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'script', allowAwaitOutsideFunction: true, allowReturnOutsideFunction: true });
      } catch (e2) {
        observe('AST_PARSE_ERROR', url, { message: String(e2).slice(0, 200) }, { confidence: 0.1 });
        return null;
      }
    }
  }

  function buildModuleGraph(ast, url) {
    if (!ast || !acornWalk) return;
    const moduleNode = STATE.graph.addNode('MODULE', url, { url });
    acornWalk.simple(ast, {
      ImportDeclaration(node) {
        const source = node.source?.value;
        if (!source) return;
        const specifiers = (node.specifiers || []).map((s) => s.local?.name).filter(Boolean);
        observe('MODULE_IMPORT', moduleNode.id, { source, specifiers }, { confidence: 0.9 });
        STATE.graph.addEdge(moduleNode.id, 'IMPORTS', `MODULE:${source}`, { specifiers });
      },
      ExportNamedDeclaration(node) {
        const names = (node.specifiers || []).map((s) => s.exported?.name).filter(Boolean);
        if (names.length) observe('MODULE_EXPORT', moduleNode.id, { names }, { confidence: 0.7 });
      },
      ExportDefaultDeclaration() { observe('MODULE_EXPORT_DEFAULT', moduleNode.id, {}, { confidence: 0.6 }); },
      ImportExpression(node) {
        const arg = node.source;
        const literal = arg?.type === 'Literal' ? arg.value : '(dynamic)';
        observe('DYNAMIC_IMPORT', moduleNode.id, { target: literal }, { confidence: 0.6, severity: 'INFO' });
        STATE.graph.addEdge(moduleNode.id, 'DYNAMICALLY_IMPORTS', `MODULE:${literal}`);
      },
      CallExpression(node) {
        const calleeName = node.callee?.name || node.callee?.property?.name;
        if (calleeName === '__webpack_require__' || calleeName === 'require') {
          const arg = node.arguments?.[0];
          const value = arg?.type === 'Literal' ? arg.value : '(dynamic)';
          observe('MODULE_REQUIRE', moduleNode.id, { target: value }, { confidence: 0.5 });
        }
      },
    });
  }

  // ---- taint heuristic ------------------------------------------------------
  const GLOBAL_PREFIX = /^(?:(?:window|self|globalThis|top|parent)\.)+/;
  const SOURCE_MEMBER_PATTERNS = [
    /^(?:document\.)?location\.(?:search|hash|href|pathname)$/,
    /^document\.(?:cookie|referrer|URL|documentURI|baseURI)$/,
  ];
  const SOURCE_CALL_PATTERNS = [/^(?:localStorage|sessionStorage)\.getItem$/];
  const SINK_ASSIGN_PROPS = new Set(['innerHTML', 'outerHTML']);
  const SINK_CALL_PATTERNS = [/^document\.write(?:ln)?$/, /\.insertAdjacentHTML$/, /^eval$/, /^Function$/];
  const SANITIZER_CALL_PATTERN = /(?:^|\.)(?:sanitize|sanitizeHtml|escapeHtml|encodeURIComponent|encodeURI|escape)$/;

  function memberExprToString(node) {
    if (!node) return '';
    if (node.type === 'Identifier') return node.name;
    if (node.type === 'ThisExpression') return 'this';
    if (node.type === 'MemberExpression') {
      const obj = memberExprToString(node.object);
      const prop = node.computed ? '[]' : (node.property?.name || '');
      return obj ? `${obj}.${prop}` : prop;
    }
    if (node.type === 'CallExpression' || node.type === 'NewExpression') return memberExprToString(node.callee);
    return '';
  }
  const stripGlobals = (s) => s.replace(GLOBAL_PREFIX, '');

  function isSourceMember(node) {
    if (node.type !== 'MemberExpression') return false;
    const raw = memberExprToString(node);
    return raw === 'window.name' || SOURCE_MEMBER_PATTERNS.some((p) => p.test(stripGlobals(raw)));
  }
  function isSourceCall(node) {
    if (node.type !== 'CallExpression') return false;
    return SOURCE_CALL_PATTERNS.some((p) => p.test(stripGlobals(memberExprToString(node.callee))));
  }
  function isSanitizerCall(node) {
    if (node.type !== 'CallExpression') return false;
    return SANITIZER_CALL_PATTERN.test(memberExprToString(node.callee));
  }

  function collectPatternNames(pattern, out = []) {
    if (!pattern) return out;
    switch (pattern.type) {
      case 'Identifier': out.push(pattern.name); break;
      case 'ObjectPattern': for (const p of pattern.properties) collectPatternNames(p.type === 'RestElement' ? p.argument : p.value, out); break;
      case 'ArrayPattern': for (const e of pattern.elements) collectPatternNames(e, out); break;
      case 'AssignmentPattern': collectPatternNames(pattern.left, out); break;
      case 'RestElement': collectPatternNames(pattern.argument, out); break;
    }
    return out;
  }

  // Does evaluating `node` yield attacker-influenced data, given the currently
  // tainted variable names?
  function exprIsTainted(node, tainted) {
    if (!node) return false;
    switch (node.type) {
      case 'Identifier': return tainted.has(node.name);
      case 'MemberExpression':
        if (isSourceMember(node)) return true;
        return exprIsTainted(node.object, tainted) || (node.computed && exprIsTainted(node.property, tainted));
      case 'CallExpression':
      case 'NewExpression': {
        if (isSanitizerCall(node)) return false;
        if (isSourceCall(node)) return true;
        const viaReceiver = node.callee?.type === 'MemberExpression' && exprIsTainted(node.callee.object, tainted);
        return viaReceiver || (node.arguments || []).some((a) => exprIsTainted(a, tainted));
      }
      case 'BinaryExpression':
      case 'LogicalExpression': return exprIsTainted(node.left, tainted) || exprIsTainted(node.right, tainted);
      case 'ConditionalExpression': return exprIsTainted(node.consequent, tainted) || exprIsTainted(node.alternate, tainted);
      case 'TemplateLiteral': return (node.expressions || []).some((e) => exprIsTainted(e, tainted));
      case 'AwaitExpression':
      case 'UnaryExpression':
      case 'SpreadElement': return exprIsTainted(node.argument, tainted);
      case 'ArrayExpression': return (node.elements || []).some((e) => e && exprIsTainted(e, tainted));
      case 'SequenceExpression': return exprIsTainted(node.expressions[node.expressions.length - 1], tainted);
      case 'AssignmentExpression': return exprIsTainted(node.right, tainted);
      default: return false;
    }
  }

  function reportTaint(moduleUrl, sink, reason, offset, severity, confidence, type) {
    STATE.statistics.astTaintFlows++;
    const observation = observe('CONFIRMED_STATIC_TAINT_FLOW', moduleUrl, { sink, reason, offset }, { confidence, severity, owasp: 'A03' });
    STATE.findings.add({
      type, owasp: 'A03', endpoint: moduleUrl, parameter: `${sink}@${offset}`, severity, confidence,
      evidence: [observation?.id, `${sink} at offset ${offset}: ${reason}`].filter(Boolean),
      description: 'Name-based static taint heuristic. Treat as a candidate until confirmed at runtime.',
      remediation: `Confirm reachability (set a breakpoint at offset ${offset}). Sanitize before writing to HTML/code sinks or use textContent.`,
    });
  }

  // Recursive walk with a function-level scope: inner functions start from a
  // copy of the outer taint set minus their own parameters.
  function walkTaint(node, tainted, moduleUrl) {
    if (!node || typeof node.type !== 'string') return;

    switch (node.type) {
      case 'FunctionDeclaration':
      case 'FunctionExpression':
      case 'ArrowFunctionExpression': {
        const inner = new Set(tainted);
        for (const p of node.params || []) collectPatternNames(p).forEach((n) => inner.delete(n));
        walkTaint(node.body, inner, moduleUrl);
        return;
      }
      case 'VariableDeclarator':
        walkTaint(node.init, tainted, moduleUrl);
        if (node.init && exprIsTainted(node.init, tainted)) collectPatternNames(node.id).forEach((n) => tainted.add(n));
        return;
      case 'AssignmentExpression': {
        walkTaint(node.right, tainted, moduleUrl);
        walkTaint(node.left, tainted, moduleUrl);
        if (node.left.type === 'Identifier' && exprIsTainted(node.right, tainted)) tainted.add(node.left.name);
        if (node.left.type === 'MemberExpression' && !node.left.computed && SINK_ASSIGN_PROPS.has(node.left.property?.name)
            && exprIsTainted(node.right, tainted)) {
          reportTaint(moduleUrl, node.left.property.name, 'tainted value written to HTML sink', node.start, 'HIGH', 0.7, 'STATIC_DOM_XSS_CANDIDATE');
        }
        return;
      }
      case 'CallExpression':
      case 'NewExpression': {
        for (const key of ['callee', 'arguments']) {
          const child = node[key];
          if (Array.isArray(child)) child.forEach((c) => walkTaint(c, tainted, moduleUrl)); else walkTaint(child, tainted, moduleUrl);
        }
        const sinkName = stripGlobals(memberExprToString(node.callee));
        if (SINK_CALL_PATTERNS.some((p) => p.test(sinkName)) && (node.arguments || []).some((a) => exprIsTainted(a, tainted))) {
          const critical = sinkName === 'eval' || sinkName === 'Function';
          reportTaint(moduleUrl, sinkName, 'tainted value passed to sink call', node.start, critical ? 'CRITICAL' : 'HIGH', 0.65,
            critical ? 'STATIC_CODE_EXECUTION_CANDIDATE' : 'STATIC_DOM_XSS_CANDIDATE');
        }
        return;
      }
    }

    for (const key of Object.keys(node)) {
      if (key === 'type' || key === 'start' || key === 'end') continue;
      const child = node[key];
      if (Array.isArray(child)) { for (const c of child) if (c && typeof c.type === 'string') walkTaint(c, tainted, moduleUrl); }
      else if (child && typeof child.type === 'string') walkTaint(child, tainted, moduleUrl);
    }
  }

  function runTaintAnalysis(ast, url) {
    if (!ast) return;
    walkTaint(ast, new Set(), url);
  }

  async function runASTPass() {
    if (!acorn) { const ok = await loadAcorn(); if (!ok) return; }
    const entries = [...STATE.scripts.entries()].filter(([, v]) => v.text);
    LOG.info(`Running AST pass on ${entries.length} scripts...`);
    let processed = 0;
    for (const [url, meta] of entries) {
      try {
        const ast = tryParse(meta.text, url);
        if (ast) {
          buildModuleGraph(ast, url);
          runTaintAnalysis(ast, url);
          STATE.statistics.astModulesAnalyzed++;
        }
      } catch (e) { observe('AST_ANALYSIS_ERROR', url, { message: safeString(e, 200) }); }
      if (!CONFIG.keepScriptText) delete meta.text; // free memory: bundles can be megabytes
      processed++;
      if (processed % 4 === 0) await sleep(0);
    }
    LOG.ok('AST pass complete.');
  }

  /* ============================================================================
   * EVIDENCE CORRELATION ENGINE
   * ============================================================================ */
  function correlateDOMSecurity() {
    const sources = STATE.observations.type('SOURCE_LOCATION').length + STATE.observations.type('SOURCE_URLSEARCHPARAMS').length;
    const sinks = ['DOM_SINK_INNERHTML', 'DOM_SINK_OUTERHTML', 'DOM_SINK_INSERTADJACENTHTML', 'REACT_HTML_SINK', 'VUE_HTML_SINK', 'ANGULAR_TRUST_BYPASS']
      .reduce((sum, t) => sum + STATE.observations.type(t).length, 0);
    if (!sources || !sinks) return;
    const confidence = clamp(0.20 + (sources > 2 ? 0.15 : 0.05) + (sinks > 2 ? 0.15 : 0.05), 0, 1);
    STATE.findings.add({
      type: 'CLIENT_SIDE_DATAFLOW_REVIEW', owasp: 'A03', severity: 'INFO', confidence, source: 'JavaScript analysis',
      evidence: [`${sources} controllable-source observations`, `${sinks} DOM/code-sink observations`],
      description: 'Controllable browser data and security-sensitive sinks co-occur. Weaker than the taint findings — a wide-net hint, not a confirmed flow.',
      remediation: 'Trace actual data flow; prefer safe DOM APIs and contextual output encoding.',
    });
  }

  function correlateAccessControl() {
    for (const observation of STATE.observations.type('NETWORK_REQUEST')) {
      const endpoint = STATE.graph.nodes.get(observation.target);
      if (!endpoint) continue;
      const path = endpoint.metadata?.path || '';
      if (!/\/(?:admin|management|internal)\b/i.test(path)) continue;
      const related = STATE.observations.target(endpoint.id);
      const authEvidence = related.some((item) => item.evidence && /401|403|www-authenticate/i.test(JSON.stringify(item.evidence)));
      observe('HIGH_VALUE_ACCESS_CONTROL_SURFACE', endpoint.id, { path, authenticationEvidence: authEvidence });
      // Deliberately NOT promoted to a finding — existence of /admin isn't proof of missing auth.
    }
  }

  function correlateSensitiveParameters() {
    for (const observation of STATE.observations.type('REQUEST_PARAMETER')) {
      const c = observation.evidence?.classification;
      if (c === 'RESOURCE_OR_AUTHZ') observe('AUTHZ_PARAMETER', observation.target, observation.evidence);
      if (c === 'URL_OR_REDIRECT') observe('URL_CONTROL_PARAMETER', observation.target, observation.evidence);
      if (c === 'FILE_OR_PATH') observe('FILE_PATH_PARAMETER', observation.target, observation.evidence);
    }
  }

  function correlateSecurityHeaders() {
    const grouped = new Map();
    for (const item of STATE.observations.type('MISSING_SECURITY_HEADER')) {
      const header = item.evidence?.header;
      if (!header) continue;
      grouped.set(header, (grouped.get(header) || 0) + 1);
    }
    for (const [header, count] of grouped) {
      STATE.findings.add({
        type: 'MISSING_SECURITY_HEADER', title: `Security header not observed: ${header}`, owasp: 'A05',
        severity: header === 'strict-transport-security' ? 'LOW' : 'INFO', confidence: 0.60,
        endpoint: ORIGIN, parameter: header,
        evidence: [`Observed on ${count} response(s)`],
        description: 'Header not observed on responses inspected client-side. Absence here does not prove global absence.',
        remediation: 'Review the security-header policy at the appropriate deployment boundary.',
      });
    }
  }

  function correlateStorage() {
    const tokenKeys = Object.keys(STATE.storage.local).concat(Object.keys(STATE.storage.session))
      .filter((key) => /(?:token|jwt|auth|session|credential|secret)/i.test(key));
    if (tokenKeys.length) observe('CLIENT_AUTH_STORAGE', location.href, { keys: tokenKeys });
  }

  function correlateCORS() {
    for (const observation of STATE.observations.type('CORS_WILDCARD')) {
      STATE.findings.add({
        type: 'CORS_WILDCARD', owasp: 'A01', endpoint: observation.target, severity: 'MEDIUM', confidence: 0.8,
        evidence: [observation.id], remediation: 'Restrict CORS to specific origins. Avoid wildcard with credentials.',
      });
    }
  }

  // Requests whose initiator stack contains a decision-sounding function name
  // (validate / price / role / ...): candidates for client-side-only checks.
  function correlateClientDecidedRequests() {
    for (const request of STATE.observations.type('NETWORK_REQUEST')) {
      const names = decisionFunctionNames(request.evidence?.initiatorStack);
      if (!names.length) continue;
      const observation = observe('CLIENT_DECIDED_ENDPOINT', request.target, {
        url: request.evidence.url, method: request.evidence.method, functions: names,
      }, { confidence: 0.5, severity: 'MEDIUM', owasp: 'A01' });
      STATE.findings.add({
        type: 'CLIENT_SIDE_LOGIC_GATING_REQUEST', owasp: 'A01', endpoint: request.target, severity: 'MEDIUM', confidence: 0.5,
        evidence: [observation?.id, `Initiator functions: ${names.join(', ')}`].filter(Boolean),
        remediation: 'Verify this check is re-enforced server-side; client-side gating alone is bypassable by replaying the request directly.',
      });
    }
  }

  function runCorrelation() {
    correlateDOMSecurity();
    correlateAccessControl();
    correlateSensitiveParameters();
    correlateSecurityHeaders();
    correlateStorage();
    correlateCORS();
    correlateClientDecidedRequests();
    STATE.statistics.findings = STATE.findings.items.size;
  }

  /* ============================================================================
   * GRAPH RISK SCORING
   * ============================================================================ */
  function calculateNodeRisk() {
    const result = [];
    for (const node of STATE.graph.nodes.values()) {
      let score = 0;
      if (node.type === 'ENDPOINT') score += endpointPriority(node.metadata?.method || 'GET', node.metadata?.path || '');
      if (node.type === 'DOM_SINK') score += 20;
      if (node.type === 'SOURCE_MAP') score += 15;
      if (node.type === 'MODULE') score += 5;
      score += STATE.graph.neighbors(node.id).length * 2;
      result.push({ node: node.id, type: node.type, score });
    }
    return result.sort((a, b) => b.score - a.score).slice(0, 100);
  }

  function overallRisk() {
    const weights = { CRITICAL: 10, HIGH: 7, MEDIUM: 3, LOW: 1, INFO: 0.25 };
    let score = 0;
    for (const finding of STATE.findings.all()) score += (weights[finding.severity] || 0) * finding.confidence;
    let level = 'LOW';
    if (score >= 100) level = 'CRITICAL'; else if (score >= 50) level = 'HIGH'; else if (score >= 20) level = 'MEDIUM';
    return { score: Number(score.toFixed(2)), level };
  }

  // Heuristic (non-ML) sort key.
  const SEVERITY_WEIGHT = { CRITICAL: 40, HIGH: 25, MEDIUM: 12, LOW: 4, INFO: 1 };
  function priorityScore(finding) {
    let score = SEVERITY_WEIGHT[finding.severity] || 0;
    score += (finding.confidence || 0) * 30;
    if (/admin|internal|management/i.test(finding.endpoint || '')) score += 15;
    if (finding.type?.includes('CONFIRMED')) score += 10;
    if (finding.type?.includes('STATIC_') || finding.type?.includes('XSS')) score += 8;
    if ((finding.evidence?.length || 0) > 1) score += Math.min(finding.evidence.length, 5);
    return Math.round(score);
  }
  function prioritizedFindings() {
    runCorrelation(); // idempotent: keeps findings current with traffic seen since the last scan
    return STATE.findings.all().map((f) => ({ ...f, priorityScore: priorityScore(f) })).sort((a, b) => b.priorityScore - a.priorityScore);
  }

  /* ============================================================================
   * WORK QUEUE
   * ============================================================================ */
  async function processQueue() {
    let processed = 0;
    while (STATE.queue.size && !STATE.stopped) {
      const job = STATE.queue.dequeue();
      if (!job) break;
      const task = job.value;
      try {
        if (task.type === 'SCRIPT') await analyzeScript(task.url);
        if (task.type === 'SOURCE_MAP') await analyzeSourceMap(task.url, task.source);
        if (task.type === 'ENDPOINT_CORRELATION') observe('ENDPOINT_PRIORITIZED', task.endpoint, { queuePriority: job.priority });
      } catch (error) {
        observe('QUEUE_TASK_ERROR', task.type, { error: safeString(error, 500) });
      }
      processed++;
      if (processed % CONFIG.yieldEvery === 0) await sleep(0);
    }
    runCorrelation();
  }

  /* ============================================================================
   * REPORTING
   * ============================================================================ */
  function severityCounts() {
    const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
    for (const f of STATE.findings.all()) if (counts[f.severity] !== undefined) counts[f.severity]++;
    return counts;
  }

  function summary() {
    const counts = severityCounts();
    const risk = overallRisk();
    LOG.section(`DEVRECON v${VERSION}`);
    console.log('%cTarget', 'font-weight:bold', ORIGIN);
    console.log('%cDuration', 'font-weight:bold', `${((Date.now() - STARTED_AT) / 1000).toFixed(2)}s`);
    console.log('%cRisk', 'font-weight:bold', `${risk.level} (${risk.score})`);
    console.table({
      Scripts: STATE.statistics.scriptsAnalyzed, ASTModules: STATE.statistics.astModulesAnalyzed,
      Requests: STATE.statistics.requestsObserved, Endpoints: STATE.statistics.endpointsDiscovered,
      Parameters: STATE.statistics.parametersDiscovered, Observations: STATE.statistics.observations,
      Findings: STATE.statistics.findings, WebSockets: STATE.statistics.websocketObserved,
      Technologies: STATE.statistics.technologies, SourceMaps: STATE.statistics.sourceMaps,
      EntropyCandidates: STATE.statistics.entropyCandidates, LongTasks: STATE.statistics.longTasks,
      RuntimeTaintFlows: STATE.statistics.taintFlows, ASTTaintFlows: STATE.statistics.astTaintFlows,
      MemorySamples: STATE.statistics.memorySamples,
    });
    console.table(counts);
    if (STATE.memorySamples.length) {
      console.log('\nMemory (MB used):');
      console.table(STATE.memorySamples.map((s) => ({ label: s.label, usedMB: s.usedMB, totalMB: s.totalMB })));
    }
    LOG.end();
    return { version: VERSION, target: ORIGIN, timestamp: timestamp(), risk, counts, statistics: STATE.statistics };
  }

  function showFindings() {
    const findings = prioritizedFindings();
    console.table(findings.map((f) => ({
      Priority: f.priorityScore, Severity: f.severity, Confidence: f.confidence, OWASP: f.owasp,
      Type: f.type, Endpoint: f.endpoint, Evidence: (f.evidence || []).slice(0, 3).join(' | '),
    })));
    return findings;
  }

  function showGraph() {
    const nodes = [...STATE.graph.nodes.values()];
    const edges = [...STATE.graph.edges.values()];
    console.group('%cDEVRECON APPLICATION GRAPH', 'color:#00e5ff;font-weight:bold');
    console.log('Nodes:', nodes.length, 'Edges:', edges.length);
    console.table(nodes.map((n) => ({ ID: n.id, Type: n.type, Key: n.key })));
    console.table(edges.map((e) => ({ From: e.from, Relation: e.relation, To: e.to })));
    console.groupEnd();
    return { nodes, edges };
  }

  function buildReport() {
    return {
      schema: 'devrecon-unified', version: VERSION, target: ORIGIN, host: HOST, timestamp: timestamp(), config: CONFIG,
      summary: summary(), findings: prioritizedFindings(), observations: STATE.observations.all(),
      graph: { nodes: [...STATE.graph.nodes.values()], edges: [...STATE.graph.edges.values()] },
      scripts: [...STATE.scripts.values()].map((s) => ({ url: s.url, inline: !!s.inline, bytes: s.bytes || s.text?.length })),
      requests: STATE.requests.map((r) => ({ ...r, url: redact(r.url), responseBody: r.responseBody ? '[CAPTURED]' : undefined })),
      websockets: STATE.websockets.map((ws) => ({ id: ws.id, url: ws.url, createdAt: ws.createdAt, messageCount: ws.messages.length })),
      technologies: [...STATE.technologies.values()],
      storage: { local: Object.keys(STATE.storage.local), session: Object.keys(STATE.storage.session), cookies: STATE.storage.cookies },
      highRiskNodes: calculateNodeRisk(),
      memorySamples: STATE.memorySamples,
    };
  }

  function downloadJSON() {
    const report = buildReport();
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `devrecon-${HOST}-${Date.now()}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    LOG.ok(`Report downloaded: ${anchor.download}`);
    return report;
  }

  // Undo everything the tool installed, in the page it was installed on.
  function stop() {
    STATE.stopped = true;
    if (STATE.restore.fetchOriginal) { window.fetch = STATE.restore.fetchOriginal; STATE.restore.fetch = null; }
    if (STATE.restore.xhrOpen) {
      XMLHttpRequest.prototype.open = STATE.restore.xhrOpen;
      XMLHttpRequest.prototype.send = STATE.restore.xhrSend;
      STATE.restore.xhrOpen = STATE.restore.xhrSend = null;
    }
    if (STATE.restore.WebSocket) { window.WebSocket = STATE.restore.WebSocket; STATE.restore.WebSocket = null; }
    for (const undo of STATE.restore.taint.splice(0)) { try { undo(); } catch {} }
    for (const po of STATE.restore.observers.splice(0)) { try { po.disconnect(); } catch {} }
    for (const timer of STATE.restore.timers.splice(0)) clearInterval(timer);
    for (const [name, fn] of errorListeners.splice(0)) window.removeEventListener(name, fn);
    if (domObserver) { domObserver.disconnect(); domObserver = null; }
    LOG.ok('All hooks, observers and timers removed.');
  }

  async function rescan() {
    LOG.info('Running rescan...');
    STATE.stopped = false;
    discoverScripts();
    discoverInlineScripts();
    inspectStorage();
    inspectDOM();
    await processQueue();
    await runASTPass();
    runCorrelation();
    summary();
    return buildReport();
  }

  /* ============================================================================
   * PUBLIC API
   * ============================================================================ */
  window.devrecon = {
    version: VERSION, config: CONFIG, state: STATE,
    summary, report: buildReport, findings: showFindings, prioritizedFindings, graph: showGraph,
    rescan, stop, downloadJSON,
    observations: (type) => (type ? STATE.observations.type(type) : STATE.observations.all()),
    endpoints: () => [...STATE.graph.nodes.values()].filter((n) => n.type === 'ENDPOINT'),
    scripts: () => [...STATE.scripts.values()],
    technologies: () => [...STATE.technologies.values()],
    websockets: () => [...STATE.websockets],
    highRiskNodes: calculateNodeRisk,
    sampleMemory, watchForLeak,
    taintBuffer: () => STATE.taintBuffer.all(),
    loadAcorn, useParser, runASTPass, astAvailable: () => !!acorn,
  };

  /* ============================================================================
   * BOOT
   * ============================================================================ */
  LOG.section(`DEVRECON v${VERSION}`);
  console.log('%cUnified static + AST + runtime recon engine', 'color:#69ff47;font-weight:bold');
  console.log('Origin:', ORIGIN);
  console.log('Pipeline:', 'Discovery -> Regex -> AST/Taint -> Runtime Instrumentation -> Correlation -> Risk');
  LOG.end();

  installAllHooks();
  initPerformanceObserver();
  initTaintHooks();
  initMemorySampling();

  discoverScripts();
  discoverInlineScripts();
  inspectStorage();
  inspectDOM();

  await processQueue();   // regex pass — always runs, no external deps
  await runASTPass();     // AST pass — degrades gracefully if the CDN is blocked
  runCorrelation();       // re-run now that AST findings exist

  summary();

  LOG.ok('Initial scan complete. Runtime hooks are live; call devrecon.stop() to remove them.');
  console.log('%cAvailable API:', 'color:#00e5ff;font-weight:bold');
  console.log([
    'devrecon.summary()', 'devrecon.findings()  // priority-sorted', 'devrecon.graph()',
    'devrecon.endpoints()', 'devrecon.scripts()', 'devrecon.technologies()', 'devrecon.observations(type?)',
    'devrecon.highRiskNodes()', 'devrecon.rescan()', 'devrecon.report()', 'devrecon.downloadJSON()',
    'devrecon.watchForLeak(async () => { /* interact */ }, cycles)', 'devrecon.sampleMemory(label)',
    'devrecon.taintBuffer()', 'devrecon.useParser(acorn, acornWalk)', 'devrecon.stop()',
  ].join('\n'));

})();
