(async function ARCANUM_RECON_V8() {
  'use strict';

  /*
   * ================================================================
   * ARCANUM RECON v8.0.0 — Investigation Intelligence Engine
   * ================================================================
   *
   * Shift from "here's everything I found" to:
   *   "here's what matters, why, what evidence we have/ is missing,
   *    and what you should investigate next."
   *
   * Architecture:
   *
   *   Browser / JS / Network
   *           ↓
   *   Observation + Normalization
   *           ↓
   *   Security Knowledge Graph
   *   (endpoints, params, resources, responses, sinks…)
   *           ↓
   *   Correlation Engine
   *           ↓
   *   Hypothesis Engine
   *           ↓
   *   Evidence Tracker
   *           ↓
   *   Investigation Queue  ← ranked + explained
   *           ↓
   *   Evidence Bundles / Reporting
   *
   * Passive-first. Does NOT execute destructive payloads.
   * ================================================================
   */

  const VERSION = '8.0.0';
  const STARTED_AT = Date.now();
  const ORIGIN = location.origin;
  const HOST = location.host;

  const CONFIG = Object.freeze({
    sameOriginOnly: true,

    maxScripts: 350,
    maxScriptBytes: 8 * 1024 * 1024,
    maxRequests: 2000,
    maxResponseBytes: 512 * 1024,

    maxObservations: 18000,
    maxFindings: 3000,
    maxHypotheses: 1500,
    maxInvestigations: 400,
    maxEvidencePerItem: 40,

    maxGraphNodes: 18000,
    maxGraphEdges: 35000,
    queueLimit: 15000,

    entropyThreshold: 4.25,
    yieldEvery: 6,

    // Static limits
    maxCRUDEntries: 2500,
    maxPaths: 4000,
    maxFiles: 3000,
    maxParameters: 5000,

    parseDeepCRUD: true,
    parseDeepStatic: true,

    // Investigation
    minInvestigationScore: 18,
    noisePathPatterns: [
      /\.(css|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|map|js\.map)(\?|$)/i,
      /\/static\//i,
      /\/assets\//i,
      /\/_next\/static\//i,
      /\/chunks\//i,
      /\/dist\//i
    ]
  });

  /* ================================================================
   * LOGGING
   * ================================================================ */

  const LOG = {
    info(...a) { console.log('%c[ARCANUM]', 'color:#00e5ff;font-weight:bold', ...a); },
    ok(...a) { console.log('%c[ARCANUM OK]', 'color:#69ff47;font-weight:bold', ...a); },
    warn(...a) { console.warn('%c[ARCANUM]', 'color:#ffb300;font-weight:bold', ...a); },
    error(...a) { console.error('%c[ARCANUM]', 'color:#ff5252;font-weight:bold', ...a); },
    section(t) { console.group(`%c[ARCANUM] ${t}`, 'color:#00e5ff;font-weight:bold'); },
    end() { console.groupEnd(); }
  };

  /* ================================================================
   * UTILITIES
   * ================================================================ */

  function timestamp() { return new Date().toISOString(); }
  function sleep(ms) { return new Promise(r => setTimeout(r, ms)); }
  function clamp(v, min, max) { return Math.max(min, Math.min(max, v)); }

  function safeString(v, max = 1000) {
    try { return String(v).slice(0, max); } catch { return ''; }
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
    const url = safeURL(value);
    return Boolean(url && url.origin === ORIGIN);
  }

  function isInterestingPath(path) {
    return /(?:api|graphql|admin|auth|login|oauth|token|session|user|account|profile|upload|file|import|payment|billing|checkout|settings|internal|crud|rest|v[0-9]+|config|secret|private|dashboard|manage|role|permission)/i.test(path || '');
  }

  function isNoisePath(path) {
    if (!path) return true;
    return CONFIG.noisePathPatterns.some(re => re.test(path));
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
    return [
      String(method || 'GET').toUpperCase(),
      parsed.origin,
      normalizeEndpointPath(parsed.pathname)
    ].join(' ');
  }

  function redact(text) {
    return safeString(text, 4000)
      .replace(/Bearer\s+[A-Za-z0-9._~+/=-]+/gi, 'Bearer [REDACTED]')
      .replace(/([?&](?:token|access_token|api_key|apikey|secret|password)=)[^&\s]+/gi, '$1[REDACTED]');
  }

  function contentType(headers) {
    if (!headers) return '';
    try {
      if (headers instanceof Headers) return headers.get('content-type') || '';
      const key = Object.keys(headers).find(k => k.toLowerCase() === 'content-type');
      return key ? headers[key] : '';
    } catch { return ''; }
  }

  function normalizeMethod(raw) {
    if (!raw) return 'UNKNOWN';
    const m = String(raw).toUpperCase().trim();
    return ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS', 'TRACE'].includes(m) ? m : 'UNKNOWN';
  }

  function crudCategory(method) {
    const m = normalizeMethod(method);
    if (m === 'GET' || m === 'HEAD') return 'READ';
    if (m === 'POST') return 'CREATE';
    if (m === 'PUT' || m === 'PATCH') return 'UPDATE';
    if (m === 'DELETE') return 'DELETE';
    return 'OTHER';
  }

  function classifyFile(path) {
    const lower = String(path).toLowerCase();
    if (/\.(js|mjs|cjs|jsx|ts|tsx)(\?|$)/i.test(lower)) return 'SCRIPT';
    if (/\.(css|scss|sass|less)(\?|$)/i.test(lower)) return 'STYLESHEET';
    if (/\.(json|jsonc)(\?|$)/i.test(lower)) return 'DATA_JSON';
    if (/\.(map)(\?|$)/i.test(lower)) return 'SOURCE_MAP';
    if (/\.(html|htm)(\?|$)/i.test(lower)) return 'HTML';
    if (/\.(png|jpe?g|gif|svg|webp|ico|avif)(\?|$)/i.test(lower)) return 'IMAGE';
    if (/\.(woff2?|ttf|otf|eot)(\?|$)/i.test(lower)) return 'FONT';
    if (/\.(pdf|doc|docx|xls|xlsx|csv|zip|tar|gz)(\?|$)/i.test(lower)) return 'DOCUMENT_OR_ARCHIVE';
    if (/\.(env|config|conf|yml|yaml|toml|ini|xml)(\?|$)/i.test(lower)) return 'CONFIG';
    if (/\/(?:api|graphql|v[0-9]+)\//i.test(lower)) return 'API_LIKE';
    return 'OTHER';
  }

  function classifyParameter(name) {
    const lower = String(name).toLowerCase();
    if (/(?:token|secret|password|authorization|api[_-]?key|auth)/i.test(lower)) return 'CREDENTIAL';
    if (/(?:url|uri|redirect|return|next|dest|destination|callback|target|proxy|host|continue)/i.test(lower)) return 'URL_OR_REDIRECT';
    if (/(?:id|user|account|owner|profile|role|uid|uuid)/i.test(lower)) return 'RESOURCE_OR_AUTHZ';
    if (/(?:file|path|filename|upload|import|download)/i.test(lower)) return 'FILE_OR_PATH';
    if (/(?:page|limit|offset|size|sort|order|filter|q|query|search)/i.test(lower)) return 'PAGINATION_OR_FILTER';
    return 'GENERAL';
  }

  function extractResourceFamily(template) {
    if (!template) return null;
    // /users/{id}/settings → users
    // /api/v1/accounts/{id} → accounts
    const parts = template.replace(/^\//, '').split('/').filter(Boolean);
    if (!parts.length) return null;

    // Prefer the first non-version, non-api segment that looks like a resource
    for (const p of parts) {
      if (/^v[0-9]+$/i.test(p) || p === 'api' || p === 'rest' || p === 'graphql') continue;
      if (p.startsWith('{')) continue;
      return p.toLowerCase();
    }
    return parts[0]?.toLowerCase() || null;
  }

  function jsonShape(value, depth = 0) {
    if (depth > 4) return 'depth';
    if (value === null) return 'null';
    if (Array.isArray(value)) {
      return { type: 'array', length: value.length, item: value.length ? jsonShape(value[0], depth + 1) : 'empty' };
    }
    if (typeof value === 'object') {
      const result = {};
      Object.keys(value).slice(0, 40).sort().forEach(k => {
        result[k] = jsonShape(value[k], depth + 1);
      });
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
      prefixHash: hashString(text.slice(0, 1500)),
      json: parsed !== null ? {
        shape: jsonShape(parsed),
        topLevelKeys: (typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed))
          ? Object.keys(parsed).slice(0, 60)
          : []
      } : null
    };
  }

  /* ================================================================
   * MAX HEAP
   * ================================================================ */

  class MaxHeap {
    constructor() { this.items = []; this.sequence = 0; }
    get size() { return this.items.length; }
    compare(a, b) {
      if (a.priority !== b.priority) return a.priority > b.priority;
      return a.sequence < b.sequence;
    }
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
          const left = index * 2 + 1;
          const right = index * 2 + 2;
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

  /* ================================================================
   * STORES
   * ================================================================ */

  class ObservationStore {
    constructor() {
      this.items = new Map();
      this.byType = new Map();
      this.byTarget = new Map();
    }
    add(observation) {
      const canonical = hashString(JSON.stringify([observation.type, observation.target, observation.evidence]));
      if (this.items.has(canonical)) return this.items.get(canonical);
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
    type(t) { return [...(this.byType.get(t) || [])].map(id => this.items.get(id)); }
    target(t) { return [...(this.byTarget.get(t) || [])].map(id => this.items.get(id)); }
    all() { return [...this.items.values()]; }
  }

  class KnowledgeGraph {
    constructor() {
      this.nodes = new Map();
      this.edges = new Map();
      this.outgoing = new Map();
      this.incoming = new Map();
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
      const edges = [];
      for (const edgeId of this.outgoing.get(nodeId) || []) {
        const edge = this.edges.get(edgeId);
        if (!edge) continue;
        if (relation && edge.relation !== relation) continue;
        edges.push(edge);
      }
      return edges;
    }
    endpoint(method, url, metadata = {}) {
      const parsed = safeURL(url);
      if (!parsed) return null;
      const key = endpointKey(method, url);
      return this.addNode('ENDPOINT', key, {
        method: String(method || 'GET').toUpperCase(),
        origin: parsed.origin,
        path: parsed.pathname,
        template: normalizeEndpointPath(parsed.pathname),
        fullUrl: parsed.href,
        family: extractResourceFamily(normalizeEndpointPath(parsed.pathname)),
        ...metadata
      });
    }
    path(pathKey, metadata = {}) {
      return this.addNode('PATH', pathKey, { path: pathKey, family: extractResourceFamily(pathKey), ...metadata });
    }
    file(url, metadata = {}) {
      return this.addNode('FILE', url, { url, classification: classifyFile(url), ...metadata });
    }
    script(url, metadata = {}) {
      return this.addNode('SCRIPT', url, { url, ...metadata });
    }
    parameter(name, metadata = {}) {
      return this.addNode('PARAMETER', name, { name, ...metadata });
    }
    technology(name, metadata = {}) {
      return this.addNode('TECHNOLOGY', name, { name, ...metadata });
    }
    resource(family, metadata = {}) {
      return this.addNode('RESOURCE', family, { family, ...metadata });
    }
  }

  /* ================================================================
   * EVIDENCE LEVELS
   * ================================================================ */

  const EVIDENCE_LEVELS = {
    OBSERVED: 1,
    STATIC_REFERENCE: 2,
    RUNTIME_REFERENCE: 3,
    REQUEST_OBSERVED: 4,
    BEHAVIOR_REPRODUCED: 5,
    DIFFERENTIAL_BEHAVIOR: 6,
    SECURITY_PROPERTY_VIOLATED: 7
  };

  function evidenceLevelName(level) {
    return Object.keys(EVIDENCE_LEVELS).find(k => EVIDENCE_LEVELS[k] === level) || 'OBSERVED';
  }

  /* ================================================================
   * HYPOTHESIS + INVESTIGATION STORES
   * ================================================================ */

  class HypothesisStore {
    constructor() { this.items = new Map(); }

    canonical(input) {
      return hashString([input.type, input.target || '', input.endpoint || '', input.parameter || ''].join('|'));
    }

    add(input) {
      const key = this.canonical(input);
      if (this.items.has(key)) {
        const existing = this.items.get(key);
        existing.confidence = Math.max(existing.confidence, input.confidence || 0);
        existing.evidenceFor = [...new Set([...(existing.evidenceFor || []), ...(input.evidenceFor || [])])].slice(-CONFIG.maxEvidencePerItem);
        existing.evidenceAgainst = [...new Set([...(existing.evidenceAgainst || []), ...(input.evidenceAgainst || [])])].slice(-CONFIG.maxEvidencePerItem);
        existing.missingEvidence = [...new Set([...(existing.missingEvidence || []), ...(input.missingEvidence || [])])].slice(-20);
        existing.updatedAt = timestamp();
        if ((input.evidenceLevel || 0) > (existing.evidenceLevel || 0)) {
          existing.evidenceLevel = input.evidenceLevel;
        }
        return existing;
      }
      if (this.items.size >= CONFIG.maxHypotheses) return null;

      const hyp = {
        id: `HYP-${key}`,
        createdAt: timestamp(),
        updatedAt: timestamp(),
        type: input.type,
        title: input.title || input.type,
        target: input.target || null,
        endpoint: input.endpoint || null,
        parameter: input.parameter || null,
        resourceFamily: input.resourceFamily || null,
        confidence: clamp(input.confidence || 0.4, 0, 1),
        evidenceLevel: input.evidenceLevel || EVIDENCE_LEVELS.OBSERVED,
        evidenceFor: [...(input.evidenceFor || [])],
        evidenceAgainst: [...(input.evidenceAgainst || [])],
        missingEvidence: [...(input.missingEvidence || [])],
        suggestedChecks: [...(input.suggestedChecks || [])],
        whyInteresting: [...(input.whyInteresting || [])]
      };
      this.items.set(key, hyp);
      return hyp;
    }

    all() { return [...this.items.values()]; }
  }

  class InvestigationStore {
    constructor() { this.items = new Map(); }

    add(input) {
      const key = hashString([input.title, input.primaryTarget || ''].join('|'));
      if (this.items.has(key)) {
        const existing = this.items.get(key);
        existing.score = Math.max(existing.score, input.score || 0);
        existing.hypotheses = [...new Set([...(existing.hypotheses || []), ...(input.hypotheses || [])])];
        existing.whyInteresting = [...new Set([...(existing.whyInteresting || []), ...(input.whyInteresting || [])])];
        existing.updatedAt = timestamp();
        return existing;
      }
      if (this.items.size >= CONFIG.maxInvestigations) return null;

      const inv = {
        id: `INV-${key}`,
        createdAt: timestamp(),
        updatedAt: timestamp(),
        title: input.title,
        score: input.score || 0,
        rank: 0,
        primaryTarget: input.primaryTarget || null,
        resourceFamily: input.resourceFamily || null,
        relatedEndpoints: [...(input.relatedEndpoints || [])],
        hypotheses: [...(input.hypotheses || [])],
        whyInteresting: [...(input.whyInteresting || [])],
        evidenceLevel: input.evidenceLevel || EVIDENCE_LEVELS.OBSERVED,
        nextActions: [...(input.nextActions || [])],
        evidenceBundle: input.evidenceBundle || null
      };
      this.items.set(key, inv);
      return inv;
    }

    all() { return [...this.items.values()]; }

    ranked() {
      return this.all()
        .sort((a, b) => b.score - a.score)
        .map((item, idx) => ({ ...item, rank: idx + 1 }));
    }
  }

  /* ================================================================
   * GLOBAL STATE
   * ================================================================ */

  const STATE = {
    startedAt: timestamp(),
    stopped: false,

    queue: new MaxHeap(),
    observations: new ObservationStore(),
    graph: new KnowledgeGraph(),
    hypotheses: new HypothesisStore(),
    investigations: new InvestigationStore(),

    scripts: new Map(),
    requests: [],
    websockets: [],
    technologies: new Map(),
    responseFingerprints: new Map(),

    crud: new Map(),
    paths: new Map(),
    files: new Map(),
    parameters: new Map(),
    resources: new Map(), // family -> { endpoints, params, ... }

    storage: { local: {}, session: {}, cookies: [] },

    statistics: {
      scriptsDiscovered: 0,
      scriptsAnalyzed: 0,
      requestsObserved: 0,
      websocketObserved: 0,
      endpointsDiscovered: 0,
      parametersDiscovered: 0,
      observations: 0,
      hypotheses: 0,
      investigations: 0,
      technologies: 0,
      sourceMaps: 0,
      entropyCandidates: 0,
      crudEntries: 0,
      pathsDiscovered: 0,
      filesDiscovered: 0,
      resourcesDiscovered: 0
    },

    restore: { fetch: null, XMLHttpRequest: null, WebSocket: null }
  };

  function observe(type, target, evidence, metadata = {}) {
    const item = STATE.observations.add({ type, target, evidence, ...metadata });
    STATE.statistics.observations = STATE.observations.items.size;
    return item;
  }

  /* ================================================================
   * RESOURCE FAMILY HELPERS
   * ================================================================ */

  function ensureResource(family) {
    if (!family) return null;
    let res = STATE.resources.get(family);
    if (!res) {
      res = {
        family,
        endpoints: new Set(),
        templates: new Set(),
        parameters: new Set(),
        methods: new Set(),
        hasIdParam: false,
        hasStateChange: false,
        sensitiveLooking: false,
        firstSeen: timestamp(),
        lastSeen: timestamp()
      };
      STATE.resources.set(family, res);
      STATE.statistics.resourcesDiscovered = STATE.resources.size;
      STATE.graph.resource(family);
    }
    res.lastSeen = timestamp();
    return res;
  }

  /* ================================================================
   * REGISTRATION HELPERS (paths, files, params, CRUD)
   * ================================================================ */

  function registerPath({ path, source, method = 'UNKNOWN', confidence = 0.5, evidence = {} }) {
    if (!path || typeof path !== 'string') return null;
    let clean = path.trim();
    if (!clean.startsWith('/') && !/^https?:\/\//i.test(clean)) {
      if (!clean.includes('/') && clean.length < 3) return null;
    }
    if (isNoisePath(clean)) return null;

    const parsed = safeURL(clean);
    const pathname = parsed ? parsed.pathname : clean.split('?')[0].split('#')[0];
    const template = normalizeEndpointPath(pathname);
    const key = template;
    const family = extractResourceFamily(template);

    if (STATE.paths.size >= CONFIG.maxPaths && !STATE.paths.has(key)) return null;

    let entry = STATE.paths.get(key);
    if (!entry) {
      entry = {
        id: `PATH-${hashString(key)}`,
        path: pathname,
        template,
        family,
        methods: new Set(),
        sources: new Set(),
        parameters: new Set(),
        confidence: 0,
        count: 0,
        firstSeen: timestamp(),
        lastSeen: timestamp(),
        evidence: []
      };
      STATE.paths.set(key, entry);
      STATE.statistics.pathsDiscovered = STATE.paths.size;
    }

    entry.count += 1;
    entry.lastSeen = timestamp();
    entry.confidence = Math.max(entry.confidence, confidence);
    if (source) entry.sources.add(source);
    if (method && method !== 'UNKNOWN') entry.methods.add(normalizeMethod(method));
    if (evidence && Object.keys(evidence).length) {
      entry.evidence.push(evidence);
      if (entry.evidence.length > 8) entry.evidence = entry.evidence.slice(-8);
    }

    const pathNode = STATE.graph.path(key, { template, path: pathname, family });
    if (pathNode && source) {
      const scriptNode = STATE.graph.script(source);
      STATE.graph.addEdge(scriptNode?.id, 'REFERENCES_PATH', pathNode.id);
    }

    if (family) {
      const res = ensureResource(family);
      res.templates.add(template);
      if (method && method !== 'UNKNOWN') res.methods.add(normalizeMethod(method));
      if (/\{.*id.*\}|\{uuid\}|\{numeric-id\}|\{object-id\}|\{opaque-id\}/i.test(template)) {
        res.hasIdParam = true;
      }
    }

    observe('STATIC_PATH', pathNode?.id || key, { path: pathname, template, method, source, family }, { confidence });
    return entry;
  }

  function registerFile({ url, source, confidence = 0.55, evidence = {} }) {
    if (!url || typeof url !== 'string') return null;
    let clean = url.trim();
    if (clean.startsWith('data:') || clean.startsWith('blob:') || clean.startsWith('javascript:') || clean.length < 3) return null;

    const parsed = safeURL(clean);
    const key = parsed ? parsed.href : clean;

    if (STATE.files.size >= CONFIG.maxFiles && !STATE.files.has(key)) return null;

    let entry = STATE.files.get(key);
    if (!entry) {
      entry = {
        id: `FILE-${hashString(key)}`,
        url: key,
        path: parsed ? parsed.pathname : clean,
        classification: classifyFile(key),
        sources: new Set(),
        confidence: 0,
        count: 0,
        firstSeen: timestamp(),
        lastSeen: timestamp(),
        evidence: []
      };
      STATE.files.set(key, entry);
      STATE.statistics.filesDiscovered = STATE.files.size;
    }

    entry.count += 1;
    entry.lastSeen = timestamp();
    entry.confidence = Math.max(entry.confidence, confidence);
    if (source) entry.sources.add(source);
    if (evidence && Object.keys(evidence).length) {
      entry.evidence.push(evidence);
      if (entry.evidence.length > 6) entry.evidence = entry.evidence.slice(-6);
    }

    const fileNode = STATE.graph.file(key, { classification: entry.classification });
    if (fileNode && source) {
      const scriptNode = STATE.graph.script(source);
      STATE.graph.addEdge(scriptNode?.id, 'REFERENCES_FILE', fileNode.id);
    }

    observe('STATIC_FILE', fileNode?.id || key, { url: key, classification: entry.classification, source }, { confidence });
    return entry;
  }

  function registerParameter({ name, source, path = null, valueHint = null, confidence = 0.5 }) {
    if (!name || typeof name !== 'string') return null;
    const cleanName = String(name).trim();
    if (!cleanName || cleanName.length > 120) return null;

    const key = cleanName.toLowerCase();
    if (STATE.parameters.size >= CONFIG.maxParameters && !STATE.parameters.has(key)) return null;

    let entry = STATE.parameters.get(key);
    if (!entry) {
      entry = {
        id: `PARAM-${hashString(key)}`,
        name: cleanName,
        classification: classifyParameter(cleanName),
        sources: new Set(),
        paths: new Set(),
        valueHints: new Set(),
        confidence: 0,
        count: 0,
        firstSeen: timestamp(),
        lastSeen: timestamp()
      };
      STATE.parameters.set(key, entry);
      STATE.statistics.parametersDiscovered = STATE.parameters.size;
    }

    entry.count += 1;
    entry.lastSeen = timestamp();
    entry.confidence = Math.max(entry.confidence, confidence);
    if (source) entry.sources.add(source);
    if (path) entry.paths.add(path);
    if (valueHint) entry.valueHints.add(safeString(valueHint, 80));

    const paramNode = STATE.graph.parameter(cleanName, { classification: entry.classification });

    if (path) {
      const pathEntry = STATE.paths.get(normalizeEndpointPath(path));
      if (pathEntry) pathEntry.parameters.add(cleanName);

      const family = extractResourceFamily(normalizeEndpointPath(path));
      if (family) {
        const res = ensureResource(family);
        res.parameters.add(cleanName);
        if (entry.classification === 'RESOURCE_OR_AUTHZ') res.hasIdParam = true;
      }
    }

    observe('STATIC_PARAMETER', paramNode?.id || cleanName, {
      name: cleanName,
      classification: entry.classification,
      path,
      source
    }, { confidence });

    return entry;
  }

  function registerCRUD({ method, url, source, evidence = {}, confidence = 0.6 }) {
    const parsed = safeURL(url);
    if (!parsed) return null;
    if (CONFIG.sameOriginOnly && parsed.origin !== ORIGIN) return null;
    if (isNoisePath(parsed.pathname)) return null;

    const normalizedMethod = normalizeMethod(method);
    const template = normalizeEndpointPath(parsed.pathname);
    const key = `${normalizedMethod} ${parsed.origin}${template}`;
    const family = extractResourceFamily(template);

    if (STATE.crud.size >= CONFIG.maxCRUDEntries && !STATE.crud.has(key)) return null;

    let entry = STATE.crud.get(key);
    if (!entry) {
      entry = {
        id: `CRUD-${hashString(key)}`,
        method: normalizedMethod,
        category: crudCategory(normalizedMethod),
        origin: parsed.origin,
        path: parsed.pathname,
        template,
        family,
        fullUrlExample: parsed.href,
        sources: new Set(),
        evidence: [],
        confidence: 0,
        firstSeen: timestamp(),
        lastSeen: timestamp(),
        count: 0,
        responseFingerprints: []
      };
      STATE.crud.set(key, entry);
      STATE.statistics.crudEntries = STATE.crud.size;
      STATE.statistics.endpointsDiscovered++;
    }

    entry.count += 1;
    entry.lastSeen = timestamp();
    entry.confidence = Math.max(entry.confidence, confidence);
    if (source) entry.sources.add(source);
    if (evidence && Object.keys(evidence).length) {
      entry.evidence.push(evidence);
      if (entry.evidence.length > 10) entry.evidence = entry.evidence.slice(-10);
    }

    const endpointNode = STATE.graph.endpoint(normalizedMethod, parsed.href, {
      discoveredBy: source || 'unknown',
      category: entry.category,
      family
    });

    if (endpointNode && source) {
      const scriptNode = STATE.graph.script(source);
      STATE.graph.addEdge(scriptNode?.id, 'CALLS_ENDPOINT', endpointNode.id, { method: normalizedMethod });
    }

    registerPath({
      path: parsed.pathname,
      source,
      method: normalizedMethod,
      confidence,
      evidence: { from: 'crud' }
    });

    for (const [pname] of parsed.searchParams) {
      registerParameter({ name: pname, source, path: parsed.pathname, confidence: 0.7 });
    }

    if (family) {
      const res = ensureResource(family);
      res.endpoints.add(key);
      res.templates.add(template);
      res.methods.add(normalizedMethod);
      if (entry.category === 'CREATE' || entry.category === 'UPDATE' || entry.category === 'DELETE') {
        res.hasStateChange = true;
      }
    }

    observe('CRUD_ENDPOINT', endpointNode?.id || key, {
      method: normalizedMethod,
      category: entry.category,
      template,
      source,
      family
    }, { confidence });

    return entry;
  }

  /* ================================================================
   * PRIORITY HELPERS
   * ================================================================ */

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
    const m = normalizeMethod(method);
    if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(m)) score += 12;
    else if (m !== 'GET') score += 5;
    return score;
  }

  /* ================================================================
   * SCRIPT DISCOVERY + ANALYSIS (static focus kept from v7.2)
   * ================================================================ */

  function discoverScripts() {
    const scripts = new Set();
    document.querySelectorAll('script[src]').forEach(script => {
      const url = safeURL(script.src);
      if (!url) return;
      if (CONFIG.sameOriginOnly && url.origin !== ORIGIN) return;
      scripts.add(url.href);
    });
    if (true) {
      performance.getEntriesByType('resource').forEach(entry => {
        const url = safeURL(entry.name);
        if (!url) return;
        if (CONFIG.sameOriginOnly && url.origin !== ORIGIN) return;
        if (entry.initiatorType === 'script') scripts.add(url.href);
      });
    }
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

  const SECRET_PATTERNS = [
    { type: 'AWS_ACCESS_KEY_CANDIDATE', regex: /\bAKIA[0-9A-Z]{16}\b/g, confidence: 0.85 },
    { type: 'GOOGLE_API_KEY_CANDIDATE', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g, confidence: 0.75 },
    { type: 'STRIPE_LIVE_KEY_CANDIDATE', regex: /\bsk_live_[A-Za-z0-9]{16,}\b/g, confidence: 0.9 },
    { type: 'PRIVATE_KEY_MARKER', regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----/g, confidence: 0.95 },
    { type: 'JWT_CANDIDATE', regex: /\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\b/g, confidence: 0.7 },
    { type: 'GITHUB_TOKEN_CANDIDATE', regex: /\bghp_[A-Za-z0-9]{36}\b/g, confidence: 0.85 }
  ];

  function shannonEntropy(value) {
    if (!value || value.length < 8) return 0;
    const counts = new Map();
    for (const char of value) counts.set(char, (counts.get(char) || 0) + 1);
    let entropy = 0;
    for (const count of counts.values()) {
      const p = count / value.length;
      entropy -= p * Math.log2(p);
    }
    return entropy;
  }

  function scanSecrets(text, source) {
    for (const rule of SECRET_PATTERNS) {
      const matches = text.match(rule.regex) || [];
      for (const match of matches.slice(0, 8)) {
        observe('SECRET_CANDIDATE', source, '[REDACTED]', {
          detector: rule.type,
          confidence: rule.confidence,
          sampleHash: hashString(match)
        });
        STATE.statistics.entropyCandidates++;

        STATE.hypotheses.add({
          type: 'POTENTIAL_SENSITIVE_EXPOSURE',
          title: `Credential-like value in client JS (${rule.type})`,
          target: source,
          confidence: rule.confidence,
          evidenceLevel: EVIDENCE_LEVELS.STATIC_REFERENCE,
          evidenceFor: [`Pattern matched: ${rule.type}`, `Source: ${source}`],
          evidenceAgainst: ['May be a public/test key or placeholder'],
          missingEvidence: ['Confirm whether the value is secret and still valid'],
          suggestedChecks: ['Rotate if secret', 'Verify scope and whether it belongs in client code'],
          whyInteresting: ['High-entropy or well-known secret pattern found in delivered JavaScript']
        });
      }
    }

    const tokenRegex = /["'`]([A-Za-z0-9+/_=-]{24,})["'`]/g;
    let match, count = 0;
    while ((match = tokenRegex.exec(text)) && count < 15) {
      const candidate = match[1];
      if (candidate.length > 4096) continue;
      const entropy = shannonEntropy(candidate);
      if (entropy >= CONFIG.entropyThreshold) {
        observe('HIGH_ENTROPY_STRING', source, '[REDACTED]', {
          entropy: Number(entropy.toFixed(3)),
          length: candidate.length,
          hash: hashString(candidate)
        });
        STATE.statistics.entropyCandidates++;
        count++;
      }
    }
  }

  const PATH_REGEXES = [
    /["'`](\/(?:api|graphql|rest|v[0-9]+)\/[A-Za-z0-9_./:{}?&=%@~+\-]+)["'`]/gi,
    /["'`](\/(?:admin|administrator|management|internal|private|dashboard)[A-Za-z0-9_./:{}?&=%@~+\-]*)["'`]/gi,
    /["'`](\/(?:auth|login|logout|signin|signout|oauth|token|session|register|signup)[A-Za-z0-9_./:{}?&=%@~+\-]*)["'`]/gi,
    /["'`](\/[A-Za-z0-9._\-~]+(?:\/[A-Za-z0-9._\-~{}]+){1,8}\/?[A-Za-z0-9._\-~?&=%@+]*)["'`]/gi,
    /["'`](\.\.?\/[A-Za-z0-9._\-/{}?&=%@]+)["'`]/gi
  ];

  const FILE_REGEXES = [
    /["'`]((?:\/|\.\/|\.\.\/|https?:\/\/)[^"'`\s]+?\.(?:js|mjs|cjs|jsx|ts|tsx|css|scss|json|map|html|htm|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|pdf|csv|xml|yml|yaml|env|config)(?:\?[^"'`\s]*)?)["'`]/gi,
    /["'`]((?:\/_next\/|\/static\/|\/assets\/|\/chunks\/|\/dist\/)[^"'`\s]+)["'`]/gi,
    /sourceMappingURL\s*=\s*([^\s'"]+)/gi
  ];

  const PARAM_IN_PATH_REGEX = /[?&]([A-Za-z_][A-Za-z0-9_]{1,40})=/g;
  const PARAM_OBJECT_KEY_REGEX = /["'`]?(?:params|query|data|body|headers|searchParams)["'`]?\s*:\s*\{([^}]{0,400})\}/gi;
  const PARAM_KEY_VALUE_REGEX = /["'`]([A-Za-z_][A-Za-z0-9_]{1,40})["'`]\s*:/g;

  const CRUD_PATTERNS = [
    { name: 'fetch_options', regex: /\bfetch\s*\(\s*["'`]([^"'`]+)["'`]\s*,\s*\{[^}]*?\bmethod\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]/gis, methodIndex: 2, urlIndex: 1, confidence: 0.85 },
    { name: 'fetch_simple', regex: /\bfetch\s*\(\s*["'`]([^"'`]+)["'`]\s*(?:,|\))/gi, methodIndex: null, urlIndex: 1, defaultMethod: 'GET', confidence: 0.55 },
    { name: 'axios_verb', regex: /\baxios\.(get|post|put|patch|delete|head|options)\s*\(\s*["'`]([^"'`]+)["'`]/gi, methodIndex: 1, urlIndex: 2, confidence: 0.9 },
    { name: 'xhr_open', regex: /\.open\s*\(\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]\s*,\s*["'`]([^"'`]+)["'`]/gi, methodIndex: 1, urlIndex: 2, confidence: 0.9 },
    { name: 'generic_verb', regex: /\.(get|post|put|patch|delete)\s*\(\s*["'`]((?:\/|https?:\/\/)[^"'`]+)["'`]/gi, methodIndex: 1, urlIndex: 2, confidence: 0.65 },
    { name: 'object_method_url', regex: /\bmethod\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`][^}]{0,120}?\burl\s*:\s*["'`]([^"'`]+)["'`]/gis, methodIndex: 1, urlIndex: 2, confidence: 0.75 },
    { name: 'object_url_method', regex: /\burl\s*:\s*["'`]([^"'`]+)["'`][^}]{0,120}?\bmethod\s*:\s*["'`](GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)["'`]/gis, methodIndex: 2, urlIndex: 1, confidence: 0.75 }
  ];

  function extractParametersFromString(str, source, associatedPath = null) {
    if (!str) return;
    let m;
    const re = new RegExp(PARAM_IN_PATH_REGEX.source, 'g');
    while ((m = re.exec(str))) {
      registerParameter({ name: m[1], source, path: associatedPath, confidence: 0.65 });
    }
    const placeholderRe = /\{([A-Za-z_][A-Za-z0-9_]{1,40})\}|:([A-Za-z_][A-Za-z0-9_]{1,40})/g;
    while ((m = placeholderRe.exec(str))) {
      const name = m[1] || m[2];
      if (name) registerParameter({ name, source, path: associatedPath || str, confidence: 0.6 });
    }
  }

  function extractParametersFromObjects(text, source) {
    let match;
    const objRe = new RegExp(PARAM_OBJECT_KEY_REGEX.source, 'gi');
    while ((match = objRe.exec(text))) {
      const block = match[1] || '';
      let keyMatch;
      const keyRe = new RegExp(PARAM_KEY_VALUE_REGEX.source, 'g');
      while ((keyMatch = keyRe.exec(block))) {
        registerParameter({ name: keyMatch[1], source, confidence: 0.55 });
      }
    }
  }

  function analyzeStaticPathsAndFiles(text, source) {
    if (!CONFIG.parseDeepStatic) return;

    for (const regex of PATH_REGEXES) {
      const re = new RegExp(regex.source, regex.flags);
      let match;
      while ((match = re.exec(text))) {
        const raw = match[1];
        if (!raw || raw.length < 2) continue;
        if (raw.startsWith('//') && !raw.startsWith('///')) continue;
        if (isNoisePath(raw)) continue;

        registerPath({
          path: raw,
          source,
          confidence: isInterestingPath(raw) ? 0.7 : 0.45,
          evidence: { pattern: 'path_regex' }
        });
        extractParametersFromString(raw, source, raw);

        if (raw.startsWith('/') || /^https?:\/\//i.test(raw)) {
          registerCRUD({
            method: 'UNKNOWN',
            url: raw,
            source,
            confidence: 0.4,
            evidence: { from: 'static_path' }
          });
        }
      }
    }

    for (const regex of FILE_REGEXES) {
      const re = new RegExp(regex.source, regex.flags);
      let match;
      while ((match = re.exec(text))) {
        const raw = match[1] || match[0];
        if (!raw) continue;
        registerFile({ url: raw, source, confidence: 0.6, evidence: { pattern: 'file_regex' } });
      }
    }

    extractParametersFromObjects(text, source);
  }

  function analyzeEndpointsAndCRUD(text, source) {
    if (!CONFIG.parseDeepCRUD) return;

    for (const pattern of CRUD_PATTERNS) {
      let match;
      const re = new RegExp(pattern.regex.source, pattern.regex.flags);
      while ((match = re.exec(text))) {
        let method = pattern.defaultMethod || 'UNKNOWN';
        let url = null;
        if (pattern.methodIndex != null) method = normalizeMethod(match[pattern.methodIndex]);
        if (pattern.urlIndex != null) url = match[pattern.urlIndex];
        if (!url) continue;
        if (url.startsWith('data:') || url.startsWith('blob:') || url.startsWith('#') || url.length < 2) continue;
        if (isNoisePath(url)) continue;

        registerCRUD({
          method,
          url,
          source,
          confidence: pattern.confidence || 0.6,
          evidence: { pattern: pattern.name, rawSnippet: safeString(match[0], 120) }
        });
        registerPath({ path: url, source, method, confidence: pattern.confidence || 0.6 });
        extractParametersFromString(url, source, url);
      }
    }

    const genericFetchRegex = /\b(?:fetch|axios\.(?:get|post|put|patch|delete)|XMLHttpRequest)\s*\(\s*["'`]([^"'`]+)["'`]/gi;
    let match;
    while ((match = genericFetchRegex.exec(text))) {
      if (isNoisePath(match[1])) continue;
      registerCRUD({ method: 'UNKNOWN', url: match[1], source, confidence: 0.45, evidence: { pattern: 'generic_fetch_string' } });
      registerPath({ path: match[1], source, confidence: 0.45 });
      extractParametersFromString(match[1], source, match[1]);
    }
  }

  const SINK_RULES = [
    { type: 'DOM_SINK_INNERHTML', regex: /\.\s*innerHTML\s*=/g, confidence: 0.45 },
    { type: 'DOM_SINK_OUTERHTML', regex: /\.\s*outerHTML\s*=/g, confidence: 0.45 },
    { type: 'DOM_SINK_INSERTADJACENTHTML', regex: /\.insertAdjacentHTML\s*\(/g, confidence: 0.5 },
    { type: 'CODE_EXECUTION_EVAL', regex: /\beval\s*\(/g, confidence: 0.55 },
    { type: 'CODE_EXECUTION_FUNCTION', regex: /\bnew\s+Function\s*\(/g, confidence: 0.55 },
    { type: 'POSTMESSAGE_USAGE', regex: /\.postMessage\s*\(/g, confidence: 0.3 }
  ];

  const SOURCE_RULES = [
    { type: 'SOURCE_LOCATION', regex: /\blocation\.(?:href|search|hash|pathname)\b/g },
    { type: 'SOURCE_URLSEARCHPARAMS', regex: /\bnew\s+URLSearchParams\s*\(/g },
    { type: 'SOURCE_STORAGE', regex: /\b(?:localStorage|sessionStorage)\.(?:getItem|setItem)\b/g }
  ];

  function analyzeSourcesAndSinks(text, source) {
    for (const rule of SOURCE_RULES) {
      const matches = text.match(rule.regex) || [];
      if (matches.length) observe(rule.type, source, { occurrences: matches.length });
    }
    for (const rule of SINK_RULES) {
      const matches = text.match(rule.regex) || [];
      if (!matches.length) continue;
      const sinkNode = STATE.graph.addNode('DOM_SINK', `${source}:${rule.type}`, {
        source, sink: rule.type, occurrences: matches.length
      });
      const scriptNode = STATE.graph.script(source);
      STATE.graph.addEdge(scriptNode?.id, 'CONTAINS', sinkNode?.id);
      observe(rule.type, sinkNode?.id, { occurrences: matches.length }, { confidence: rule.confidence });
    }
  }

  function fingerprintTechnologies(text, source) {
    const sigs = [
      { name: 'React', globals: ['React', 'ReactDOM'], regex: /\breact(?:-dom)?/i },
      { name: 'Vue', globals: ['Vue'], regex: /\bvue(?:\.js)?/i },
      { name: 'Angular', globals: ['ng'], regex: /\b(?:angular|@angular)/i },
      { name: 'Next.js', globals: ['__NEXT_DATA__'], regex: /_next\//i },
      { name: 'Axios', globals: ['axios'], regex: /\baxios/i }
    ];
    for (const s of sigs) {
      let detected = s.globals.some(g => { try { return g in window; } catch { return false; } });
      if (!detected && s.regex.test(text)) detected = true;
      if (!detected) continue;
      STATE.graph.technology(s.name, { source });
      STATE.technologies.set(s.name, { name: s.name, source, detectedAt: timestamp() });
      STATE.statistics.technologies = STATE.technologies.size;
      observe('TECHNOLOGY', s.name, { technology: s.name, source });
    }
  }

  function detectSourceMap(text, source) {
    const match = text.match(/[#@]\s*sourceMappingURL\s*=\s*([^\s]+)/i);
    if (!match) return;
    const raw = match[1].trim();
    observe('SOURCE_MAP_REFERENCE', source, { reference: raw });
    registerFile({ url: raw, source, confidence: 0.8, evidence: { type: 'sourceMappingURL' } });
    const mapURL = safeURL(raw, source) || safeURL(`${source}.map`);
    if (mapURL) {
      STATE.statistics.sourceMaps++;
      STATE.queue.enqueue({ type: 'SOURCE_MAP', url: mapURL.href, source }, 40);
    }
  }

  function analyzeJavaScript(text, source) {
    if (!text) return;
    const limited = text.slice(0, CONFIG.maxScriptBytes);
    scanSecrets(limited, source);
    analyzeStaticPathsAndFiles(limited, source);
    analyzeEndpointsAndCRUD(limited, source);
    analyzeSourcesAndSinks(limited, source);
    fingerprintTechnologies(limited, source);
    detectSourceMap(limited, source);
  }

  async function analyzeScript(url) {
    if (STATE.scripts.has(url) && STATE.scripts.get(url).analyzed) return;
    if (!sameOrigin(url)) return;
    if (STATE.scripts.size >= CONFIG.maxScripts) return;

    try {
      const response = await STATE.restore.fetch(url, {
        method: 'GET', credentials: 'same-origin', cache: 'no-store'
      });
      if (!response.ok) return;
      const type = response.headers.get('content-type') || '';
      if (type && !/javascript|ecmascript|text\/plain/i.test(type)) return;

      const text = (await response.text()).slice(0, CONFIG.maxScriptBytes);
      const node = STATE.graph.script(url, { contentType: type, bytes: text.length });
      STATE.scripts.set(url, { url, analyzed: true, bytes: text.length });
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
      const response = await STATE.restore.fetch(url, {
        method: 'GET', credentials: 'same-origin', cache: 'no-store'
      });
      if (!response.ok) return;
      const text = (await response.text()).slice(0, CONFIG.maxScriptBytes);
      let map;
      try { map = JSON.parse(text); } catch { return; }
      if (!map || !Array.isArray(map.sources)) return;

      const node = STATE.graph.addNode('SOURCE_MAP', url, { source });
      observe('SOURCE_MAP_FOUND', node?.id, { sources: map.sources.slice(0, 80) });
      for (const original of map.sources.slice(0, 150)) {
        registerFile({ url: original, source: url, confidence: 0.5, evidence: { from: 'source_map' } });
      }
    } catch {}
  }

  /* ================================================================
   * NETWORK OBSERVATION
   * ================================================================ */

  function observeRequest(request) {
    const parsed = safeURL(request.url);
    if (!parsed) return;
    if (CONFIG.sameOriginOnly && parsed.origin !== ORIGIN) return;
    if (isNoisePath(parsed.pathname)) return;

    STATE.statistics.requestsObserved++;
    if (STATE.requests.length < CONFIG.maxRequests) STATE.requests.push(request);

    const endpoint = STATE.graph.endpoint(request.method, request.url, {
      status: request.status,
      contentType: request.contentType
    });
    if (!endpoint) return;

    observe('NETWORK_REQUEST', endpoint.id, {
      method: request.method,
      url: redact(request.url),
      status: request.status,
      normalized: endpoint.metadata.template
    });

    const crudEntry = registerCRUD({
      method: request.method,
      url: request.url,
      source: 'live-network',
      confidence: 0.95,
      evidence: { status: request.status, contentType: request.contentType }
    });

    if (request.responseBody) {
      const fp = fingerprintResponse(request.responseBody, request.status, request.responseHeaders);
      STATE.responseFingerprints.set(endpoint.id, fp);
      observe('RESPONSE_FINGERPRINT', endpoint.id, fp);
      if (crudEntry) {
        crudEntry.responseFingerprints.push(fp);
        if (crudEntry.responseFingerprints.length > 5) {
          crudEntry.responseFingerprints = crudEntry.responseFingerprints.slice(-5);
        }
      }
      analyzeResponse(request.responseBody, request.url, endpoint.id, fp);
    }

    if (parsed.search) {
      for (const [name] of parsed.searchParams) {
        registerParameter({ name, source: 'live-network', path: parsed.pathname, confidence: 0.85 });
      }
    }

    STATE.queue.enqueue(
      { type: 'ENDPOINT_CORRELATION', endpoint: endpoint.id },
      endpointPriority(request.method, parsed.pathname + parsed.search)
    );
  }

  function analyzeResponse(body, url, endpointId, fingerprint) {
    const text = safeString(body, CONFIG.maxResponseBytes);

    // Sensitive-looking fields
    if (fingerprint?.json?.topLevelKeys) {
      const sensitiveKeys = fingerprint.json.topLevelKeys.filter(k =>
        /(?:email|phone|ssn|password|token|secret|role|permission|admin|balance|card|account)/i.test(k)
      );
      if (sensitiveKeys.length) {
        const family = extractResourceFamily(normalizeEndpointPath(safeURL(url)?.pathname || ''));
        if (family) {
          const res = ensureResource(family);
          res.sensitiveLooking = true;
        }
        STATE.hypotheses.add({
          type: 'POTENTIAL_SENSITIVE_EXPOSURE',
          title: `Response contains sensitive-looking fields`,
          endpoint: url,
          resourceFamily: family,
          confidence: 0.55,
          evidenceLevel: EVIDENCE_LEVELS.REQUEST_OBSERVED,
          evidenceFor: [`Fields: ${sensitiveKeys.slice(0, 8).join(', ')}`],
          evidenceAgainst: ['Field names alone do not prove sensitivity'],
          missingEvidence: ['Confirm data classification and access control'],
          suggestedChecks: ['Review whether these fields should be returned to the current role'],
          whyInteresting: ['JSON response contains keys commonly associated with sensitive data']
        });
      }
    }
  }

  /* ================================================================
   * HOOKS
   * ================================================================ */

  function installFetchHook() {
    if (STATE.restore.fetch) return;
    STATE.restore.fetch = window.fetch.bind(window);
    window.fetch = async function (...args) {
      const request = new Request(args[0], args[1]);
      const started = performance.now();
      let response;
      try {
        response = await STATE.restore.fetch(...args);
      } catch (error) {
        observe('NETWORK_ERROR', request.url, { method: request.method, error: safeString(error, 400) });
        throw error;
      }
      const elapsed = performance.now() - started;
      let responseBody = '';
      try {
        const clone = response.clone();
        const type = clone.headers.get('content-type') || '';
        if (/json|text|javascript|xml/i.test(type)) {
          responseBody = (await clone.text()).slice(0, CONFIG.maxResponseBytes);
        }
      } catch {}
      const headers = {};
      response.headers.forEach((v, k) => { headers[k] = v; });
      observeRequest({
        method: request.method,
        url: request.url,
        status: response.status,
        elapsed,
        contentType: contentType(response.headers),
        responseHeaders: headers,
        responseBody
      });
      return response;
    };
    LOG.ok('fetch observation installed');
  }

  function installXHRHook() {
    if (STATE.restore.XMLHttpRequest) return;
    const OriginalXHR = window.XMLHttpRequest;
    STATE.restore.XMLHttpRequest = OriginalXHR;
    const open = OriginalXHR.prototype.open;
    const send = OriginalXHR.prototype.send;

    OriginalXHR.prototype.open = function (method, url, ...rest) {
      this.__arcanum = {
        method: String(method || 'GET').toUpperCase(),
        url: safeURL(url)?.href || String(url)
      };
      return open.call(this, method, url, ...rest);
    };

    OriginalXHR.prototype.send = function (body) {
      const xhr = this;
      const meta = xhr.__arcanum;
      const started = performance.now();
      xhr.addEventListener('loadend', function () {
        if (!meta) return;
        let responseBody = '';
        try {
          if (typeof xhr.responseText === 'string') {
            responseBody = xhr.responseText.slice(0, CONFIG.maxResponseBytes);
          }
        } catch {}
        const headers = {};
        try {
          xhr.getAllResponseHeaders().trim().split(/\r?\n/).forEach(line => {
            const idx = line.indexOf(':');
            if (idx <= 0) return;
            headers[line.slice(0, idx).trim().toLowerCase()] = line.slice(idx + 1).trim();
          });
        } catch {}
        observeRequest({
          method: meta.method,
          url: meta.url,
          status: xhr.status,
          elapsed: performance.now() - started,
          contentType: headers['content-type'] || '',
          responseHeaders: headers,
          responseBody
        });
      });
      return send.call(this, body);
    };
    LOG.ok('XMLHttpRequest observation installed');
  }

  function installWebSocketHook() {
    if (STATE.restore.WebSocket) return;
    const OriginalWebSocket = window.WebSocket;
    STATE.restore.WebSocket = OriginalWebSocket;

    function ArcanumWebSocket(url, protocols) {
      const ws = protocols === undefined
        ? new OriginalWebSocket(url)
        : new OriginalWebSocket(url, protocols);
      const entry = {
        id: `WS-${hashString(String(url) + Date.now())}`,
        url: String(url),
        createdAt: timestamp(),
        messages: []
      };
      STATE.websockets.push(entry);
      STATE.statistics.websocketObserved++;
      observe('WEBSOCKET_CONNECTION', entry.id, { url: String(url) });
      return ws;
    }
    ArcanumWebSocket.prototype = OriginalWebSocket.prototype;
    Object.defineProperties(ArcanumWebSocket, {
      CONNECTING: { value: OriginalWebSocket.CONNECTING },
      OPEN: { value: OriginalWebSocket.OPEN },
      CLOSING: { value: OriginalWebSocket.CLOSING },
      CLOSED: { value: OriginalWebSocket.CLOSED }
    });
    window.WebSocket = ArcanumWebSocket;
    LOG.ok('WebSocket observation installed');
  }

  let domObserver = null;

  function inspectDOM() {
    document.querySelectorAll('form').forEach(form => {
      if (form.action) {
        registerCRUD({
          method: (form.method || 'GET').toUpperCase(),
          url: form.action,
          source: 'DOM-form',
          confidence: 0.6
        });
      }
    });
    document.querySelectorAll('input[name], textarea[name], select[name]').forEach(el => {
      if (el.name) registerParameter({ name: el.name, source: 'DOM', confidence: 0.5 });
    });
  }

  function installDOMObserver() {
    if (domObserver) return;
    domObserver = new MutationObserver(() => inspectDOM());
    domObserver.observe(document.documentElement || document, { childList: true, subtree: true });
  }

  function installErrorObservers() {
    window.addEventListener('error', event => {
      observe('JAVASCRIPT_ERROR', location.href, {
        message: safeString(event.message, 400),
        source: event.filename || null
      });
    });
  }

  function inspectStorage() {
    try {
      for (const key of Object.keys(localStorage)) {
        STATE.storage.local[key] = '[PRESENT]';
        if (/(?:token|auth|session|jwt|secret|password)/i.test(key)) {
          STATE.hypotheses.add({
            type: 'POTENTIAL_SENSITIVE_EXPOSURE',
            title: `Sensitive-looking key in localStorage: ${key}`,
            confidence: 0.5,
            evidenceLevel: EVIDENCE_LEVELS.OBSERVED,
            evidenceFor: [`Key name: ${key}`],
            evidenceAgainst: ['Key name alone does not prove secret content'],
            missingEvidence: ['Inspect value classification and XSS impact'],
            suggestedChecks: ['Confirm whether the value must be readable by JS'],
            whyInteresting: ['Auth/session related data in client-writable storage']
          });
        }
      }
    } catch {}
    try {
      for (const key of Object.keys(sessionStorage)) {
        STATE.storage.session[key] = '[PRESENT]';
      }
    } catch {}
    try {
      STATE.storage.cookies = document.cookie.split(';').map(x => x.trim().split('=')[0]).filter(Boolean);
    } catch {}
  }

  /* ================================================================
   * HYPOTHESIS ENGINE + INVESTIGATION QUEUE
   * ================================================================ */

  function generateHypotheses() {
    // 1. Possible IDOR / BOLA on resources with ID params
    for (const [family, res] of STATE.resources) {
      if (!res.hasIdParam) continue;

      const idTemplates = [...res.templates].filter(t =>
        /\{.*id.*\}|\{uuid\}|\{numeric-id\}|\{object-id\}|\{opaque-id\}/i.test(t)
      );
      if (!idTemplates.length) continue;

      const related = [...res.endpoints].slice(0, 12);

      STATE.hypotheses.add({
        type: 'POSSIBLE_IDOR',
        title: `Possible IDOR / broken object-level auth on "${family}" resource`,
        resourceFamily: family,
        confidence: res.hasStateChange ? 0.62 : 0.52,
        evidenceLevel: EVIDENCE_LEVELS.REQUEST_OBSERVED,
        evidenceFor: [
          `Resource family "${family}" uses identifier parameters`,
          `Templates: ${idTemplates.slice(0, 4).join(', ')}`,
          res.hasStateChange ? 'Family includes state-changing operations' : 'Read operations observed'
        ],
        evidenceAgainst: [
          'No cross-account access test performed yet',
          'Server may enforce ownership checks'
        ],
        missingEvidence: [
          'Access the same object ID from a different user/role',
          'Compare response for owner vs non-owner',
          'Check whether IDOR exists on both read and write operations'
        ],
        suggestedChecks: [
          `Replay GET on ${idTemplates[0]} with another user's ID`,
          res.hasStateChange ? `Test state-changing methods on foreign IDs` : 'Test read access first',
          'Observe status codes and body differences'
        ],
        whyInteresting: [
          'Resource identifier present in path/query',
          'Multiple related endpoints form a resource family',
          res.hasStateChange ? 'State-changing methods exist on the family' : 'High-value resource pattern'
        ]
      });
    }

    // 2. Interesting state transitions / mutating surfaces
    for (const entry of STATE.crud.values()) {
      if (!['CREATE', 'UPDATE', 'DELETE'].includes(entry.category)) continue;
      if (!isInterestingPath(entry.template)) continue;

      STATE.hypotheses.add({
        type: 'INTERESTING_STATE_TRANSITION',
        title: `${entry.category} surface: ${entry.method} ${entry.template}`,
        endpoint: entry.fullUrlExample,
        resourceFamily: entry.family,
        confidence: 0.55,
        evidenceLevel: entry.sources.has('live-network')
          ? EVIDENCE_LEVELS.REQUEST_OBSERVED
          : EVIDENCE_LEVELS.STATIC_REFERENCE,
        evidenceFor: [
          `Method: ${entry.method}`,
          `Category: ${entry.category}`,
          `Seen ${entry.count} time(s)`,
          `Sources: ${[...entry.sources].slice(0, 3).join(', ')}`
        ],
        evidenceAgainst: ['Existence of mutating endpoint is not itself a vulnerability'],
        missingEvidence: [
          'Authorization checks for different roles',
          'CSRF protection verification',
          'Business logic / state machine validation'
        ],
        suggestedChecks: [
          'Verify who can invoke this operation',
          'Test forced browsing / direct object access',
          'Check for missing confirmation / workflow steps'
        ],
        whyInteresting: [
          'State-changing operation',
          isInterestingPath(entry.template) ? 'Located in high-value area (admin/auth/user/payment/...)' : 'Mutating API'
        ]
      });
    }

    // 3. Sensitive parameter influence
    for (const param of STATE.parameters.values()) {
      if (param.classification === 'RESOURCE_OR_AUTHZ' || param.classification === 'URL_OR_REDIRECT') {
        STATE.hypotheses.add({
          type: param.classification === 'URL_OR_REDIRECT' ? 'POSSIBLE_OPEN_REDIRECT' : 'POSSIBLE_AUTHZ_PARAMETER',
          title: `Parameter "${param.name}" classified as ${param.classification}`,
          parameter: param.name,
          confidence: 0.48,
          evidenceLevel: EVIDENCE_LEVELS.STATIC_REFERENCE,
          evidenceFor: [
            `Classification: ${param.classification}`,
            `Seen on paths: ${[...param.paths].slice(0, 3).join(', ') || 'n/a'}`
          ],
          evidenceAgainst: ['Classification is heuristic'],
          missingEvidence: [
            param.classification === 'URL_OR_REDIRECT'
              ? 'Test open redirect / SSRF impact'
              : 'Test access control when parameter is manipulated'
          ],
          suggestedChecks: [
            param.classification === 'URL_OR_REDIRECT'
              ? 'Supply external URL and observe redirect/behavior'
              : 'Change ID/role values and compare authorization outcome'
          ],
          whyInteresting: [
            `Parameter type (${param.classification}) frequently involved in authz or redirect issues`
          ]
        });
      }
    }

    // 4. Missing security controls (lightweight)
    const missingHeaders = STATE.observations.type('MISSING_SECURITY_HEADER');
    if (missingHeaders.length > 3) {
      STATE.hypotheses.add({
        type: 'MISSING_SECURITY_CONTROL',
        title: 'Multiple security headers not observed on responses',
        confidence: 0.45,
        evidenceLevel: EVIDENCE_LEVELS.REQUEST_OBSERVED,
        evidenceFor: [`${missingHeaders.length} missing-header observations`],
        evidenceAgainst: ['Headers may be applied at edge/CDN for some routes only'],
        missingEvidence: ['Verify final response headers on critical endpoints'],
        suggestedChecks: ['Check CSP, HSTS, X-Content-Type-Options, frame protections on authenticated pages'],
        whyInteresting: ['Security control surface appears incomplete from browser observations']
      });
    }

    STATE.statistics.hypotheses = STATE.hypotheses.items.size;
  }

  function buildInvestigationQueue() {
    // Build from hypotheses + resource density
    const hyps = STATE.hypotheses.all();

    // Group by resource family or endpoint
    const groups = new Map();

    for (const h of hyps) {
      const key = h.resourceFamily || h.endpoint || h.parameter || h.target || h.id;
      if (!groups.has(key)) {
        groups.set(key, {
          key,
          hypotheses: [],
          why: new Set(),
          score: 0,
          family: h.resourceFamily,
          endpoints: new Set()
        });
      }
      const g = groups.get(key);
      g.hypotheses.push(h);
      (h.whyInteresting || []).forEach(w => g.why.add(w));
      g.score += (h.confidence || 0.4) * 40;
      if (h.endpoint) g.endpoints.add(h.endpoint);
      if (h.evidenceLevel) g.score += h.evidenceLevel * 2;
    }

    // Boost high-density resources
    for (const [family, res] of STATE.resources) {
      let boost = 0;
      if (res.hasIdParam) boost += 12;
      if (res.hasStateChange) boost += 15;
      if (res.sensitiveLooking) boost += 10;
      if (res.endpoints.size >= 3) boost += 8;
      if (isInterestingPath(family)) boost += 10;

      if (boost > 0) {
        const key = family;
        if (!groups.has(key)) {
          groups.set(key, {
            key,
            hypotheses: [],
            why: new Set(),
            score: 0,
            family,
            endpoints: new Set(res.endpoints)
          });
        }
        const g = groups.get(key);
        g.score += boost;
        g.why.add(`Resource family "${family}" has elevated security density`);
        if (res.hasIdParam) g.why.add('Identifier parameters present');
        if (res.hasStateChange) g.why.add('State-changing operations present');
        if (res.sensitiveLooking) g.why.add('Sensitive-looking response fields observed');
      }
    }

    // Create investigation items
    for (const g of groups.values()) {
      if (g.score < CONFIG.minInvestigationScore) continue;

      const topHyps = g.hypotheses
        .sort((a, b) => b.confidence - a.confidence)
        .slice(0, 6);

      const nextActions = [];
      for (const h of topHyps) {
        (h.suggestedChecks || []).slice(0, 2).forEach(c => nextActions.push(c));
      }

      STATE.investigations.add({
        title: topHyps[0]?.title || `Investigate resource / surface: ${g.key}`,
        score: Math.round(g.score),
        primaryTarget: g.key,
        resourceFamily: g.family || null,
        relatedEndpoints: [...g.endpoints].slice(0, 15),
        hypotheses: topHyps.map(h => h.id),
        whyInteresting: [...g.why].slice(0, 8),
        evidenceLevel: Math.max(...topHyps.map(h => h.evidenceLevel || 1), EVIDENCE_LEVELS.OBSERVED),
        nextActions: [...new Set(nextActions)].slice(0, 8),
        evidenceBundle: {
          hypothesisCount: topHyps.length,
          topHypothesisTypes: [...new Set(topHyps.map(h => h.type))],
          evidenceLevels: topHyps.map(h => evidenceLevelName(h.evidenceLevel || 1))
        }
      });
    }

    STATE.statistics.investigations = STATE.investigations.items.size;
  }

  function runIntelligenceLayer() {
    generateHypotheses();
    buildInvestigationQueue();
  }

  /* ================================================================
   * WORK QUEUE
   * ================================================================ */

  async function processQueue() {
    let processed = 0;
    while (STATE.queue.size && !STATE.stopped) {
      const job = STATE.queue.dequeue();
      if (!job) break;
      const task = job.value;
      try {
        if (task.type === 'SCRIPT') await analyzeScript(task.url);
        if (task.type === 'SOURCE_MAP') await analyzeSourceMap(task.url, task.source);
      } catch (error) {
        observe('QUEUE_TASK_ERROR', task.type, { error: safeString(error, 400) });
      }
      processed++;
      if (processed % CONFIG.yieldEvery === 0) await sleep(0);
    }
    runIntelligenceLayer();
  }

  /* ================================================================
   * REPORTING + PUBLIC API
   * ================================================================ */

  function summary() {
    const ranked = STATE.investigations.ranked();
    const hypCounts = {};
    for (const h of STATE.hypotheses.all()) {
      hypCounts[h.type] = (hypCounts[h.type] || 0) + 1;
    }

    LOG.section(`ARCANUM RECON v${VERSION} — Investigation Engine`);
    console.log('%cTarget', 'font-weight:bold', ORIGIN);
    console.log('%cDuration', 'font-weight:bold', `${((Date.now() - STARTED_AT) / 1000).toFixed(2)}s`);

    console.table({
      Scripts: STATE.statistics.scriptsAnalyzed,
      Requests: STATE.statistics.requestsObserved,
      Paths: STATE.statistics.pathsDiscovered,
      Endpoints: STATE.statistics.crudEntries,
      Parameters: STATE.statistics.parametersDiscovered,
      Resources: STATE.statistics.resourcesDiscovered,
      Hypotheses: STATE.statistics.hypotheses,
      Investigations: STATE.statistics.investigations
    });

    console.log('%cHypothesis types', 'font-weight:bold');
    console.table(hypCounts);

    console.log('%cTop Investigation Queue', 'font-weight:bold;color:#69ff47');
    console.table(
      ranked.slice(0, 15).map(i => ({
        Rank: i.rank,
        Score: i.score,
        Title: i.title.slice(0, 70),
        Family: i.resourceFamily || '-',
        Why: (i.whyInteresting || []).slice(0, 2).join(' · ')
      }))
    );

    LOG.end();

    return {
      version: VERSION,
      target: ORIGIN,
      timestamp: timestamp(),
      statistics: STATE.statistics,
      hypothesisTypes: hypCounts,
      topInvestigations: ranked.slice(0, 20)
    };
  }

  function showInvestigate() {
    const ranked = STATE.investigations.ranked();
    console.group('%cARCANUM INVESTIGATION QUEUE', 'color:#69ff47;font-weight:bold');
    ranked.slice(0, 25).forEach(item => {
      console.log(`%c#${item.rank}  [${item.score}]  ${item.title}`, 'color:#00e5ff;font-weight:bold');
      console.log('  Why interesting:', (item.whyInteresting || []).join(' | '));
      console.log('  Next actions:', (item.nextActions || []).slice(0, 3).join(' → '));
      console.log('  Evidence level:', evidenceLevelName(item.evidenceLevel));
      if (item.resourceFamily) console.log('  Resource family:', item.resourceFamily);
      console.log('');
    });
    console.groupEnd();
    return ranked;
  }

  function showHypotheses() {
    const list = STATE.hypotheses.all().sort((a, b) => b.confidence - a.confidence);
    console.group('%cARCANUM HYPOTHESES', 'color:#ffb300;font-weight:bold');
    console.table(
      list.slice(0, 40).map(h => ({
        Type: h.type,
        Conf: h.confidence.toFixed(2),
        Level: evidenceLevelName(h.evidenceLevel),
        Title: h.title.slice(0, 60),
        Family: h.resourceFamily || '-',
        Missing: (h.missingEvidence || []).slice(0, 1).join('')
      }))
    );
    console.groupEnd();
    return list;
  }

  function showResources() {
    const list = [...STATE.resources.entries()].map(([family, res]) => ({
      family,
      endpoints: res.endpoints.size,
      templates: res.templates.size,
      hasIdParam: res.hasIdParam,
      hasStateChange: res.hasStateChange,
      sensitiveLooking: res.sensitiveLooking,
      methods: [...res.methods].join(',')
    })).sort((a, b) => b.endpoints - a.endpoints);

    console.group('%cARCANUM RESOURCE FAMILIES', 'color:#00e5ff;font-weight:bold');
    console.table(list.slice(0, 40));
    console.groupEnd();
    return list;
  }

  function buildReport() {
    return {
      schema: 'arcanum-recon-v8',
      version: VERSION,
      target: ORIGIN,
      host: HOST,
      timestamp: timestamp(),
      summary: summary(),
      investigations: STATE.investigations.ranked(),
      hypotheses: STATE.hypotheses.all(),
      resources: [...STATE.resources.entries()].map(([family, res]) => ({
        family,
        endpoints: [...res.endpoints],
        templates: [...res.templates],
        parameters: [...res.parameters],
        methods: [...res.methods],
        hasIdParam: res.hasIdParam,
        hasStateChange: res.hasStateChange,
        sensitiveLooking: res.sensitiveLooking
      })),
      paths: [...STATE.paths.values()].map(e => ({
        ...e,
        methods: [...e.methods],
        sources: [...e.sources],
        parameters: [...e.parameters]
      })),
      crud: [...STATE.crud.values()].map(e => ({
        ...e,
        sources: [...e.sources]
      })),
      parameters: [...STATE.parameters.values()].map(e => ({
        ...e,
        sources: [...e.sources],
        paths: [...e.paths]
      })),
      files: [...STATE.files.values()].map(e => ({
        ...e,
        sources: [...e.sources]
      })),
      statistics: STATE.statistics
    };
  }

  function downloadJSON() {
    const report = buildReport();
    const blob = new Blob([JSON.stringify(report, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `arcanum-v8-${HOST}-${Date.now()}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    LOG.ok(`Report downloaded: ${a.download}`);
    return report;
  }

  function stop() {
    STATE.stopped = true;
    if (STATE.restore.fetch) window.fetch = STATE.restore.fetch;
    if (STATE.restore.XMLHttpRequest) window.XMLHttpRequest = STATE.restore.XMLHttpRequest;
    if (STATE.restore.WebSocket) window.WebSocket = STATE.restore.WebSocket;
    if (domObserver) { domObserver.disconnect(); domObserver = null; }
    LOG.ok('Hooks restored / stopped.');
  }

  async function rescan() {
    LOG.info('Rescan...');
    STATE.stopped = false;
    discoverScripts();
    discoverInlineScripts();
    inspectStorage();
    inspectDOM();
    await processQueue();
    summary();
    return buildReport();
  }

  /* ================================================================
   * PUBLIC API
   * ================================================================ */

  window.__arcanum = {
    version: VERSION,
    config: CONFIG,
    state: STATE,

    // Core investigation interface
    investigate: showInvestigate,
    hypotheses: showHypotheses,
    resources: showResources,

    summary,
    report: buildReport,
    downloadJSON,
    rescan,
    stop,

    // Lower-level access
    paths() { return [...STATE.paths.values()]; },
    files() { return [...STATE.files.values()]; },
    parameters() { return [...STATE.parameters.values()]; },
    crud() { return [...STATE.crud.values()]; },
    endpoints() {
      return [...STATE.graph.nodes.values()].filter(n => n.type === 'ENDPOINT');
    },
    observations(type) {
      return type ? STATE.observations.type(type) : STATE.observations.all();
    }
  };

  function installAllHooks() {
    installFetchHook();
    installXHRHook();
    installWebSocketHook();
    installDOMObserver();
    installErrorObservers();
  }

  /* ================================================================
   * BOOT
   * ================================================================ */

  LOG.section(`ARCANUM RECON v${VERSION}`);
  console.log('%cInvestigation Intelligence Engine', 'color:#69ff47;font-weight:bold');
  console.log('Origin:', ORIGIN);
  console.log('Mode: PASSIVE — Hypothesis + Investigation Queue');
  console.log('%cFocus: What matters, why, evidence, and what to do next', 'color:#ffb300');
  LOG.end();

  installAllHooks();
  discoverScripts();
  discoverInlineScripts();
  inspectStorage();
  inspectDOM();

  await processQueue();
  summary();

  LOG.ok('Initial intelligence pass complete.');
  console.log('%cPrimary API:', 'color:#00e5ff;font-weight:bold');
  console.log([
    '__arcanum.investigate()     // ranked investigation queue + reasoning',
    '__arcanum.hypotheses()      // all hypotheses with evidence for/against/missing',
    '__arcanum.resources()       // resource families',
    '__arcanum.summary()',
    '__arcanum.downloadJSON()',
    '__arcanum.rescan()',
    '__arcanum.stop()'
  ].join('\n'));
})();
