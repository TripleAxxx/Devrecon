# Devrecon
# browser-recon-toolkit

Two paste-in-console scripts for **authorised** web application testing. No install, no extension: open DevTools on the page you are allowed to test, paste, run.

| Script | What it does |
|---|---|
| [`devrecon.js`](devrecon.js) | Static + AST + runtime recon. Finds endpoints, parameters, secrets, source maps and technologies in a page's JavaScript, watches live traffic, and flags source-to-sink DOM flows. |
| [`arcanum.js`](arcanum.js)        |      also does the same thing devrecon does but with more functionalities 
| [`interceptor.js`](interceptor.js) | Small traffic logger: colour-coded `fetch` / XHR requests and responses, plus writes to token-looking storage keys. Redacts secrets by default. |

## Quick start

1. Open the target page (one you are authorised to test) and its DevTools console.
2. Paste the contents of `devrecon.js` and press Enter.
3. Browse the app normally, then:

```js
devrecon.findings()      // priority-sorted findings with evidence
devrecon.endpoints()     // discovered endpoints
devrecon.downloadJSON()  // full report
devrecon.stop()          // removes every hook it installed
```

`interceptor.js` works the same way; tune it with `__interceptor.config` and remove it with `__interceptor.stop()`.

## How DEVRECON works

```
Discovery -> regex analysis -> AST analysis (Acorn) -> runtime hooks -> correlation -> scoring
```

- **Regex pass** (always runs): endpoints, secret patterns, entropy candidates, framework sinks, source maps.
- **AST pass** (needs Acorn): module graph and a name-based, function-scoped taint heuristic from URL / cookie / storage sources to `innerHTML`, `document.write`, `eval` and friends. If a page's CSP blocks the CDN, supply a parser: `devrecon.useParser(acorn, acornWalk)`.
- **Runtime pass**: non-blocking `fetch` / XHR / WebSocket observation, response fingerprinting, long-task and memory sampling, and sink writes compared against URL-derived values.

## Limits (read before trusting output)

- Findings are **candidates**. The taint analysis is a heuristic, not a dataflow engine; confirm by hand.
- `location.*` cannot be hooked (it is unforgeable), so URL sources are matched by value at sink time.
- The priority score is a hand-weighted sort key, not a model.
- It cannot inspect heap contents; memory sampling is size-only and Chrome-only.
- Response bodies are read from a clone with a size cap and timeout; event streams are skipped.

## Tests

```
npm install
npm test
```

30 behaviour tests run both scripts inside jsdom: non-blocking hooks on stalled streams, `Request` bodies left intact, clean `stop()`, redaction, and the taint heuristic (true positives, sanitizers, scope isolation).

## Responsible use

Only run this on systems you own or have explicit written permission to test, within the programme's rules. Reports can contain data from the target; do not commit or share them.

MIT licensed.
