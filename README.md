# Jnator

<p align="center">
  <img src="docs/jnator.png" alt="Jnator" width="1024">
</p>

**Discover. Inspect. Replay. Export. 100% local.**

Jnator is a local-first DevTools extension for analyzing browser API traffic. It captures requests, helps inspect payloads and responses, lets you edit and resend requests in page context, and can export observed behavior as OpenAPI 3.1.

There is no backend, no cloud sync, and no external dependency chain. Everything runs locally inside the browser.

## What It Does

- Captures API requests and responses from the active DevTools session
- Normalizes dynamic path segments into OpenAPI path parameters
- Infers JSON Schemas from request and response bodies
- Detects common authentication schemes such as Bearer, Basic, and API keys
- Groups endpoints by server and method inside a DevTools panel
- Lets you inspect captured traffic in detail
- Exports a generated OpenAPI 3.1 JSON document

## Current Feature Set

- Passive network capture from `chrome.devtools.network`
- Endpoint grouping by server
- Method and text filtering
- Color flags for endpoint triage
- Request/response inspector
- Response body search
- Request log per endpoint
- Selective export
- Edit and resend from the inspected page context

## Screenshots

### Overview

![Jnator overview](docs/screenshots/overview.png)

### Schema Inference

![Jnator inferred schema and response view](docs/screenshots/schema-inference.png)

### Edit And Resend

![Jnator edit and resend](docs/screenshots/edit-resend.png)

### Selective Export

![Jnator selective export mode](docs/screenshots/selective-export.png)

## Installation

1. Clone or download this repository.
2. Open `chrome://extensions/`.
3. Enable **Developer mode**.
4. Click **Load unpacked**.
5. Select the repository folder for `Jnator`.
6. Open DevTools on any site.
7. Open the **Jnator** tab inside DevTools.

## Usage

1. Open a target site and keep DevTools open (Press F12).
2. Switch to the **Jnator** tab.
3. Browse the site normally.
4. Review captured endpoints in the left panel.
5. Inspect an endpoint to view headers, payload, response, and inferred schema.
6. Export all endpoints or a selected subset as OpenAPI JSON.

## Architecture

```text
Browser Tab
    |
    v
chrome.devtools.network.onRequestFinished
    |
    v
Security Filters      lib/security-filters.js
Path Normalizer       lib/normalizer.js
Schema Inference      lib/schema-inference.js
OpenAPI Generator     lib/openapi-generator.js
DevTools Panel UI     panel.html + panel.js
```

## Security And Privacy Model

Jnator is local-first, but it is not a data-loss-prevention product. The extension reduces risk during export, yet the live UI can still display sensitive traffic that already exists in the browser network stream.

### What Jnator Captures

- Request URL, method, status code, and response headers
- Query parameter names and sample values
- Request bodies when present in captured traffic
- Response bodies when available through DevTools `getContent()`
- Authentication scheme type when it can be inferred

### What Appears In The UI

- The panel can show raw request and response payloads for inspection
- Sensitive request headers are masked by default in the inspector, with a reveal toggle
- Captured snapshots are kept in memory in the DevTools panel state during the session

Important: because the UI is an inspection surface, sensitive values may still be visible there if the underlying traffic contains them. Treat the panel as sensitive debugging output.

### What Goes Into The Export

- OpenAPI paths, methods, parameters, and inferred schemas
- Observed response status codes
- Detected security scheme metadata

Jnator sanitizes common sensitive headers and redacts configured sensitive body keys before using payloads for schema inference. Export is schema-oriented, not a raw traffic dump.

### Replay Model

The **Edit & Resend** feature runs `fetch()` in the inspected page context via `chrome.devtools.inspectedWindow.eval`.

That means:

- replay uses the page session and can include the page's cookies through `credentials: "include"`
- replay behavior is subject to the page context, browser security rules, and target server behavior
- replay is intended for debugging captured requests, not for secure secret handling

### Practical Limits

- Sensitive field detection is blocklist-based, not perfect classification
- Non-JSON payloads are only partially understood
- The tool observes what DevTools exposes; it does not bypass browser security boundaries
- You should review generated specs before sharing them outside your machine

## Customization

You can tune filtering and redaction in `lib/security-filters.js`.

- `EXCLUDED_PATTERNS`: ignore analytics, assets, or internal domains
- `SENSITIVE_BODY_KEYS`: redact organization-specific secret fields before schema inference

## Technical Notes

- Manifest V3
- Chrome DevTools extension
- Minimum Chrome version: 110
- Single declared permission: `storage`
- Zero npm dependencies
- Pure HTML, CSS, and JavaScript

## Project Status

Jnator is usable today as an open source developer tool and is currently optimized for local exploration, debugging, and OpenAPI bootstrapping from observed browser traffic.

## Scope And Support

- Built for personal use and shared publicly because it may be useful to others.
- This project is shared as-is.
- Issues and PRs are welcome, but active support is not guaranteed.
- The tool is optimized for my workflow and may not fit every use case.

## Contact

If you'd like to connect professionally, you can find me on LinkedIn:

- https://www.linkedin.com/in/professor-jader-santos/

## License

MIT
