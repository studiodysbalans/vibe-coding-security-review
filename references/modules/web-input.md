# Module: web-input

Load when: user input reaches HTML, a database, a shell, a file path, a URL fetcher or a template (almost always).

## Plain-language goal
Make sure text typed by a stranger is treated as data and never as instructions.

## Verify
1. Database: queries built by string concatenation or template literals with user values; raw query helpers; ORM `raw`/`$queryRaw` use.
2. HTML: `dangerouslySetInnerHTML`, `innerHTML`, `v-html`, `{@html}`, markdown rendering without sanitising; user content in URLs (`javascript:`), in attributes, in scripts.
3. Commands and paths: `exec`/`spawn` with user values; file paths built from input (path traversal); archive extraction.
4. Server-side requests: fetching a URL supplied by the user (webhooks, image proxy, link preview, import): can it reach internal addresses or cloud metadata (SSRF)?
5. Deserialisation and `eval`/`new Function`.
6. Cross-site request forgery: state-changing requests that rely only on cookies; `SameSite` and token checks.
7. CORS: `*` combined with credentials, or origins reflected without a check.
8. Security headers: CSP, frame protection, `X-Content-Type-Options`, HSTS (check config files; live headers are `NOT VERIFIED`).
9. Input validation: server-side schema for every endpoint (type, length, range), not only in the form.
10. Error handling: stack traces or SQL errors returned to the client.

## Typical NOT VERIFIED
Headers actually served by the host or CDN; runtime behaviour of sanitisers.

Risk cards: RC-05, RC-15, RC-16.
