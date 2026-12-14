# Web implementation guide

Hardening for browser-delivered apps (multi-page, single-page, server-rendered, PWA), the
HTTP backend that serves them, and web content embedded in a native shell (Electron, Android
WebView, WKWebView, Tauri, Capacitor). It uses its own control set, **W1–W16**, because most
of the native catalog (playbook C1–C16) has no browser equivalent. Uses only web-platform
standards (HTTP response headers, browser APIs), the runtime's standard library, and the
built-in features of the framework you already ship — no third-party or commercial
protection product is required, named, or assumed.

> **Honest platform notes (read first).**
> - **The browser is an attacker-controlled runtime.** Everything sent to it — JavaScript,
>   WebAssembly, source maps, "hidden" fields — can be read and changed. No client-side
>   check is a security control. Minification is a size optimisation, not protection.
> - **C5–C10 and C13 do not exist on the web.** A page cannot verify its own integrity,
>   attest the device, detect root, a VM, a debugger or hooks, or block screenshots. Do not
>   fake these with JavaScript "devtools detectors".
> - **TLS pinning (C11) is impossible in a browser.** The web answer is HTTPS everywhere
>   plus HSTS (W1).
> - **The server is the only place a rule can be enforced.** Authentication, authorization
>   and validation live server-side — the playbook's golden rule, with no exceptions on the
>   web.
> - **A native shell around web content needs both guides:** the native platform guide for
>   the shell binary, and W16 here for the web view.

The workflow (assess → build → verify → re-assess) and the report template are the
playbook's (§0, §7); only the control set differs. Work by `Wn` id.

Framework specifics — what Angular, React, Next.js, Vue, Svelte, ASP.NET Core, Blazor, Go,
Rust, PHP and Node.js already do for each `Wn`, what must be switched on, and the escape
hatches that undo it — are in `web-frameworks.md`.

---

## Web threat model

| Attacker goal | Technique | Controls that stop / slow it |
|---|---|---|
| Run script in the victim's session | Reflected / stored / DOM XSS, compromised third-party script | W2, W6, W11 |
| Act as the victim from another site | CSRF, clickjacking | W5, W3, W4 |
| Steal or reuse a session | Cookie theft, session fixation, token in web storage | W4, W13, W1 |
| Intercept or downgrade traffic | MITM, SSL stripping, mixed content | W1 |
| Read another user's data | IDOR, missing server-side authorization, permissive CORS | W9, W10 |
| Attack the server through input | SQL / command injection, SSRF, open redirect | W7 |
| Take over accounts | Credential stuffing, brute force, weak recovery | W8, W15 |
| Extract secrets | Secrets in the bundle, source maps, verbose errors, cached responses | W12, W13, W14 |
| Poison the supply chain | Malicious or compromised dependency or CDN asset | W11 |
| Escape the web sandbox through the shell | Insecure WebView / Electron bridge, remote content with native privileges | W16 |

---

## Sensitivity tiers (web control sets)

| Tier | Example | Minimum web controls |
|---|---|---|
| **T1 — low** | Static content / marketing site, no accounts | W1, W2, W3, W11, W12 |
| **T2 — standard** | Accounts, personal data | T1 + W4, W5, W6, W7, W8, W9, W10, W13, W14 |
| **T3 — high** | Payments, health, identity | T2 + W15, plus the strict variants: HSTS preload, Trusted Types, `SameSite=Strict` session cookie, WebAuthn step-up for sensitive operations |
| **any tier** | The app ships inside Electron / WebView / Tauri / Capacitor | add W16 |

Do not exceed the tier the data warrants — each control is code someone maintains.

---

## W1 — Transport security (HTTPS + HSTS)
- **What:** Every request is served over HTTPS; plain HTTP only redirects; browsers are told
  to refuse HTTP for the site.
- **How:** TLS 1.2 or newer on every origin; a permanent redirect from HTTP to HTTPS; the
  `Strict-Transport-Security` header on every HTTPS response; no mixed (HTTP) subresources.
- **Anti-pattern:** Serving the login page or the API over HTTP "internally"; a short or
  missing HSTS max-age; imitating certificate pinning in JavaScript.

Send on every HTTPS response:
```
Strict-Transport-Security: max-age=63072000; includeSubDomains
```
- Roll out in steps: `max-age=300`, then a week, then `63072000` (two years). A wrong HSTS
  header cannot be recalled from browsers that already saw it.
- T3: add `; preload` and submit the domain to the browser preload list — only when
  **every** subdomain serves HTTPS, because removal takes months.
- Redirect all HTTP to HTTPS with `301` / `308` at the edge (load balancer, CDN or web
  server), not in application code that some routes bypass.
- TLS 1.2 minimum, TLS 1.3 preferred; disable TLS 1.0 / 1.1 and any plaintext fallback.
- No mixed content: every script, style, image, frame and fetch loads over HTTPS.
  `upgrade-insecure-requests` (W2) is a safety net, not the fix.
- Pinning is not available to web pages. A native client of the same API pins there
  (playbook C11).

## W2 — Content Security Policy
- **What:** A response header that tells the browser which scripts may run, so injected
  markup stays inert.
- **How:** A nonce-based (server-rendered) or hash-based (static) `script-src`, with
  `object-src 'none'`, `base-uri 'none'` and `frame-ancestors`; roll out in report-only mode
  first.
- **Anti-pattern:** `'unsafe-inline'` or `'unsafe-eval'` in `script-src`; host allow-lists
  with wildcards; shipping `Content-Security-Policy-Report-Only` forever and calling it
  done.

Server-rendered pages — one fresh nonce per response:
```
Content-Security-Policy: default-src 'self'; script-src 'nonce-{RANDOM}' 'strict-dynamic'; style-src 'self'; img-src 'self' data:; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; upgrade-insecure-requests
```
```js
// Node.js standard library only. One fresh nonce per response, never reused.
import { randomBytes } from "node:crypto";
function cspHeader() {
  const nonce = randomBytes(16).toString("base64");
  const policy = [
    "default-src 'self'",
    `script-src 'nonce-${nonce}' 'strict-dynamic'`,
    "style-src 'self'",
    "img-src 'self' data:",
    "object-src 'none'",
    "base-uri 'none'",
    "frame-ancestors 'none'",
    "form-action 'self'",
    "upgrade-insecure-requests",
  ].join("; ");
  return { nonce, policy };
}
// res.setHeader("Content-Security-Policy", policy), and render every script tag as
// <script nonce="${nonce}" src="/app.js"></script>
```
Static sites (no server to mint a nonce) — allow own files plus a hash per inline script:
```
Content-Security-Policy: default-src 'self'; script-src 'self' 'sha256-{BASE64_HASH}'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'
```
```bash
# hash of the exact text between <script> and </script>
openssl dgst -sha256 -binary inline.js | openssl base64 -A
```
- Roll out with `Content-Security-Policy-Report-Only` and a reporting endpoint first; switch
  to the enforcing header when the reports are clean (W14 collects them).
- Move inline event handlers (`onclick=`) and `javascript:` URLs into script files — a
  strict policy blocks them.
- A `<meta http-equiv="Content-Security-Policy">` tag works when you cannot set headers, but
  it ignores `frame-ancestors` and the reporting directives — prefer the header.
- T3: add `require-trusted-types-for 'script'` so DOM XSS sinks (W6) accept only typed
  values. Browsers without Trusted Types ignore the directive.

## W3 — Security response headers and anti-clickjacking
- **What:** The small set of headers that switch off unsafe browser defaults and stop the
  app being framed by another site.
- **How:** `X-Content-Type-Options: nosniff`, `Referrer-Policy`, `Permissions-Policy`,
  `frame-ancestors` (CSP) with `X-Frame-Options` as the legacy fallback,
  `Cross-Origin-Opener-Policy`, `Cross-Origin-Resource-Policy`; set once, at the edge or in
  one middleware.
- **Anti-pattern:** Setting headers per route (some routes always get missed);
  `X-XSS-Protection: 1` (obsolete — omit it); advertising versions in `Server` /
  `X-Powered-By`.

Send on every response:
```
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), payment=(), usb=()
X-Frame-Options: DENY
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
```
- Clickjacking: `frame-ancestors 'none'` in the CSP (W2) is the control; `X-Frame-Options:
  DENY` covers old browsers. Use `'self'` / `SAMEORIGIN` only if the app frames itself.
- `Permissions-Policy`: list each feature the app does not use with `()`; grant a feature it
  does use to `(self)` only.
- `Cross-Origin-Resource-Policy: same-origin` breaks assets that other origins legitimately
  embed — set `cross-origin` on those public assets only.
- `Cross-Origin-Embedder-Policy: require-corp` only when you need cross-origin isolation
  (for example `SharedArrayBuffer`); it breaks third-party embeds that do not opt in.
- Remove `X-Powered-By` and version numbers from `Server`. Do not send `X-XSS-Protection:
  1`.
- Set these once, at the edge or in a single middleware, so every response — errors and
  static files included — carries them.

## W4 — Session and cookie hardening
- **What:** The session identifier cannot be read by script, sent over HTTP, sent
  cross-site, or kept alive forever.
- **How:** An opaque random session id in a `__Host-` prefixed cookie with `Secure;
  HttpOnly; SameSite; Path=/`; session state on the server; a new id at login and at
  privilege change; idle and absolute timeouts; server-side invalidation at logout.
- **Anti-pattern:** Session or refresh tokens in `localStorage`; a long-lived self-contained
  token that cannot be revoked; keeping the pre-login session id after login.

```
Set-Cookie: __Host-session={OPAQUE_RANDOM_ID}; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=28800
```
```js
// Node.js standard library only: 256 random bits, no meaning encoded in the value.
import { randomBytes } from "node:crypto";
const newSessionId = () => randomBytes(32).toString("base64url");
// At login and at every privilege change: create a NEW id, delete the old server-side
// record, then send the new cookie. Never keep the pre-login id (session fixation).
```
- `__Host-` requires `Secure`, `Path=/` and **no** `Domain` attribute; the browser then
  refuses to let a subdomain or an HTTP response overwrite the cookie.
- `SameSite=Lax` is the floor. T3: `SameSite=Strict` for the session cookie.
- The cookie value is only a random key; session data lives on the server, so logout and
  "sign out everywhere" really revoke it.
- Enforce timeouts on the server: idle (for example 30 minutes at T3) and absolute (for
  example 8 hours). The cookie's `Max-Age` is a hint, not the control.
- At logout: delete the server-side record, expire the cookie, and send `Clear-Site-Data`
  (W13).
- Self-contained tokens (JWT) used as sessions: keep them short-lived, in an `HttpOnly`
  cookie rather than web storage, and keep a server-side revocation path.

## W5 — CSRF defence
- **What:** A state-changing request is honoured only when it comes from the app's own
  pages.
- **How:** For every non-GET request: verify `Sec-Fetch-Site` / `Origin` against the app's
  own origin, and require an anti-CSRF token bound to the session; keep GET free of side
  effects; keep `SameSite` cookies as a second layer.
- **Anti-pattern:** Relying on `SameSite` alone; state changes on GET; a CSRF token that is
  not tied to the session; skipping the check on "API" routes that still use cookie
  authentication.

```js
// Node.js standard library only. Run before every handler that is not GET/HEAD/OPTIONS.
import { createHmac, timingSafeEqual } from "node:crypto";
const APP_ORIGIN = "https://app.example.com";

function sameOrigin(req) {
  const site = req.headers["sec-fetch-site"];
  if (site) return site === "same-origin";          // sent by all current browsers
  return req.headers["origin"] === APP_ORIGIN;      // fallback; a missing Origin is rejected
}
// Token = HMAC(server secret, session id): bound to the session, nothing extra to store.
const csrfToken = (sessionId, secret) =>
  createHmac("sha256", secret).update(sessionId).digest("base64url");

function csrfOk(req, sessionId, secret) {
  if (!sameOrigin(req)) return false;
  const sent = Buffer.from(String(req.headers["x-csrf-token"] ?? ""));
  const want = Buffer.from(csrfToken(sessionId, secret));
  return sent.length === want.length && timingSafeEqual(sent, want);
}
// On failure: respond 403 with a generic body and log the event (W14).
```
- Deliver the token to your own pages in the HTML (a `<meta>` tag or a hidden form field) or
  from a same-origin JSON endpoint; the page sends it back in the `X-CSRF-Token` header or a
  form field.
- GET, HEAD and OPTIONS must never change state — then they need no token.
- Cookie-authenticated "API" routes need the same check. A request authenticated only by an
  `Authorization` header that script attaches is not CSRF-able, but then the token sits in
  script-readable storage (W13) — prefer cookies.
- If your framework ships CSRF protection, turn it on instead of writing this, and keep the
  origin check either way.

## W6 — Output encoding and DOM XSS sinks
- **What:** Untrusted data is always rendered as text, never as markup or code.
- **How:** Use the framework's auto-escaping templates; write text through `textContent` and
  attribute setters; ban raw-HTML and eval-class sinks for untrusted data; where rich HTML
  is truly required, sanitize in one place.
- **Anti-pattern:** `innerHTML`, `document.write`, `eval`, `new Function`, or the
  framework's raw-HTML escape hatch fed with user or URL data; a hand-rolled regex
  "sanitizer".

```js
// Safe: the value is never parsed as markup
el.textContent = userValue;
link.setAttribute("href", safeUrl(userValue));

// URLs from untrusted data: allow only http(s) — blocks javascript: and data: URLs
function safeUrl(value) {
  try {
    const u = new URL(value, location.origin);
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : "about:blank";
  } catch { return "about:blank"; }
}
```
Sinks that must never receive untrusted data (`assess.md` has the grep for them):

| Kind | Sinks |
|---|---|
| Raw HTML | `innerHTML`, `outerHTML`, `insertAdjacentHTML`, `document.write`, `srcdoc` |
| Framework escape hatches | `dangerouslySetInnerHTML` (React), `v-html` (Vue), `{@html}` (Svelte), `bypassSecurityTrust*` (Angular), `MarkupString` (Blazor) |
| Code execution | `eval`, `new Function`, `setTimeout` / `setInterval` with a string, `javascript:` URLs |

- Templating: rely on the framework's default escaping; never build HTML by string
  concatenation, on the server either.
- Rich text that is truly required: sanitize in one function, with the browser's Sanitizer
  API (`Element.setHTML()`) where available, otherwise one maintained sanitizer chosen by
  the vendor-neutral criteria in playbook §0. Never a regex.
- JSON embedded in HTML: put it in a `<script type="application/json">` element and escape
  `<` as `<`.
- CSP (W2) and Trusted Types are the backstop, not the fix — fix the sink.

## W7 — Server-side input validation and injection defence
- **What:** Every value crossing the trust boundary is validated on the server and never
  concatenated into an interpreter.
- **How:** Validate type, length, range and format against a schema at the request boundary;
  parameterized queries only; no shell or `eval` with request data; allow-list outbound URLs
  (SSRF) and redirect targets (open redirect); limit request size.
- **Anti-pattern:** Validation only in the browser; string-built SQL; block-lists of "bad
  characters"; fetching a user-supplied URL from the server without an allow-list.

```js
// Validate at the boundary, before any business logic. Reject; do not "clean".
// HttpError(400) stands for your framework's 400 response.
function parseTransfer(body) {
  const amount = Number(body?.amount);
  const to = String(body?.to ?? "");
  if (!Number.isInteger(amount) || amount <= 0 || amount > 1_000_000) throw new HttpError(400);
  if (!/^[A-Z0-9]{8,34}$/.test(to)) throw new HttpError(400);
  return { amount, to };
}
```
```sql
-- Parameterized: the driver sends the data separately from the statement
SELECT id, total FROM orders WHERE user_id = $1 AND id = $2;
```
- Never build SQL, shell commands, LDAP filters or template source by concatenating request
  data. Use the driver's parameters, and the runtime's argument-array process API (no
  shell).
- SSRF: when the server fetches a user-influenced URL, allow-list the scheme (`https`) and
  the host, resolve the host and reject private, loopback and link-local addresses
  (including the cloud metadata address `169.254.169.254`), and do not follow redirects
  blindly.
- Open redirect: redirect only to a relative path or to an entry in a fixed allow-list,
  never to a raw `next=` / `returnUrl=` parameter.
- File upload: limit the size, verify the type by content, store outside the web root under
  a generated name, and serve with `Content-Disposition: attachment` and `nosniff`.
- Limit request body size and JSON depth; at T3 reject unknown fields.
- Never deserialize request data into arbitrary types.

## W8 — Authentication hardening
- **What:** Credentials are stored and checked so that a database leak or a guessing attack
  does not yield accounts; high-value operations need fresh, phishing-resistant proof.
- **How:** A memory-hard password hash (Argon2id or scrypt) with a per-user salt;
  constant-time comparison; throttling and lockout (W15); MFA; WebAuthn / passkey step-up
  whose assertion the **server** verifies (the web analog of C15).
- **Anti-pattern:** Fast hashes (MD5 / SHA-x) or reversible encryption for passwords; a
  client-side "is authenticated" flag; a passkey prompt whose result is only checked in
  JavaScript.

```js
// Node.js standard library only: scrypt is memory-hard and built in.
import { scrypt, randomBytes, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
const kdf = promisify(scrypt);
const PARAMS = { N: 2 ** 17, r: 8, p: 1, maxmem: 256 * 1024 * 1024 };

async function hashPassword(password) {
  const salt = randomBytes(16);
  const key = await kdf(password.normalize("NFKC"), salt, 64, PARAMS);
  return `scrypt$17$8$1$${salt.toString("base64")}$${key.toString("base64")}`;
}
async function verifyPassword(password, stored) {
  const [, , , , salt, key] = stored.split("$");
  const want = Buffer.from(key, "base64");
  const got = await kdf(password.normalize("NFKC"), Buffer.from(salt, "base64"), want.length, PARAMS);
  return timingSafeEqual(got, want);
}
```
- Prefer Argon2id when your platform ships a maintained implementation (suggested minimum:
  19 MiB memory, 2 iterations, 1 lane); otherwise scrypt as above. Never MD5, SHA-x or an
  unsalted hash.
- Login responses and timing must not reveal whether the account exists (W14); throttle per
  account and per client (W15).
- Password reset: a single-use, short-lived random token, stored hashed; invalidate existing
  sessions on reset.
- MFA: T2 for privileged accounts, T3 for everyone.

Step-up with WebAuthn (T3), browser side:
```js
// challenge: fresh random bytes issued by the server for THIS operation
const assertion = await navigator.credentials.get({
  publicKey: {
    challenge,                                  // ArrayBuffer from the server
    rpId: "app.example.com",
    userVerification: "required",
    allowCredentials: [{ type: "public-key", id: credentialId }],
  },
});
// POST assertion.response (clientDataJSON, authenticatorData, signature) to the server.
```
The **server** performs the operation only after it has verified all of: the challenge is
the one it issued and is unused; the `origin` in `clientDataJSON` is the app's origin; the
RP ID hash matches; the user-verified flag is set; the signature verifies with the stored
public key; the signature counter did not go backwards. Use your platform's maintained
WebAuthn verifier — do not hand-roll the CBOR / COSE parsing. A resolved promise in the
browser proves nothing.

## W9 — Server-side authorization
- **What:** Every request is authorized on the server against the authenticated user, for
  the specific object requested.
- **How:** Deny by default; one authorization layer that every route passes through; check
  ownership or role per object id (stops IDOR); hide UI for convenience only.
- **Anti-pattern:** Hiding a button and calling it access control; trusting a role or user
  id sent by the client; authorizing the route but not the object.

```js
// One choke point that every route passes through. Deny by default.
function canRead(user, order) {
  return Boolean(user) && (order.ownerId === user.id || user.roles.includes("support"));
}
async function getOrder(req, res) {
  const order = await orders.findById(req.params.id);
  if (!order || !canRead(req.user, order)) return notFound(res);   // 404: do not confirm it exists
  return sendJson(res, order);
}
```
- `req.user` comes from the server-side session (W4), never from a header, a body field or a
  token claim the client can edit.
- Check the **object**, not only the route: `/orders/:id` must verify that this order
  belongs to the caller.
- Routes are denied unless a rule allows them; add a test that lists every route and fails
  on one with no authorization rule.
- Client-side route guards and hidden buttons are UX; the server check is the control.
- Multi-tenant apps: scope every query by the tenant id taken from the session.

## W10 — CORS policy
- **What:** Only named origins may read responses cross-origin, and only they may do so with
  credentials.
- **How:** An explicit origin allow-list compared by exact match; echo the origin only when
  it is on the list; `Vary: Origin`; credentials allowed only for listed origins; no CORS
  headers at all when the API is same-origin.
- **Anti-pattern:** `Access-Control-Allow-Origin: *` on an authenticated API; reflecting
  whatever `Origin` arrives together with `Access-Control-Allow-Credentials: true`;
  allow-listing by substring or by a regex that `evil-example.com` passes.

```js
const ALLOWED_ORIGINS = new Set(["https://app.example.com", "https://admin.example.com"]);
function corsHeaders(req) {
  const origin = req.headers["origin"];
  if (!origin || !ALLOWED_ORIGINS.has(origin)) return {};   // no CORS headers at all
  return {
    "Access-Control-Allow-Origin": origin,                  // exact echo of a listed origin
    "Access-Control-Allow-Credentials": "true",
    "Vary": "Origin",
  };
}
```
- Same-origin app and API: send no CORS headers.
- Public, unauthenticated, read-only resources may use `Access-Control-Allow-Origin: *` —
  never together with credentials, and never on an endpoint that reads the session.
- Compare origins by exact string match against the list. No `endsWith`, no regex, no `null`
  origin.
- Preflight: allow only the methods and headers the API uses; keep `Access-Control-Max-Age`
  modest.
- CORS is not access control: it only relaxes the browser's same-origin policy, and
  non-browser clients ignore it. W9 still decides.

## W11 — Supply chain and subresource integrity
- **What:** Only the dependency versions you reviewed are built and loaded.
- **How:** Commit the lockfile and install from it in CI; run the package manager's audit in
  CI; prefer self-hosting scripts; put an `integrity` hash on any cross-origin script or
  stylesheet; keep the third-party script list short.
- **Anti-pattern:** Loading a script from a CDN by floating version with no `integrity`;
  installing without the lockfile in CI; tag-manager scripts that can inject arbitrary code
  into authenticated pages.

```html
<script src="https://cdn.example.com/lib/1.2.3/lib.min.js"
        integrity="sha384-{BASE64_HASH}" crossorigin="anonymous"></script>
```
```bash
openssl dgst -sha384 -binary lib.min.js | openssl base64 -A
```
- Commit the lockfile; in CI install strictly from it (the package manager's "frozen" / "ci"
  install mode) so a build can never pick up an unreviewed version.
- Run the package manager's built-in audit command in CI and fail on high-severity findings;
  review dependency updates instead of auto-merging them.
- Prefer self-hosting third-party scripts (W2's `script-src 'self'` then covers them); if
  you must load cross-origin, pin an exact-version URL and add `integrity`.
- Scripts that change without notice (analytics, tag managers, chat widgets) cannot carry
  `integrity` — keep them off authenticated and payment pages, or load them in a sandboxed
  iframe.
- Disable dependency install scripts where your package manager allows it. Fewer
  dependencies is the strongest control.

## W12 — Secrets and client bundle hygiene
- **What:** Nothing secret is shipped to the browser, and the shipped bundle does not hand
  over the source.
- **How:** Secrets stay in server-side configuration; treat every client-exposed build
  variable as public; no source maps on the public origin; when the client needs a key,
  generate a non-extractable WebCrypto key (the web analog of C3).
- **Anti-pattern:** API secrets in the bundle or in a client-exposed environment variable;
  public `.map` files; a "hidden" key in JavaScript or WebAssembly.

```js
// A key the page can use but never read: extractable = false
const keyPair = await crypto.subtle.generateKey(
  { name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
// Store the CryptoKey object itself in IndexedDB (structured clone keeps it non-extractable).
// Send the PUBLIC key to the server once; sign challenges with the private key.
```
- Anything in the bundle is public: API secrets, signing keys and database credentials stay
  on the server, read at runtime from server-side configuration or a secrets manager.
- Build tools inline every variable carrying the framework's client prefix (for example
  `NEXT_PUBLIC_`, `VITE_`, `REACT_APP_`, `NUXT_PUBLIC_`, `PUBLIC_`, `EXPO_PUBLIC_`) into the
  bundle. A variable with one of those prefixes and `SECRET`, `PASSWORD` or `PRIVATE_KEY` in
  its name is a bug.
- A third-party API that needs a secret key is called from your server, not from the
  browser.
- Source maps: do not deploy `.map` files to the public origin; upload them to your
  error-reporting backend or serve them only to an authenticated internal network.
- Never commit `.env` files with real values; rotate any secret that reached the repository
  or a bundle.
- A non-extractable key stops key *export*, not key *use*: script running in the page (XSS)
  can still sign with it. W2 and W6 remain the primary defence.

## W13 — Client storage and caching
- **What:** Sensitive data does not persist in the browser or in shared caches after use.
- **How:** Keep tokens and personal data out of `localStorage`, `sessionStorage` and
  unencrypted IndexedDB; `Cache-Control: no-store` on authenticated responses;
  `Clear-Site-Data` at logout; never cache authenticated responses in a service worker; no
  secrets in URLs.
- **Anti-pattern:** A JWT in `localStorage`; authenticated JSON cached by a CDN or a service
  worker; session ids or reset tokens in query strings.

```
Cache-Control: no-store
Clear-Site-Data: "cache", "cookies", "storage"
```
- `Cache-Control: no-store` on every authenticated HTML and API response; public static
  assets with hashed file names may be cached long-term.
- `Clear-Site-Data` on the logout response wipes the HTTP cache, cookies and web storage for
  the origin.
- `localStorage`, `sessionStorage` and IndexedDB are readable by any script on the origin:
  keep session tokens, refresh tokens and personal data out of them. The session lives in an
  `HttpOnly` cookie (W4).
- Service workers: cache the app shell and public assets only, never authenticated API
  responses; version the caches and purge them at logout.
- Keep secrets out of URLs — they leak through history, logs and the `Referer` header. Use
  the request body or a header.
- Sensitive form fields: set the correct `autocomplete` token (`one-time-code`,
  `new-password`, or `off`) so browsers do not store them unintentionally.
- Offline data that must persist (a PWA): encrypt it with a non-extractable WebCrypto key
  (W12), and accept that XSS can still read it while the page is open.

## W14 — Security logging and error handling
- **What:** Failures tell an attacker nothing useful and tell the operator everything
  needed.
- **How:** Generic error responses with a correlation id; full detail only in server logs;
  log authentication, authorization and validation failures without secrets or personal
  data; collect CSP violation reports (the web analog of the C14 event stream).
- **Anti-pattern:** Stack traces or SQL errors in responses; logging tokens, passwords or
  full card numbers; different messages for "unknown user" and "wrong password".

```
Content-Security-Policy: {POLICY}; report-to csp
Reporting-Endpoints: csp="https://app.example.com/csp-reports"
```
```js
// One error handler: the detail goes to the log, the client gets a generic body.
import { randomUUID } from "node:crypto";
function onError(err, req, res) {
  const id = randomUUID();
  log.error({ id, route: req.url, userId: req.user?.id, err: err.stack });   // server only
  res.statusCode = 500;
  res.setHeader("Content-Type", "application/json");
  res.end(JSON.stringify({ error: "Something went wrong", id }));           // no stack, no SQL
}
```
- Log these events with user id, client address, time and outcome: login success and
  failure, logout, password or MFA change, authorization denial (W9), validation failure
  (W7), CSRF failure (W5), rate-limit hit (W15), CSP violation.
- Never log passwords, session ids, tokens, full payment card numbers, or whole request
  bodies. Redact by an allow-list of fields, not a block-list.
- Same response and same timing for "unknown user" and "wrong password".
- Disable the framework's debug / development mode and verbose error pages in production.
- CSP reports come from untrusted browsers: validate their size and shape, rate-limit the
  endpoint, and never render them unescaped in a dashboard.
- Send logs to a store the web application cannot modify or delete, and alert on spikes in
  the events above. This is the web's version of the playbook's threat bus (C14): one
  stream, one place that decides the response.

## W15 — Rate limiting and anti-automation
- **What:** Guessing, scraping and resource-exhaustion attempts are slowed on the server.
- **How:** Per-account and per-client throttles on login, password reset, signup and
  expensive endpoints; back-off or temporary lockout; respond `429` with `Retry-After`;
  apply the limit before the expensive work.
- **Anti-pattern:** Rate limiting in the browser; limiting only by client address (trivial
  to rotate) or only by account (lets an attacker lock users out) — use both.

```js
// In-memory sketch: fixed window per key. In production use a shared store so that
// every server instance sees the same counters.
const hits = new Map();
function allow(key, limit, windowMs, now = Date.now()) {
  const e = hits.get(key);
  if (!e || now - e.start >= windowMs) { hits.set(key, { start: now, n: 1 }); return true; }
  return ++e.n <= limit;
}
// Call BEFORE verifying the password: the hash (W8) is the expensive part.
function loginGate(res, username, clientIp) {
  const windowMs = 15 * 60_000;
  const acct = allow(`login:acct:${username}`, 5, windowMs);
  const ip = allow(`login:ip:${clientIp}`, 50, windowMs);
  if (acct && ip) return true;
  res.statusCode = 429; res.setHeader("Retry-After", "900"); res.end();
  return false;
}
```
- Limit by account **and** by client: account-only lets an attacker lock a victim out;
  client-only is defeated by rotating addresses.
- Cover login, signup, password reset, MFA verification, token refresh, search / export, and
  any endpoint that sends email or SMS.
- Return `429 Too Many Requests` with `Retry-After`; back off exponentially on repeat
  offenders rather than locking permanently.
- Take the client address from the connection, or from a forwarding header only when your
  own trusted proxy set it.
- Enforce at the edge when you have one, and again in the app for the per-account limits the
  edge cannot see.
- A challenge (proof-of-work or a human check) is a policy decision the server makes after
  the limits trip — never a client-side gate. Check accessibility before adopting one.

## W16 — Embedded web shell hardening
- **What:** Web content inside a native shell cannot reach native privileges, local files,
  or a debugger.
- **How:** Process / context isolation on; no Node or native bridge exposed to remote
  content; bridge messages allow-listed by origin; navigation and new windows allow-listed;
  web debugging off in release; local file access off.
- **Anti-pattern:** Loading remote pages in a view that has a native bridge;
  `nodeIntegration` on or `contextIsolation` off; a JavaScript interface exposed to every
  origin; debuggable web views in release.

Applies when the app's UI is web content inside a native shell. Harden the shell binary with
the native guide for its OS, and the web view here. One rule covers most of it: **remote
(network-loaded) content never gets a native bridge.**

### Electron
```js
const win = new BrowserWindow({
  webPreferences: {
    contextIsolation: true,             // page script cannot reach the preload's internals
    nodeIntegration: false,             // no require() in the page
    sandbox: true,                      // renderer runs in the OS sandbox
    webSecurity: true,                  // never switch off the same-origin policy
    allowRunningInsecureContent: false,
    preload: preloadPath,               // exposes a minimal API through contextBridge only
  },
});
win.webContents.setWindowOpenHandler(() => ({ action: "deny" }));
win.webContents.on("will-navigate", (event, url) => {
  if (new URL(url).origin !== APP_ORIGIN) event.preventDefault();
});
```
- Preload: expose named functions with `contextBridge.exposeInMainWorld`, never
  `ipcRenderer` itself. In every `ipcMain.handle`, validate `event.senderFrame.url` and
  every argument.
- Load the app from local files or a custom protocol, not a remote URL, and send a CSP (W2).
- Open external links in the OS browser, after checking that the scheme is `https:`.
- Release-build fuses (Electron's own fuses tool): turn **off** `RunAsNode`,
  `EnableNodeOptionsEnvironmentVariable` and `EnableNodeCliInspectArguments`; turn **on**
  `EnableEmbeddedAsarIntegrityValidation` and `OnlyLoadAppFromAsar`.
- No DevTools shortcut in release. Sign the app (macOS and Windows guides, C12).

### Android WebView
```kotlin
webView.settings.apply {
    javaScriptEnabled = true                 // only if the content needs it
    allowFileAccess = false
    allowContentAccess = false
    allowFileAccessFromFileURLs = false      // deprecated setters: still set them explicitly
    allowUniversalAccessFromFileURLs = false
    mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
    safeBrowsingEnabled = true
}
WebView.setWebContentsDebuggingEnabled(BuildConfig.DEBUG)    // off in release

webView.webViewClient = object : WebViewClient() {
    // returning true blocks the navigation
    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean =
        request.url.scheme != "https" || request.url.host != "app.example.com"
}
```
- Bridge: prefer `WebViewCompat.addWebMessageListener(webView, "bridge",
  setOf("https://app.example.com"), listener)` (Jetpack WebKit, first-party). It delivers
  messages only from the listed origins and reports the sender's origin. With the legacy
  `addJavascriptInterface`, every frame of every loaded page can call the object: use it
  only in a WebView that loads nothing but your bundled content.
- Bundled content: serve it through `WebViewAssetLoader` on an
  `https://appassets.androidplatform.net/` URL instead of `file://`.
- Put no secrets in loaded URLs or in `evaluateJavascript` strings; at logout clear
  `CookieManager` cookies and `WebStorage` data.
- A sensitive screen inside a WebView still needs `FLAG_SECURE` (android.md C13).

### iOS / macOS WKWebView
```swift
let config = WKWebViewConfiguration()
config.limitsNavigationsToAppBoundDomains = true        // with WKAppBoundDomains in Info.plist
config.preferences.javaScriptCanOpenWindowsAutomatically = false
let webView = WKWebView(frame: .zero, configuration: config)
#if !DEBUG
if #available(iOS 16.4, macOS 13.3, *) { webView.isInspectable = false }
#endif

// WKNavigationDelegate: allow only the app's own origin
func webView(_ webView: WKWebView, decidePolicyFor action: WKNavigationAction,
             decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
    let url = action.request.url
    decisionHandler(url?.scheme == "https" && url?.host == "app.example.com" ? .allow : .cancel)
}

// WKScriptMessageHandler: accept bridge messages only from the main frame of that origin
func userContentController(_ controller: WKUserContentController,
                           didReceive message: WKScriptMessage) {
    guard message.frameInfo.isMainFrame,
          message.frameInfo.securityOrigin.host == "app.example.com" else { return }
    // validate the shape of message.body, then act
}
```
- `WKAppBoundDomains` (an `Info.plist` array of at most 10 domains) limits where the web
  view may navigate and which pages get script-message and cookie access.
- Bundled content: load it with `loadFileURL(_:allowingReadAccessTo:)` scoped to one
  directory, or through a custom `WKURLSchemeHandler`; never grant read access to the whole
  container.
- Use a non-persistent `WKWebsiteDataStore` for sensitive sessions, or clear the data store
  at logout.
- Keep App Transport Security strict (ios.md C11 / C12) — it applies to WKWebView loads too.

### Tauri and Capacitor
Key names change between major versions — confirm them against the framework's current
documentation.
- **Tauri:** keep the restrictive CSP in the app configuration (`app.security.csp`) and do
  not disable it to "make something work"; grant each window only the commands it needs
  through capabilities / permissions, with no wildcard permission and no command exposed to
  remote URLs; validate every command argument in Rust, because the web view is untrusted
  input exactly like an HTTP client (W7); disable devtools in release builds.
- **Capacitor:** in the Capacitor configuration, no `server.url` pointing at a remote site
  in release, cleartext off, `server.allowNavigation` empty or minimal, web-contents
  debugging off in release; install only the plugins the app uses and treat every plugin
  call argument as untrusted on the native side; apply the Android WebView and WKWebView
  settings above, since Capacitor builds on both.

### All shells
- If the shell must show third-party pages, open them in the system browser (or
  `SFSafariViewController` / Custom Tabs), which has no bridge into your app.
- The web content inside the shell still needs W2, W6 and W11–W13.
- For a mobile audit these map to MASVS-PLATFORM-2.

---

## Verification matrix

Static rows are automated by `verify/verify.sh --platform web`; the rest need a deployed
test environment.

| Control | Test that must pass |
|---|---|
| W1 | `http://` request → 301/308 to `https://`; HTTPS response carries HSTS with max-age ≥ 31536000 |
| W2 | Response carries an enforced CSP; an injected `<script>` without the nonce does not run |
| W3 | Response carries nosniff, Referrer-Policy, Permissions-Policy; the page refuses to render inside a cross-origin frame |
| W4 | Session cookie has the `__Host-` prefix, Secure, HttpOnly, SameSite; the id changes at login; the old id is dead after logout |
| W5 | Cross-site POST without the token → 403; the same request from the app's own page → accepted |
| W6 | `<img src=x onerror=alert(1)>` submitted to every reflected / stored field → rendered as text |
| W7 | Injection strings and out-of-range values → 4xx from server-side validation, no interpreter error |
| W8 | The password store holds only Argon2id / scrypt hashes; a step-up operation without a valid assertion → rejected by the server |
| W9 | User A requests user B's object id → 403 / 404 |
| W10 | Request with `Origin: https://evil.example` → no `Access-Control-Allow-Origin` in the response |
| W11 | Clean install from the lockfile succeeds; the audit passes; every cross-origin `<script>` has `integrity` |
| W12 | Scan of the built bundle → no secret-like literals; no `.map` file reachable on the public origin |
| W13 | After login, web storage holds no token; authenticated responses carry `Cache-Control: no-store` |
| W14 | Forced server error → generic body with a correlation id, no stack trace; the event is in the server log without secrets |
| W15 | Repeated failed logins → `429` / lockout before the password check runs |
| W16 | Release shell: a remote page cannot call the native bridge; a web inspector cannot attach |

---

## Mapping to the native catalog (C1–C16)

Use this when an app has both a native client and a web client, to see which native control
has a web counterpart.

| Cn | On the web | Web control |
|---|---|---|
| C1 Obfuscation / shrink | Weak analog only: minify, ship no source maps | W12 |
| C2 Native logic | Move sensitive logic to the server (WebAssembly is readable too) | W9 |
| C3 Hardware-backed keys | Secrets stay server-side; non-extractable WebCrypto keys in the browser | W12 |
| C4 Encrypted storage | Keep sensitive data out of web storage and caches | W13 |
| C5 Self integrity | No equivalent for the app's own code; `integrity` covers subresources | W11 |
| C6 Attestation | No hardware attestation in browsers; server-side abuse controls instead | W15 |
| C7–C10 Root / VM / debugger / hook detection | Not applicable in a browser | — |
| C11 TLS pinning | Pinning impossible; HTTPS + HSTS | W1 |
| C12 Config hardening | Security headers, CSP, cookie flags, CORS | W2, W3, W4, W10 |
| C13 Capture / overlay protection | Capture cannot be blocked; clickjacking defence is the overlay analog | W3 |
| C14 Threat bus + policy | Server-side security event log + CSP reporting | W14 |
| C15 Biometric-gated operations | WebAuthn / passkey step-up, verified by the server | W8 |
| C16 Anti-leak | No secrets in logs, errors, caches or URLs | W13, W14 |

Web-only controls with no native counterpart: W5 (CSRF), W6 (XSS), W7 (injection), W9
(authorization), W16 (web shells).

---

## ASVS 5.0 mapping (compliance traceability)

Each web control maps to chapters of the OWASP **Application Security Verification Standard
5.0**. Chapters are cited by number and name only — requirement numbers change between ASVS
versions, so confirm current ids on the OWASP ASVS project page before quoting them in an
audit.

| Wn | Control | ASVS 5.0 chapter(s) |
|---|---|---|
| W1 | Transport security | V12 Secure Communication |
| W2 | Content Security Policy | V3 Web Frontend Security |
| W3 | Security headers / anti-clickjacking | V3 Web Frontend Security |
| W4 | Session and cookie hardening | V7 Session Management, V3 Web Frontend Security |
| W5 | CSRF defence | V3 Web Frontend Security |
| W6 | Output encoding / DOM XSS | V1 Encoding and Sanitization |
| W7 | Input validation / injection | V1 Encoding and Sanitization, V2 Validation and Business Logic |
| W8 | Authentication | V6 Authentication |
| W9 | Authorization | V8 Authorization |
| W10 | CORS | V3 Web Frontend Security, V4 API and Web Service |
| W11 | Supply chain / SRI | V15 Secure Coding and Architecture, V3 Web Frontend Security |
| W12 | Secrets / bundle hygiene | V13 Configuration, V11 Cryptography |
| W13 | Client storage / caching | V14 Data Protection |
| W14 | Logging / error handling | V16 Security Logging and Error Handling |
| W15 | Rate limiting / anti-automation | V2 Validation and Business Logic, V6 Authentication |
| W16 | Embedded web shell | V3 Web Frontend Security for the content; MASVS-PLATFORM-2 for a mobile WebView |

**Scoring tie-in:** in `assess.md`, sum present (1.0) / partial (0.5) / missing (0) per ASVS
chapter for a coverage score, the same way the native controls roll up by MASVS category.
