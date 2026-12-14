# Web framework notes

`web.md` defines **what** a web app needs (controls W1–W16). This file says **where each
control lives** in the frameworks people actually ship: what the framework already does for
you, what you must switch on, and the escape hatches that undo its protection. Read `web.md`
first; work by `Wn` id.

> **How to use this file.**
> - Find the stack (table below), then read one front-end section and one back-end section.
>   A single-page app is only half an app: W4, W5, W7, W8, W9, W10, W14 and W15 are enforced
>   by the back end, whatever the front end is.
> - **Prefer the framework's built-in feature** over hand-written code, and hand-written
>   code on the standard library over a new dependency.
> - **A control the framework provides is only "present" if nobody switched it off.** Each
>   section ends with the escape hatches to grep for (`assess.md` has the commands).
> - APIs move between major versions. Names here are correct for the versions current when
>   this was written — confirm them against the framework's own documentation before relying
>   on a detail.

---

## Detect the stack

| Found in the repo | Stack | Sections to read |
|---|---|---|
| `angular.json`, `@angular/core` in `package.json` | Angular | Angular + the back end it calls |
| `next.config.*`, `next` in `package.json` | Next.js | Next.js (it is front end **and** back end), React |
| `react` in `package.json` with Vite or another bundler | React SPA | React + the back end it calls |
| `nuxt.config.*`, or `vue` in `package.json` | Nuxt / Vue | Vue and Nuxt (+ the back end for a plain Vue SPA) |
| `svelte.config.js` | Svelte / SvelteKit | Svelte and SvelteKit |
| `*.csproj` with `Microsoft.NET.Sdk.Web` | ASP.NET Core | ASP.NET Core |
| `*.razor` files, `Microsoft.NET.Sdk.BlazorWebAssembly` | Blazor | Blazor + ASP.NET Core |
| `go.mod` | Go | Go |
| `Cargo.toml` with `axum` or `actix-web` | Rust | Rust |
| `composer.json`, `artisan`, `symfony.lock`, `*.php` | PHP (Laravel / Symfony / plain) | PHP |
| `package.json` with `express`, `fastify` or `@nestjs/core` | Node.js server | Node.js |

---

## Angular

- **Built in, keep it on:** templates escape every interpolated value, and `[innerHTML]`
  bindings pass through the built-in sanitizer (W6); `HttpClient` reads an `XSRF-TOKEN`
  cookie and sends it back as the `X-XSRF-TOKEN` header on same-origin mutating requests
  (W5, client half); ahead-of-time compilation, so no template is compiled in the browser;
  production builds ship no source maps by default (W12).
- **W2 —** Give Angular the per-response nonce through the `ngCspNonce` attribute on the
  root element (or the `CSP_NONCE` injection token) so the styles and scripts it inserts
  carry it. Strict policies may need `inlineCritical` CSS turned off. At T3 enable Trusted
  Types with the policy name `angular` (`trusted-types angular; require-trusted-types-for
  'script'`).
- **W5 —** The client half is automatic, the server half is not: the back end must set the
  `XSRF-TOKEN` cookie and verify the header on every non-GET request. Custom names go in
  `provideHttpClient(withXsrfConfiguration({ cookieName, headerName }))`. The header is not
  sent to absolute or cross-origin URLs.
- **W9 —** Route guards (`canActivate`, `canMatch`) and hidden menu items are UX. Every API
  they protect must check authorization itself.
- **W11 —** `"subresourceIntegrity": true` in the production build options adds `integrity`
  to the bundles Angular emits.
- **W12 —** Everything in `environment.ts` is in the bundle; it is configuration, never a
  secret. Keep `"sourceMap": false` for production.
- **W13 —** In `ngsw-config.json` never list authenticated API routes under `dataGroups`.
  Keep tokens out of `localStorage` and out of state that a persistence plugin writes to
  storage.
- **Server rendering:** do not put secrets or another user's data in the state transferred
  to the browser.
- **Escape hatches:** `bypassSecurityTrustHtml` / `Script` / `Style` / `Url` /
  `ResourceUrl`; `ElementRef.nativeElement.innerHTML`; `Renderer2.setProperty(el,
  'innerHTML', …)`; building a template string from user data.

## React

- **Built in, keep it on:** JSX escapes every value it renders as text or as an attribute
  (W6).
- **W6 —** Not covered by that escaping: `dangerouslySetInnerHTML`; URLs in `href` / `src` /
  `action` (validate the scheme — `web.md` W6 `safeUrl`); refs used to set `innerHTML`;
  spreading an untrusted object into props (`<div {...data}>` lets it supply
  `dangerouslySetInnerHTML`).
- **W2 —** A bundled build needs no inline script, so `script-src 'self'` plus hashes works
  for a static deploy. CSS-in-JS libraries need the nonce passed to them, or `style-src`
  loosened deliberately.
- **W4 / W13 —** Keep the session in an `HttpOnly` cookie set by the back end. Do not put
  tokens in `localStorage`, `sessionStorage`, or a state store that is persisted to them.
- **W9 —** Conditional rendering and client-side routers hide UI; they authorize nothing.
- **W12 —** The bundler inlines client-prefixed variables (`VITE_` with Vite, `REACT_APP_`
  with Create React App). Vite ships no source maps unless `build.sourcemap` is set.
- **Escape hatches:** `dangerouslySetInnerHTML`, `innerHTML` through a ref, `eval` / `new
  Function`, `javascript:` URLs.

## Next.js

Next.js is a back end too: Server Components, Server Actions and Route Handlers run on the
server and are reachable over HTTP. Treat each one as a public endpoint.

```ts
// middleware.ts — one nonce per request (W2). From Next.js 16: proxy.ts, function named proxy.
import { NextRequest, NextResponse } from "next/server";
export function middleware(request: NextRequest) {
  const nonce = Buffer.from(crypto.randomUUID()).toString("base64");
  const csp = `default-src 'self'; script-src 'self' 'nonce-${nonce}' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'`;
  const requestHeaders = new Headers(request.headers);
  requestHeaders.set("x-nonce", nonce);
  requestHeaders.set("Content-Security-Policy", csp);
  const response = NextResponse.next({ request: { headers: requestHeaders } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}
```
- **Built in, keep it on:** React's escaping (W6); Server Actions accept only POST and
  compare `Origin` with the host (W5, partial); production errors from Server Components
  reach the browser as a digest, not a message (W14); no browser source maps unless
  `productionBrowserSourceMaps` is set (W12).
- **W2 / W3 —** Static headers (W1, W3) go in `headers()` in the Next.js config; a
  nonce-based CSP needs the middleware above, and nonces force dynamic rendering. Set
  `poweredByHeader: false`.
- **W4 —** Set the session cookie through the `cookies()` API with `{ httpOnly: true,
  secure: true, sameSite: "lax", path: "/" }` and a `__Host-` name.
- **W5 —** Route Handlers (`route.ts`) have **no** built-in CSRF protection: apply `web.md`
  W5 to every one that changes state under cookie authentication. Keep the
  `serverActions.allowedOrigins` config list minimal.
- **W7 / W9 —** Every Server Action and Route Handler authenticates, authorizes and
  validates its own arguments — they can be called directly, with any arguments, by anyone.
  Do the authorization check next to the data access, not only in middleware and not only in
  a layout: middleware alone is not an authorization boundary.
- **W7 —** Allow-list `redirect()` targets; allow-list image hosts in
  `images.remotePatterns`.
- **W12 —** Only `NEXT_PUBLIC_` variables reach the browser, and they reach every browser.
  Mark server-only modules with `import "server-only"` so a client import fails the build.
  Props passed from a Server Component to a Client Component are serialized into the page:
  pass the fields needed, never a whole database row.
- **Escape hatches:** `dangerouslySetInnerHTML`; a `NEXT_PUBLIC_` variable holding a secret;
  a Server Action without its own auth check; `Access-Control-Allow-Origin: *` on a Route
  Handler.

## Vue and Nuxt

- **Built in, keep it on:** `{{ }}` interpolation and `v-bind` escape their values (W6).
- **W6 —** Not covered: `v-html`; `innerHTML` in a render function; untrusted URLs in
  `:href` / `:src`; untrusted values in `:style`. Never use user-supplied text as a
  component template, and never mount Vue on markup that already contains user-controlled
  content.
- **W12 —** Vite inlines `VITE_` variables. In Nuxt, `runtimeConfig.public` (and
  `NUXT_PUBLIC_` variables) go to the browser; the rest of `runtimeConfig` stays on the
  server — keep secrets there and read them only in `server/` code.
- **Nuxt as a back end:** routes under `server/api` and `server/routes` are public endpoints
  with no built-in CSRF protection — apply W5, W7 and W9 to each. Set W1–W3 headers for
  every route with `routeRules: { "/**": { headers: { … } } }`.
- **W4 / W13 —** As for React: `HttpOnly` cookie session; no tokens in web storage or in a
  persisted store.
- **W9 —** Navigation guards and route middleware on the client are UX only.
- **Escape hatches:** `v-html`, `innerHTML`, dynamic component templates, a secret under
  `runtimeConfig.public`.

## Svelte and SvelteKit

- **Built in, keep it on:** `{expression}` is escaped (W6). SvelteKit: a built-in CSP option
  (`kit.csp`, nonces for rendered pages and hashes for prerendered ones) (W2); an origin
  check on form submissions (`kit.csrf`, on by default) (W5); cookies set through
  `cookies.set` default to `httpOnly`, `secure` and `sameSite: "lax"` (W4); private
  environment modules (`$env/static/private`, `$env/dynamic/private`) cannot be imported
  into client code (W12).
- **W2 / W3 —** Turn `kit.csp` on with explicit directives; set the remaining headers in the
  `handle` hook.
- **W7 / W9 —** `load` functions in `+page.server` / `+layout.server` files, form actions
  and `+server` endpoints are public: validate input and authorize in each. A check in a
  layout does not protect the endpoints under it.
- **W12 —** Only `PUBLIC_`-prefixed variables are exposed. Whatever a server `load` function
  returns is sent to the browser — return the fields needed, not whole records.
- **Escape hatches:** `{@html …}`; the `kit.csrf` origin check switched off; a secret in a
  `PUBLIC_` variable; `cookies.set` with `httpOnly: false`.

## ASP.NET Core

```csharp
// Program.cs — W1, W3, W4, W5, W9, W14, W15 wired once, for every endpoint
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.Authorization;

var builder = WebApplication.CreateBuilder(args);
builder.WebHost.ConfigureKestrel(o => o.AddServerHeader = false);
builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme).AddCookie(o =>
{
    o.Cookie.Name = "__Host-session";
    o.Cookie.HttpOnly = true;
    o.Cookie.SecurePolicy = CookieSecurePolicy.Always;
    o.Cookie.SameSite = SameSiteMode.Lax;
});
builder.Services.AddAuthorizationBuilder()   // deny by default: anonymous endpoints must opt out
    .SetFallbackPolicy(new AuthorizationPolicyBuilder().RequireAuthenticatedUser().Build());
builder.Services.AddAntiforgery();
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("auth", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 5, Window = TimeSpan.FromMinutes(1) }));
});

var app = builder.Build();
if (!app.Environment.IsDevelopment()) { app.UseExceptionHandler("/error"); app.UseHsts(); }
app.UseHttpsRedirection();
app.Use(async (ctx, next) =>
{
    var h = ctx.Response.Headers;
    h.XContentTypeOptions = "nosniff";
    h["Referrer-Policy"] = "strict-origin-when-cross-origin";
    h.ContentSecurityPolicy = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'";
    await next();
});
app.UseAuthentication();
app.UseAuthorization();
app.UseAntiforgery();
app.UseRateLimiter();
app.MapPost("/login", () => Results.Ok()).AllowAnonymous().RequireRateLimiting("auth");
app.Run();
```
- **Built in, keep it on:** Razor (`@value`) HTML-encodes output (W6); anti-forgery tokens
  are generated and validated for Razor Pages and for form-bound minimal-API endpoints (W5);
  the Identity password hasher is a salted, iterated PBKDF2 (W8); the rate-limiting
  middleware (W15); HSTS and HTTPS-redirection middleware (W1); Entity Framework Core LINQ
  queries are parameterized (W7).
- **W1 —** `UseHsts()` sends nothing on localhost and defaults to 30 days: set `MaxAge` (one
  year or more) and `IncludeSubDomains` in `AddHsts`. Behind a reverse proxy, configure
  forwarded headers so the app knows the request was HTTPS.
- **W2 / W3 —** There is no built-in CSP or security-headers middleware: set them in one
  middleware as above (generate a nonce per request for pages that need inline script), or
  at the reverse proxy.
- **W4 —** The cookie defaults are `HttpOnly` and `SameSite=Lax`, but `SecurePolicy`
  defaults to "same as request" — set `Always`. The cookie handler issues a fresh ticket at
  sign-in; sign out with `SignOutAsync`.
- **W5 —** MVC controllers are not protected automatically: add
  `AutoValidateAntiforgeryTokenAttribute` as a global filter. JSON APIs authenticated by
  cookie need the token in a request header (or the `web.md` W5 fetch-metadata check).
- **W7 —** Bind requests to dedicated request models, never to entity classes
  (over-posting). `FromSql` / `FromSqlInterpolated` parameterize their interpolated values;
  `FromSqlRaw` and `ExecuteSqlRaw` do not. Use `LocalRedirect` (or `Url.IsLocalUrl`) for
  return URLs.
- **W9 —** Set a fallback policy as above, then check ownership per object with
  `IAuthorizationService.AuthorizeAsync(user, resource, policy)`. `[Authorize]` on a
  controller says nothing about which rows the caller may read.
- **W10 —** `AddCors` with `WithOrigins("https://app.example.com")`. The framework refuses
  `AllowAnyOrigin()` together with `AllowCredentials()`; do not work around it with
  `SetIsOriginAllowed(_ => true)`.
- **W12 —** Keep secrets out of `appsettings.json` and out of the repo: user secrets in
  development, environment variables or a secret store in production. Set `AllowedHosts`.
- **W14 —** The developer exception page and detailed errors are for the Development
  environment only; check `ASPNETCORE_ENVIRONMENT` on the deployed host.
- **Escape hatches:** `Html.Raw(`, `FromSqlRaw($"…")`, `[IgnoreAntiforgeryToken]`,
  `[AllowAnonymous]` on a controller, `SetIsOriginAllowed(_ => true)`,
  `ServerCertificateCustomValidationCallback` that returns true (or
  `DangerousAcceptAnyServerCertificateValidator`), `UseDeveloperExceptionPage()` outside a
  Development check.

## Blazor

Blazor has three render modes with three different trust boundaries. Find out which ones the
app uses (`@rendermode`, the project SDK) before choosing controls.

- **Built in, keep it on (all modes):** Razor components encode every rendered value (W6).
- **Blazor WebAssembly (and the client project of a Blazor Web App):** the whole app —
  assemblies included — is downloaded to the browser and can be decompiled and modified. No
  secrets in it (`wwwroot/appsettings.json` is a public file) (W12). `AuthorizeView` and
  `[Authorize]` there only hide UI: every API the client calls must authenticate and
  authorize by itself (W9). A CSP for it needs `'wasm-unsafe-eval'` in `script-src` (W2).
- **Interactive server rendering:** the UI runs on the server and talks to the browser over
  a WebSocket circuit. Treat every event-handler argument and every JS-interop return value
  as untrusted input (W7). Authorization is evaluated when a component renders, not on each
  event: re-check it inside the handler that performs a sensitive action (W9). Do not read
  `HttpContext` from interactive components. The CSP needs `connect-src 'self'` for the
  WebSocket (W2). Limit circuits and message sizes (`CircuitOptions`, the hub's
  `MaximumReceiveMessageSize`) (W15), and keep `DetailedErrors` off in production (W14).
- **Static server rendering (forms):** `EditForm` adds the anti-forgery token; a plain
  `<form method="post">` needs the `AntiforgeryToken` component, and `app.UseAntiforgery()`
  must be in the pipeline (W5).
- **All modes:** the back end is ASP.NET Core — the previous section applies in full.
- **Escape hatches:** `(MarkupString)` casts and `MarkupString` values built from user data;
  `IJSRuntime` calls into `eval` or into code that sets `innerHTML`; a secret or a
  server-only rule placed in a WebAssembly project; `[AllowAnonymous]` on a routable
  component.

## Go

```go
// W1–W3, W5, W7, W15 on the standard library (http.CrossOriginProtection needs Go 1.25+)
package main

import (
	"net/http"
	"time"
)

func secure(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Strict-Transport-Security", "max-age=63072000; includeSubDomains")
		h.Set("Content-Security-Policy", "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		r.Body = http.MaxBytesReader(w, r.Body, 1<<20) // cap request bodies at 1 MiB
		next.ServeHTTP(w, r)
	})
}

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /transfer", func(w http.ResponseWriter, r *http.Request) { /* … */ })
	csrf := http.NewCrossOriginProtection() // rejects cross-origin state-changing browser requests
	srv := &http.Server{
		Addr:              ":8443",
		Handler:           secure(csrf.Handler(mux)),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
	}
	_ = srv.ListenAndServeTLS("cert.pem", "key.pem")
}
```
- **Built in, keep it on:** `html/template` escapes by context (HTML, attribute, JavaScript,
  URL) (W6); `database/sql` placeholders (W7); `crypto/tls` verifies certificates and
  defaults to modern protocol versions (W1); `http.CrossOriginProtection` (Go 1.25+) (W5);
  `crypto/rand` for tokens.
- **Not built in — you must add:** security headers and CSP (W2, W3: the middleware above);
  cookie flags — `http.Cookie{Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode}`
  with a `__Host-` name (W4); server timeouts and `http.MaxBytesReader` —
  `http.ListenAndServe` has no timeouts at all (W15); authorization — the router has no
  concept of a user, so wrap every non-public route in one authentication middleware and
  check ownership in the handler (W9); password hashing with `golang.org/x/crypto/argon2`
  (or `bcrypt`) and comparison with `crypto/subtle.ConstantTimeCompare` (W8); per-client
  throttling with `golang.org/x/time/rate` (W15).
- **W7 —** Decode JSON into a struct with `DisallowUnknownFields()`, then validate ranges
  and lengths. Open user-named files through `os.Root` (Go 1.24+) or check
  `filepath.IsLocal` first. Pass arguments to `exec.Command` as separate strings — never
  through `sh -c`.
- **W11 —** Commit `go.sum`; run `govulncheck ./...` in CI.
- **W14 —** Log with `log/slog`; send the client a generic message — never `err.Error()`
  from a database or file-system call.
- **Routers and frameworks (Gin, Echo, Chi, Fiber):** the same rules apply. Run them in
  release mode, configure trusted proxies explicitly (the default may trust every
  `X-Forwarded-For`), and use their binding and validation for W7.
- **Escape hatches:** `text/template` used for HTML; `template.HTML(`, `template.JS(` and
  `template.URL(` conversions of user data; SQL built with `fmt.Sprintf` or `+`;
  `InsecureSkipVerify: true`; `math/rand` for tokens; `http.ListenAndServe` in production;
  `exec.Command("sh", "-c", …)`.

## Rust

Examples use axum with `tower-http`; actix-web has the same building blocks under other
names (`DefaultHeaders`, `PayloadConfig`, `JsonConfig`, guards and extractors).

```rust
// axum + tower-http — W1–W3 headers, W10 CORS allow-list and W15 timeout on every route
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::{routing::post, Router};
use std::time::Duration;
use tower_http::{cors::CorsLayer, set_header::SetResponseHeaderLayer, timeout::TimeoutLayer};

fn app() -> Router {
    let set = |name, value| SetResponseHeaderLayer::overriding(name, HeaderValue::from_static(value));
    let cors = CorsLayer::new()
        .allow_origin(HeaderValue::from_static("https://app.example.com"))
        .allow_methods([Method::GET, Method::POST])
        .allow_credentials(true);
    Router::new()
        .route("/transfer", post(|| async { "ok" }))
        .layer(set(header::STRICT_TRANSPORT_SECURITY, "max-age=63072000; includeSubDomains"))
        .layer(set(header::CONTENT_SECURITY_POLICY, "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"))
        .layer(set(header::X_CONTENT_TYPE_OPTIONS, "nosniff"))
        .layer(set(header::REFERRER_POLICY, "strict-origin-when-cross-origin"))
        .layer(TimeoutLayer::with_status_code(StatusCode::REQUEST_TIMEOUT, Duration::from_secs(30)))
        .layer(cors)
}
```
- **Built in, keep it on:** typed extractors (`Json<T>`, `Query<T>`, `Path<T>`) reject input
  that does not parse into the type (W7); axum caps request bodies (2 MB by default —
  `DefaultBodyLimit`) (W15); compile-time-escaping template engines escape by default (W6);
  the TLS stacks verify certificates by default (W1); query macros and `.bind()` parameters
  keep data out of SQL text (W7).
- **Not built in — you must add:** security headers and CSP (W2, W3: the layers above); CSRF
  protection — apply the `web.md` W5 fetch-metadata check in one middleware (W5); cookie
  flags — build cookies with `secure(true)`, `http_only(true)` and
  `same_site(SameSite::Lax)` (W4); password hashing with a maintained Argon2id crate and a
  constant-time comparison (W8); rate limiting as a tower layer in front of the
  authentication routes (W15).
- **W7 —** Add `#[serde(deny_unknown_fields)]` to request types and validate ranges and
  lengths after deserializing: a value that parses is not yet a valid value.
- **W9 —** Make the authenticated user an extractor (`FromRequestParts`) that fails the
  request when there is no valid session. A handler that does not take it as an argument is
  then visibly public; ownership of the object is still checked in the handler.
- **W10 —** `CorsLayer` with an explicit origin list. Never `CorsLayer::permissive()` or
  `Any` in production.
- **W11 —** Commit `Cargo.lock`, build with `--locked`, and check the lockfile against the
  RustSec advisory database in CI.
- **W14 —** A panic in a handler is a 500 at best and a dropped connection at worst: no
  `unwrap()` or `expect()` on anything derived from the request. Map errors to a generic
  response and log the detail server-side.
- **Escape hatches:** `danger_accept_invalid_certs(true)`; SQL assembled with `format!`;
  `CorsLayer::permissive()`; `unsafe` blocks that parse request data; "pre-escaped" or
  `safe`-filtered template values; `Command::new("sh").arg("-c")`.

## PHP

```php
<?php
// Plain PHP — W4 session cookie, W5 token, W7 query, W8 password, W6 output
ini_set('session.use_strict_mode', '1');
session_name('__Host-session');
session_set_cookie_params(['path' => '/', 'secure' => true, 'httponly' => true, 'samesite' => 'Lax']);
session_start();

$_SESSION['csrf'] ??= bin2hex(random_bytes(32));
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !hash_equals($_SESSION['csrf'], $_POST['csrf'] ?? '')) {
    http_response_code(403);
    exit;
}

$pdo = new PDO($dsn, $dbUser, $dbPass, [PDO::ATTR_EMULATE_PREPARES => false, PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION]);
$stmt = $pdo->prepare('SELECT id, name, password_hash FROM users WHERE email = ?');
$stmt->execute([$_POST['email'] ?? '']);
$row = $stmt->fetch(PDO::FETCH_ASSOC);
if ($row && password_verify($_POST['password'] ?? '', $row['password_hash'])) {
    session_regenerate_id(true);   // new session id at login
    $_SESSION['uid'] = $row['id'];
    echo '<p>Hello, ' . htmlspecialchars($row['name'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') . '</p>';
}
```
- **Plain PHP — nothing is on by default.** Escape every output with `htmlspecialchars` as
  above (W6); use PDO prepared statements with emulation off (W7); `password_hash($password,
  PASSWORD_ARGON2ID)`, `password_verify`, `password_needs_rehash` (W8); `random_bytes` for
  tokens and `hash_equals` to compare them (W5); session settings as above (W4). In
  `php.ini`: `display_errors=Off`, `log_errors=On`, `expose_php=Off`,
  `allow_url_include=Off` (W14). Store uploads outside the web root under a generated name,
  and never trust the client-supplied file type (W7).
- **Laravel — built in, keep it on:** Blade `{{ }}` escapes (W6); CSRF middleware on the
  `web` route group (`@csrf` in forms) (W5); the query builder and Eloquent parameterize
  (W7); `Hash::make` (W8); mass-assignment protection through `$fillable` (W7); the
  `throttle` middleware (W15); gates and policies (W9); encrypted cookies (W4).
- **Laravel — you must configure:** `APP_DEBUG=false` and `APP_ENV=production` on every
  deployed host — the debug page prints environment values (W14, W12);
  `SESSION_SECURE_COOKIE=true` (W4); a middleware for CSP and security headers, with
  `Vite::useCspNonce()` for script nonces (W2, W3); `config/cors.php` with explicit
  `allowed_origins` whenever `supports_credentials` is true (W10); routes in
  `routes/api.php` have no CSRF middleware — use token authentication there, or the
  first-party SPA cookie authentication that brings CSRF protection with it (W5).
- **Symfony — built in, keep it on:** Twig autoescaping (W6); CSRF tokens in the Form
  component (W5); Doctrine parameter binding (W7); the `auto` password hasher (W8);
  firewalls, `access_control` and voters (W9); `login_throttling` and the RateLimiter
  component (W15); the secrets vault (W12).
- **Symfony — you must configure:** `APP_ENV=prod` and `APP_DEBUG=0` — the profiler and
  debug toolbar must never be reachable in production (W14);
  `framework.session.cookie_secure: auto` and `cookie_samesite: lax` (W4); a response
  listener for CSP and security headers (W2, W3); deny by default in `access_control`, then
  voters for per-object checks (W9).
- **Escape hatches:** Blade `{!! !!}`; Twig `|raw` and `{% autoescape false %}`; `DB::raw`,
  `whereRaw`, `selectRaw` or DQL built by concatenation; `$guarded = []` and
  `Model::unguard()`; entries in the CSRF middleware's exception list; `csrf_protection:
  false`; `unserialize()`, `include` / `require`, `eval`, `extract()` or shell functions
  (`exec`, `system`, `shell_exec`, `passthru`) on request data; `md5` / `sha1` for
  passwords; `==` to compare tokens; `CURLOPT_SSL_VERIFYPEER` set to false or `'verify' =>
  false`.

## Node.js

The server-side snippets in `web.md` are dependency-free Node.js and apply as written.
Framework specifics:

- **Express:** call `app.disable("x-powered-by")` (W3). Set `trust proxy` to the exact
  number of proxies in front of the app — never `true` — or client addresses and the HTTPS
  flag can be forged, which breaks W15 throttles and `Secure` cookies. Keep the body-parser
  size limit (W15). Its default error handler sends stack traces unless
  `NODE_ENV=production` (W14). `res.send(string)` and most template engines' "unescaped"
  tags do no escaping (W6).
- **Fastify:** declare a JSON schema for the body, query string and params of every route —
  validation is built in but only for routes that have one (W7). Keep `bodyLimit` (W15).
- **NestJS:** register `ValidationPipe({ whitelist: true, forbidNonWhitelisted: true })`
  globally (W7); register the authentication guard globally (`APP_GUARD`) and mark public
  routes explicitly, so a new controller is protected by default (W9); pass an explicit
  origin list to `enableCors` (W10).
- **All:** headers and CSP through one middleware or hook (W2, W3); cookie flags and CSRF as
  in `web.md` W4 and W5; driver placeholders for SQL (W7); `execFile` / `spawn` with an
  argument array — never `exec` with a built string (W7); never deep-merge request JSON into
  an existing object (prototype pollution) (W7); `node:crypto` `scrypt` and
  `timingSafeEqual` (W8); install with `npm ci` from the lockfile and run `npm audit` in CI
  (W11).
- **Escape hatches:** `rejectUnauthorized: false` and `NODE_TLS_REJECT_UNAUTHORIZED=0`;
  `cors()` with no options (allows every origin) and `origin: true` (reflects any origin);
  `eval`, `new Function` and `vm` on request data; `child_process.exec` with a template
  string; `trust proxy` set to `true`.
