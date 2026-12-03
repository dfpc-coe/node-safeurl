# CHANGELOG

## Emoji Cheatsheet
- :pencil2: doc updates
- :bug: when fixing a bug
- :rocket: when making general improvements
- :white_check_mark: when adding tests
- :arrow_up: when upgrading dependencies
- :tada: when adding new features

## Version History

### Pending Fixed

### v1.10.0 - 2026-12-03

- :tada: Add a `maxBytes` option to `fetch` that refuses a response declaring a larger `Content-Length` and fails the read of a body that exceeds it while streaming
- :bug: `fetch` no longer forwards credential headers (`Authorization`, `Cookie`, `Proxy-Authorization`, and names containing `authorization`, `token`, `api-key`, `secret`, `password` or `credential`) when a redirect leaves the origin of the original request; `sensitiveHeaders` adds further names
- :rocket: Discard the body of a redirect response before following it

### v1.9.0 - 2026-12-01

- :tada: Add `installGlobalGuard()`/`uninstallGlobalGuard()`/`guardedAgent()`/`guardedConnector()` - process wide SSRF protection routing all undici traffic, including Node's global `fetch`, through a dispatcher that refuses connections to private/special-purpose addresses on every redirect hop
- :rocket: `fetch` bypasses an installed global guard and uses the dispatcher it replaced, as it validates every hop itself and would otherwise refuse requests the caller permitted via `safeUrl: false` / `safeUrlAllow`
- :rocket: Share the hostname/address classification between `isSafeUrl` and the guard so both enforce identical rules
- :rocket: Migrate to oxlint (type-aware) and build with TypeScript 7
- :arrow_up: Update GitHub Actions to latest major versions

### v1.8.0 - 2026-07-09

- :tada: Add a default 20s request `timeout` to `fetch`, applied across all redirect hops and combinable with a caller-supplied `signal`

### v1.6.0 - 2026-07-04

- :rocket: Add Type Coercion to TypedResponse to allow for more flexible response handling

### v1.5.0 - 2026-06-24

- :rocket: Resolve DNS names of allow list if blocked by SSRF checks, allowing them to bypass the checks

### v1.4.0 - 2026-06-06

- :rocket: Add verbose option to type response

### v1.3.0 - 2026-06-06

- :rocket: Add allow list to allow specific URLs or IPs to bypass SSRF checks

### v1.2.0 - 2026-06-06

- :rocket: Expose a `fetch` wrapper that integrates `isSafeUrl()` checks to prevent SSRF vulnerabilities in HTTP requests

### v1.1.0 - 2026-06-06

- :rocket: Implement Type Safe fetch wrapper to prevent SSRF vulnerabilities in HTTP requests

### v1.0.1 - 2025-06-05

- :bug: Fix types path for built output

### v1.0.0 - 2025-06-04

- :tada: Initial release — SSRF-safe URL validation library
- :tada: `isSafeUrl()` — validates URLs against SSRF attacks (private IPs, blocked protocols, DNS rebinding)
- :tada: `isPrivateIPv4()` / `isPrivateIPv6()` — check if an IP falls in private/special-purpose ranges
- :tada: Uses `@microsoft/antissrf` for maintained block lists
