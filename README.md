<h1 align=center>Node-SafeURL</h1>

<p align=center>SSRF-safe URL validation library for Node.js</p>

When a server fetches a URL that a user supplied, that user can point it at
things only the server can reach: `localhost`, a private network, or the cloud
metadata endpoint. This is Server-Side Request Forgery (SSRF).

`node-safeurl` stops those requests. It refuses URLs that point at private or
special-purpose addresses, using the block lists Microsoft maintains in
[`@microsoft/antissrf`](https://www.npmjs.com/package/@microsoft/antissrf).

## Installation

```bash
npm install @tak-ps/node-safeurl
```

## Which tool do I need?

| You want to... | Use |
| --- | --- |
| Fetch a URL a user gave you | [`fetch`](#fetch) |
| Protect every request in the process, including code you did not write | [`installGlobalGuard`](#global-guard) |
| Check a URL without fetching it | [`isSafeUrl`](#issafeurl) |
| Check a single IP address | [`isPrivateIPv4` / `isPrivateIPv6`](#ip-checks) |

## fetch

A replacement for the global `fetch`. It checks the URL, and every redirect it
follows, before any request is sent.

```js
import { fetch } from '@tak-ps/node-safeurl';

const res = await fetch('https://example.com/api/data');
```

An unsafe URL throws a `403` error. More than 10 redirects throws a `400`.

It takes the usual `fetch` options, plus five of its own:

| Option | Default | What it does |
| --- | --- | --- |
| `safeUrl` | `true` | Set to `false` to skip all checks for this request. |
| `safeUrlAllow` | `[]` | Origins or hostnames that are allowed even though they are private. Everything else is still checked. |
| `timeout` | `20000` | Milliseconds before the request is aborted, redirects included. `0` disables it. |
| `maxBytes` | unlimited | Largest response body to accept, in bytes. A larger declared `Content-Length` is refused up front; a body that turns out larger fails while it is read. |
| `sensitiveHeaders` | `[]` | Extra request header names treated as credentials. Along with `Cookie`, `Proxy-Authorization` and any header whose name contains `authorization`, `token`, `api-key`, `secret`, `password` or `credential`, they are dropped when a redirect leaves the original origin. |

```js
// Allow one internal service, keep every other check
await fetch('http://10.0.0.5:8080/status', {
    safeUrlAllow: ['http://10.0.0.5:8080'],
});

// Skip checks entirely for a call you fully trust
await fetch('http://localhost:3000/health', { safeUrl: false });
```

An entry in `safeUrlAllow` is either an origin (`http://10.0.0.5:8080`) or a
bare hostname (`10.0.0.5`).

You cannot pass your own `dispatcher` while `safeUrl` is on, because a custom
dispatcher can send the request somewhere other than the URL that was checked.

### Validated JSON

The response has one extra method, `.typed(schema)`. It parses the body as JSON
and validates it against a [TypeBox](https://github.com/sinclairzx81/typebox)
schema, throwing a `500` error if the body does not match.

```js
import { Type } from '@sinclair/typebox';

const res = await fetch('https://api.example.com/user/1');

const user = await res.typed(Type.Object({
    id: Type.Number(),
    name: Type.String(),
}));
```

## Global Guard

The `fetch` above only protects the calls that use it. Any code that reaches
for Node's built-in `fetch` instead, yours or a dependency's, is unprotected.

`installGlobalGuard()` closes that gap. Call it once at startup and every
request made through Node's built-in `fetch` or `undici` is checked as its
connection is opened, redirects included.

```js
import { installGlobalGuard } from '@tak-ps/node-safeurl';

installGlobalGuard({
    // Internal services this process is expected to reach
    allow: ['http://tiles.internal:8080', 'media-server'],
});

// Anywhere else in the codebase, with no changes:
await fetch('http://cdn.example.com/tilejson.json');
// If that host redirects to http://169.254.169.254/, the redirect is refused
```

A blocked request fails with the usual `TypeError: fetch failed`. Its `cause`
is an `Error` with the reason and `code: 'ERR_SAFEURL_BLOCKED'`. The code is
also exported as `BLOCKED_CODE`.

| Option | What it does |
| --- | --- |
| `allow` | Origins or hostnames that are always permitted, same format as `safeUrlAllow`. |
| `connect` | undici connector options: TLS settings, timeouts, keep-alive. |
| `agent` | undici agent options: pool size, pipelining. |

Things to know:

- **It only covers undici.** Code that uses `node:http` or `node:https`
  directly, such as the AWS SDK, is not affected.
- **It replaces the global dispatcher.** If your process sets its own, such as
  a proxy agent, pass those settings through `agent` and `connect`, or build
  your own dispatcher with `guardedAgent()` or `guardedConnector()`.
- **It checks the address the socket actually connects to.** A hostname cannot
  pass the check and then resolve to a private address afterwards.
- **This package's `fetch` skips the guard.** It already checks every hop
  itself, and the guard would otherwise refuse requests you allowed with
  `safeUrl: false` or `safeUrlAllow`.

Related functions:

| Function | What it does |
| --- | --- |
| `installGlobalGuard(opts?)` | Installs the guard and returns the dispatcher it replaced. Calling it again replaces the options. |
| `uninstallGlobalGuard()` | Puts the previous dispatcher back. |
| `isGlobalGuardInstalled()` | Returns `true` while the guard is installed. |
| `guardedAgent(opts?)` | The undici `Agent` the guard uses, for installing somewhere other than globally. |
| `guardedConnector(opts?)` | The undici connector the agent uses. |

## isSafeUrl

Checks a URL without fetching it.

```js
import { isSafeUrl } from '@tak-ps/node-safeurl';

const result = await isSafeUrl('https://example.com/api');

if (!result.safe) {
    console.error('Blocked:', result.reason);
}
```

The result has three fields:

| Field | Meaning |
| --- | --- |
| `safe` | `true` if the URL may be fetched. |
| `url` | The parsed `URL`, when the string could be parsed. |
| `reason` | Why the URL was blocked. |

A URL is safe when all of these hold:

1. It parses as a URL.
2. Its protocol is `http:` or `https:`.
3. Its hostname is not `localhost` or `0.0.0.0`.
4. If the hostname is an IP address, it is not in a blocked range.
5. Every address the hostname resolves to in DNS is outside the blocked ranges.

Pass `{ allow: [...] }` to exempt specific origins or hostnames:

```js
await isSafeUrl('http://192.168.1.10/health', { allow: ['192.168.1.10'] });
```

`isSafeUrl` only checks the URL you give it. If you then fetch that URL with
the built-in `fetch`, a redirect can still lead somewhere private. Use this
package's `fetch` or the global guard to cover redirects.

## IP checks

Both take a string and return `true` if it is an address in a blocked range.

```js
import { isPrivateIPv4, isPrivateIPv6 } from '@tak-ps/node-safeurl';

isPrivateIPv4('192.168.1.1');           // true
isPrivateIPv4('8.8.8.8');               // false
isPrivateIPv6('::1');                   // true
isPrivateIPv6('2606:4700:4700::1111');  // false
```

## Blocked Ranges

The full list comes from `@microsoft/antissrf`. It includes:

| | Ranges |
| --- | --- |
| IPv4 | Loopback `127.0.0.0/8`, private `10.0.0.0/8` `172.16.0.0/12` `192.168.0.0/16`, link-local `169.254.0.0/16`, CGNAT `100.64.0.0/10` |
| IPv6 | Loopback `::1/128`, unique local `fc00::/7`, link-local `fe80::/10`, IPv4-mapped `::ffff:0:0/96` |

## License

MIT
