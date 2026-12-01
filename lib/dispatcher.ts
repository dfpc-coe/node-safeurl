import dns from 'node:dns';
import type { LookupFunction } from 'node:net';
import { callbackify } from 'node:util';
import { Agent, buildConnector, getGlobalDispatcher, setGlobalDispatcher } from 'undici';
import type { Dispatcher } from 'undici';
import {
    normalizeHostname,
    matchesAllowList,
    blockedHostnameReason,
    blockedAddressReason,
} from './safeurl.js';

/** `code` set on every error raised by the guard, for callers that want to map it to a status. */
export const BLOCKED_CODE = 'ERR_SAFEURL_BLOCKED';

export interface GuardOptions {
    /**
     * Origins (e.g. `["http://internal-api:8080"]`) or bare hostnames
     * (e.g. `["internal-api"]`) the guard always permits, even when they resolve to
     * a private address.  Use this for the internal services the process is
     * legitimately expected to talk to - tile servers, in-VPC APIs, sidecars.
     */
    allow?: string[];

    /** Connector options (TLS settings, timeouts, keep-alive) passed through to undici. */
    connect?: buildConnector.BuildOptions;

    /** Agent options (pool sizing, pipelining) passed through to undici. */
    agent?: Agent.Options;
}

export interface BlockedError extends Error {
    code: typeof BLOCKED_CODE;
}

function blocked(reason: string, target: string): BlockedError {
    return Object.assign(new Error(`Blocked request to ${target}: ${reason}`), { code: BLOCKED_CODE } as const);
}

/**
 * Builds the origin the connector has been asked to reach.  Returns null when the
 * pieces cannot be assembled into a URL (e.g. a unix socket connection).
 */
function connectOrigin(opts: buildConnector.Options): URL | null {
    const hostname = opts.hostname ?? opts.host;
    if (!hostname) return null;

    // Re-bracket IPv6 literals so they survive the URL parser.
    const host = hostname.includes(':') && !hostname.startsWith('[') ? `[${hostname}]` : hostname;

    try {
        return new URL(`${opts.protocol}//${host}${opts.port ? `:${opts.port}` : ''}`);
    } catch {
        return null;
    }
}

/**
 * A `dns.lookup` drop-in that rejects hostnames resolving to a blocked address.
 *
 * Running the check here rather than ahead of the request closes the DNS-rebinding
 * window: the addresses that are validated are the exact ones handed to the socket,
 * so a second resolution cannot substitute an internal address after the check.
 */
function guardedLookup(allow?: string[]): LookupFunction {
    const addressReason = callbackify(async (addresses: string[]) => blockedAddressReason(addresses, allow));

    return (hostname, options, callback): void => {
        dns.lookup(hostname, { ...options, all: true }, (err, addresses) => {
            if (err) {
                callback(err, []);
                return;
            }

            addressReason(addresses.map((a) => a.address), (checkErr, reason) => {
                if (checkErr !== null) {
                    callback(checkErr, []);
                    return;
                }

                if (reason) {
                    callback(blocked(reason, hostname), []);
                    return;
                }

                // Answer in the shape the caller asked for: node passes `all: true`
                // when happy-eyeballs (autoSelectFamily) is on, and expects a bare
                // address string otherwise.
                if (options.all) {
                    callback(null, addresses);
                    return;
                }

                callback(null, addresses[0].address, addresses[0].family);
            });
        });
    };
}

/**
 * Builds a connector that refuses to open a socket to a blocked address.
 *
 * The connector runs for every connection undici makes - initial requests, *and every
 * redirect hop*, since a redirect is dispatched as a fresh request against the new
 * origin.  That is what a URL check performed before the request cannot do on its own.
 */
export function guardedConnector(opts: GuardOptions = {}): buildConnector.connector {
    const allow = opts.allow;
    const guarded = buildConnector({ ...opts.connect, lookup: guardedLookup(allow) });
    const unguarded = buildConnector({ ...opts.connect });

    return function connect(connectOpts, callback) {
        const origin = connectOrigin(connectOpts);

        // Not an http(s) origin (unix socket, unparseable host) - nothing to classify.
        if (!origin) {
            unguarded(connectOpts, callback);
            return;
        }

        if (matchesAllowList(origin, allow)) {
            unguarded(connectOpts, callback);
            return;
        }

        if (origin.protocol !== 'http:' && origin.protocol !== 'https:') {
            callback(blocked(`unsupported protocol: ${origin.protocol}`, origin.host), null);
            return;
        }

        // IP literals never reach dns.lookup, so they are classified here instead.
        const reason = blockedHostnameReason(normalizeHostname(origin.hostname));
        if (reason) {
            callback(blocked(reason, origin.host), null);
            return;
        }

        guarded(connectOpts, callback);
    };
}

/**
 * An undici Agent that blocks connections to private/special-purpose addresses.
 *
 * Install it as the global dispatcher ({@link installGlobalGuard}) to protect code
 * that reaches for the global `fetch`, `undici.request`, or `undici.pipeline` rather
 * than this package's `fetch` wrapper.
 */
export function guardedAgent(opts: GuardOptions = {}): Agent {
    return new Agent({ ...opts.agent, connect: guardedConnector(opts) });
}

let installed: { guard: Agent; previous: Dispatcher } | null = null;

/**
 * Routes all undici traffic - including Node's global `fetch`, which shares undici's
 * global dispatcher - through a {@link guardedAgent}.
 *
 * This makes SSRF protection a property of the process rather than of each call site:
 * a URL validated before the request says nothing about where a `30x` redirect then
 * sends it, and every unguarded `fetch()` in the codebase is a reintroduction of the
 * bug.  The guard classifies each connection as it is made, so redirect hops are
 * covered whether or not the caller remembered to validate anything.
 *
 * Returns the dispatcher that was replaced.  Calling it twice reinstalls the guard
 * with the new options rather than stacking.
 */
export function installGlobalGuard(opts: GuardOptions = {}): Dispatcher {
    const previous = installed ? installed.previous : getGlobalDispatcher();
    const guard = guardedAgent(opts);

    setGlobalDispatcher(guard);
    installed = { guard, previous };

    return previous;
}

/** Restores the dispatcher that was in place before {@link installGlobalGuard}. */
export function uninstallGlobalGuard(): void {
    if (!installed) return;

    setGlobalDispatcher(installed.previous);
    installed = null;
}

/** True when the global guard is currently installed. */
export function isGlobalGuardInstalled(): boolean {
    return installed !== null;
}

/**
 * The dispatcher the guard replaced, or undefined when no guard is installed.
 *
 * Used by this package's `fetch` wrapper, which validates the initial URL and every
 * redirect hop itself and so must not be double-checked by the guard - otherwise a
 * request the caller explicitly permitted via `safeUrl: false` or `safeUrlAllow`
 * would still be refused at the socket.
 */
export function unguardedDispatcher(): Dispatcher | undefined {
    return installed ? installed.previous : undefined;
}
