import Err from '@openaddresses/batch-error';
import type { Static, TSchema, TUnknown } from '@sinclair/typebox';
import { Value } from '@sinclair/typebox/value';
import { TypeCompiler } from '@sinclair/typebox/compiler';
import { fetch, Headers, Response } from 'undici';
import type { RequestInfo, RequestInit } from 'undici';
import { isSafeUrl } from './safeurl.js';
import { unguardedDispatcher } from './dispatcher.js';

const cache = new WeakMap<TSchema, ReturnType<typeof TypeCompiler.Compile>>();

/** Default request timeout (ms) applied when the caller does not override it. */
export const DEFAULT_TIMEOUT_MS = 20_000;

export interface FetchInit extends RequestInit {
    /** Set to false to disable SSRF-safe URL validation. Defaults to true. */
    safeUrl?: boolean;
    /**
     * Explicit list of origins (e.g. `["http://internal-api:8080"]`) or bare
     * hostnames (e.g. `["internal-api"]`) that are always considered safe,
     * bypassing the SSRF block-list and DNS checks.  Only used when `safeUrl`
     * is `true` (the default).  Use this to allow known private-network
     * endpoints such as the CloudTAK API when it runs inside a VPC.
     */
    safeUrlAllow?: string[];
    /**
     * Abort the request after this many milliseconds.  The timeout covers the
     * whole operation, including any redirect hops.  Defaults to
     * {@link DEFAULT_TIMEOUT_MS} (20s).  Set to `0` (or a negative value) to
     * disable the timeout.  When the caller also supplies a `signal`, both it
     * and the timeout are honoured — whichever aborts first wins.
     */
    timeout?: number;
    /**
     * Largest response body to accept, in bytes.  A response declaring a larger
     * `Content-Length` is refused before its body is read, and a body that turns
     * out larger while streaming fails the read.  Unlimited when omitted.
     */
    maxBytes?: number;
    /**
     * Additional request header names that carry credentials.  They are dropped,
     * alongside the built in set, when a redirect leaves the origin of the
     * original request.
     */
    sensitiveHeaders?: string[];
}

const SENSITIVE_HEADER = /^(cookie|proxy-authorization)$|authorization|token|api-?key|secret|password|credential/i;

/** Request headers without those carrying credentials */
function withoutCredentials(init: RequestInit['headers'], sensitive: string[]): Headers {
    const extra = new Set(sensitive.map((name) => name.toLowerCase()));
    const headers = new Headers();

    for (const [name, value] of new Headers(init)) {
        if (!SENSITIVE_HEADER.test(name) && !extra.has(name.toLowerCase())) headers.append(name, value);
    }

    return headers;
}

function tooLarge(maxBytes: number): Err {
    return new Err(400, null, `Response body exceeds the ${maxBytes} byte limit`);
}

/** Cap a response body so reading it fails once it exceeds `maxBytes` */
function limitBody(response: Response, maxBytes?: number): Response {
    if (maxBytes === undefined) return response;

    const declared = Number(response.headers.get('content-length'));
    if (Number.isFinite(declared) && declared > maxBytes) {
        void response.body?.cancel().catch(() => undefined);
        throw tooLarge(maxBytes);
    }

    if (!response.body) return response;

    const reader: {
        read(): Promise<{ done: boolean; value?: Uint8Array }>;
        cancel(reason?: unknown): Promise<void>;
    } = response.body.getReader();
    let total = 0;

    const body = new ReadableStream<Uint8Array>({
        async pull(controller) {
            const { done, value } = await reader.read();

            if (done || !value) {
                controller.close();
                return;
            }

            total += value.byteLength;

            if (total > maxBytes) {
                await reader.cancel().catch(() => undefined);
                controller.error(tooLarge(maxBytes));
            } else {
                controller.enqueue(value);
            }
        },
        async cancel(reason) {
            await reader.cancel(reason);
        },
    });

    const limited = new Response(body, {
        status: response.status,
        statusText: response.statusText,
        headers: response.headers,
    });

    Object.defineProperty(limited, 'url', { value: response.url });

    return limited;
}

export class TypedResponse extends Response {
    constructor(response: Response) {
        super(response.body, {
            status: response.status,
            statusText: response.statusText,
            headers: response.headers,
        });
        const originalUrl = response.url;
        Object.defineProperty(this, 'url', {
            get: () => originalUrl,
            enumerable: true,
            configurable: true,
        });
    }

    typed<T extends TSchema>(type: T, opts?: { verbose?: boolean; coerce?: boolean }): Promise<Static<T>>;

    async typed<T extends TSchema = TUnknown>(type: T, opts?: { verbose?: boolean; coerce?: boolean }): Promise<Static<T>> {
        const raw = await this.json();
        const body = opts?.coerce === false ? raw : Value.Convert(type, raw);

        const cached = cache.get(type);

        let typeChecker;

        if (cached) {
            typeChecker = cached;
        } else {
            typeChecker = TypeCompiler.Compile(type);
            cache.set(type, typeChecker);
        }

        const result = typeChecker.Check(body);

        if (result) return body;

        const firstError = typeChecker.Errors(body).First() ?? null;

        if (opts?.verbose) {
            throw new Err(500, null, `Internal Validation Error: ${JSON.stringify(firstError ?? null)} -- Body: ${JSON.stringify(body)}`);
        }

        throw new Err(500, null, `Internal Validation Error: ${JSON.stringify(firstError ?? null)}`);
    }
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const MAX_REDIRECTS = 10;

function extractHref(input: RequestInfo): string {
    if (typeof input === 'string') return input;
    if ('href' in input) return input.href;
    return input.url;
}

export default async function (
    input: RequestInfo,
    init?: FetchInit,
): Promise<TypedResponse> {
    const { safeUrl = true, safeUrlAllow: allow, timeout = DEFAULT_TIMEOUT_MS, maxBytes, sensitiveHeaders = [], ...fetchInit } = init ?? {};

    // Attach a timeout AbortSignal covering the whole operation (all redirect
    // hops share the same deadline). If the caller passed their own signal,
    // combine the two so either can abort the request.
    if (timeout > 0) {
        const timeoutSignal = AbortSignal.timeout(timeout);
        const callerSignal = fetchInit.signal ?? undefined;
        fetchInit.signal = callerSignal
            ? AbortSignal.any([callerSignal, timeoutSignal])
            : timeoutSignal;
    }

    // This wrapper classifies the initial URL and every redirect hop itself, so when a
    // global guard is installed the request goes to the dispatcher the guard replaced.
    // Otherwise the guard - which knows nothing of `safeUrlAllow` or `safeUrl: false` -
    // would refuse connections the caller has explicitly permitted here.
    const bypass = unguardedDispatcher();
    if (bypass && !('dispatcher' in fetchInit)) fetchInit.dispatcher = bypass;

    if (safeUrl) {
        // Reject custom dispatchers: they can route requests to arbitrary internal
        // services regardless of what URL was validated, bypassing SSRF protection.
        if (init && 'dispatcher' in init) {
            throw new Err(403, null, 'Custom dispatchers are not permitted when safeUrl is enabled');
        }

        // Validate the initial URL.
        const check = await isSafeUrl(extractHref(input), { allow });
        if (!check.safe) {
            throw new Err(403, null, `Unsafe URL: ${check.reason}`);
        }

        // Follow redirects manually so each hop is re-validated against isSafeUrl,
        // preventing SSRF via a public URL that 30x-redirects to an internal address.
        const callerRedirect = fetchInit.redirect;
        fetchInit.redirect = 'manual';

        const origin = new URL(extractHref(input)).origin;
        let currentInput: RequestInfo = input;
        let hops = 0;

        while (true) {
            const response = await fetch(currentInput, fetchInit);

            if (!REDIRECT_STATUSES.has(response.status) || callerRedirect === 'manual') {
                return new TypedResponse(limitBody(response, maxBytes));
            }

            if (callerRedirect === 'error') {
                throw new Err(400, null, 'Redirects are not allowed');
            }

            if (++hops > MAX_REDIRECTS) {
                throw new Err(400, null, 'Too many redirects');
            }

            const location = response.headers.get('location');
            if (!location) {
                return new TypedResponse(limitBody(response, maxBytes));
            }

            // Resolve relative Location headers against the current request URL.
            const resolved = new URL(location, extractHref(currentInput)).href;
            const locationCheck = await isSafeUrl(resolved, { allow });
            if (!locationCheck.safe) {
                throw new Err(403, null, `Unsafe redirect URL: ${locationCheck.reason}`);
            }

            // For 303, switch to GET for non-GET/HEAD methods. For 301/302, switch to GET only for POST.
            const method = (fetchInit.method ?? 'GET').toUpperCase();
            const switchToGet =
                (response.status === 303 && method !== 'GET' && method !== 'HEAD') ||
                ((response.status === 301 || response.status === 302) && method === 'POST');

            if (switchToGet) {
                fetchInit.method = 'GET';
                fetchInit.body = undefined;
                // Fetch's redirect algorithm removes headers describing the
                // discarded body. Copy all HeadersInit forms without mutating
                // the caller's headers.
                const headers = new Headers(fetchInit.headers);
                for (const name of ['content-encoding', 'content-language', 'content-location', 'content-type', 'content-length']) {
                    headers.delete(name);
                }
                fetchInit.headers = headers;
            }

            // Credentials were issued for the original origin - never hand them to another.
            if (new URL(resolved).origin !== origin) {
                fetchInit.headers = withoutCredentials(fetchInit.headers, sensitiveHeaders);
            }

            await response.body?.cancel().catch(() => undefined);

            currentInput = resolved;
        }
    }

    return new TypedResponse(limitBody(await fetch(input, fetchInit), maxBytes));
}
