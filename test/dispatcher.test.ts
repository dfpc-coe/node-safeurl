import test from 'node:test';
import assert from 'node:assert';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import safeFetch from '../lib/fetch.js';
import {
    installGlobalGuard,
    uninstallGlobalGuard,
    isGlobalGuardInstalled,
    BLOCKED_CODE,
} from '../lib/dispatcher.js';

/** Starts a loopback server, returning its origin and a close handle. */
async function serve(handler: http.RequestListener): Promise<{ origin: string; close: () => Promise<void> }> {
    const server = http.createServer(handler);
    await new Promise<void>((resolve) => {
        server.listen(0, '127.0.0.1', () => { resolve(); });
    });
    const { port } = server.address() as AddressInfo;

    return {
        origin: `http://127.0.0.1:${port}`,
        close: () => new Promise<void>((resolve, reject) => {
            server.close((err) => {
                if (err) reject(err);
                else resolve();
            });
        }),
    };
}

function causeMessage(err: unknown): string {
    const cause = (err as { cause?: unknown }).cause;
    return cause instanceof Error ? cause.message : (err as Error).message;
}

function causeCode(err: unknown): unknown {
    const cause = (err as { cause?: unknown }).cause;
    return (cause as { code?: unknown })?.code;
}

test('global guard — blocks the global fetch reaching a private address', async (t) => {
    const sentinel = await serve((req, res) => {
        res.setHeader('content-type', 'application/json');
        res.end(JSON.stringify({ secret: 'internal-only' }));
    });

    t.after(async () => {
        uninstallGlobalGuard();
        await sentinel.close();
    });

    // Without the guard the global fetch happily reads the internal service.
    const before = await fetch(`${sentinel.origin}/secret`);
    assert.deepEqual(await before.json(), { secret: 'internal-only' });

    installGlobalGuard();
    assert.equal(isGlobalGuardInstalled(), true);

    await assert.rejects(
        () => fetch(`${sentinel.origin}/secret`),
        (err: Error) => {
            assert.match(causeMessage(err), /blocked IP address: 127\.0\.0\.1/);
            assert.equal(causeCode(err), BLOCKED_CODE);
            return true;
        },
    );

    // ...and the original dispatcher is restored on uninstall.
    uninstallGlobalGuard();
    assert.equal(isGlobalGuardInstalled(), false);

    const after = await fetch(`${sentinel.origin}/secret`);
    assert.deepEqual(await after.json(), { secret: 'internal-only' });
});

test('global guard — blocks a redirect hop into a private address', async (t) => {
    const sentinel = await serve((req, res) => {
        res.end('SENTINEL');
    });

    // Stands in for an attacker-controlled public host answering with a 302 to an
    // internal address - the bypass a pre-request URL check cannot see.
    const redirector = await serve((req, res) => {
        res.writeHead(302, { location: `${sentinel.origin}/secret` });
        res.end();
    });

    t.after(async () => {
        uninstallGlobalGuard();
        await redirector.close();
        await sentinel.close();
    });

    // The redirector itself is allow-listed, standing in for a public first hop that
    // passes validation. The hop it redirects to is not covered by that allowance.
    installGlobalGuard({ allow: [redirector.origin] });

    await assert.rejects(
        () => fetch(`${redirector.origin}/tilejson.json`),
        (err: Error) => {
            assert.match(causeMessage(err), /blocked IP address: 127\.0\.0\.1/);
            return true;
        },
    );

    // The allow-listed first hop still works on its own.
    const direct = await fetch(`${redirector.origin}/direct`, { redirect: 'manual' });
    assert.equal(direct.status, 302);
});

test('global guard — allow list permits configured internal hosts', async (t) => {
    const internal = await serve((req, res) => {
        res.end('OK');
    });

    t.after(async () => {
        uninstallGlobalGuard();
        await internal.close();
    });

    installGlobalGuard({ allow: [internal.origin] });

    const res = await fetch(`${internal.origin}/health`);
    assert.equal(await res.text(), 'OK');

    // An allowance is origin-scoped: a different port on the same host stays blocked.
    const otherPort = internal.origin.replace(/:(\d+)$/, (_m, p) => `:${Number(p) + 1}`);
    await assert.rejects(() => fetch(`${otherPort}/health`));
});

test('global guard — does not double-check this package\'s own fetch', async (t) => {
    const internal = await serve((req, res) => {
        res.end('OK');
    });

    t.after(async () => {
        uninstallGlobalGuard();
        await internal.close();
    });

    installGlobalGuard();

    // safeFetch validates every hop itself, so its explicit opt-outs must still work
    // while the guard is installed.
    const optOut = await safeFetch(`${internal.origin}/health`, { safeUrl: false });
    assert.equal(await optOut.text(), 'OK');

    const allowed = await safeFetch(`${internal.origin}/health`, { safeUrlAllow: [internal.origin] });
    assert.equal(await allowed.text(), 'OK');

    // ...and its own checks still reject what the caller has not permitted.
    await assert.rejects(
        () => safeFetch(`${internal.origin}/health`),
        (err: Error) => {
            assert.match(err.message, /Unsafe URL/);
            return true;
        },
    );
});

test('global guard — reinstalling does not lose the original dispatcher', async (t) => {
    const internal = await serve((req, res) => {
        res.end('OK');
    });

    t.after(async () => {
        uninstallGlobalGuard();
        await internal.close();
    });

    installGlobalGuard();
    installGlobalGuard({ allow: [internal.origin] });

    const res = await fetch(`${internal.origin}/health`);
    assert.equal(await res.text(), 'OK');

    uninstallGlobalGuard();

    // The pre-guard dispatcher is back, not a guard from the first install.
    const unguarded = await fetch(`${internal.origin}/health`);
    assert.equal(await unguarded.text(), 'OK');
});
