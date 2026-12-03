import test from 'node:test';
import assert from 'node:assert';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { Type } from '@sinclair/typebox';
import { Response } from 'undici';
import safeFetch, { TypedResponse } from '../lib/fetch.js';
import { makeTypedResponse } from './utils.js';

test('safeFetch — rejects unsafe URLs by default', async (t) => {
    await t.test('rejects private IPv4 address', async () => {
        await assert.rejects(
            () => safeFetch('http://192.168.1.1/'),
            (err: Error) => {
                assert.ok(err.message.includes('Unsafe URL'));
                return true;
            },
        );
    });

    await t.test('rejects loopback address', async () => {
        await assert.rejects(
            () => safeFetch('http://127.0.0.1/'),
            (err: Error) => {
                assert.ok(err.message.includes('Unsafe URL'));
                return true;
            },
        );
    });

    await t.test('rejects URL object pointing to private range', async () => {
        await assert.rejects(
            () => safeFetch(new URL('http://10.0.0.1/')),
            (err: Error) => {
                assert.ok(err.message.includes('Unsafe URL'));
                return true;
            },
        );
    });
});

test('safeFetch — safeUrl: false bypasses SSRF check', async () => {
    const { MockAgent } = await import('undici');
    const agent = new MockAgent();
    agent.disableNetConnect();
    const client = agent.get('http://127.0.0.1');
    client.intercept({ path: '/', method: 'GET' }).reply(200, '{}');
    const res = await safeFetch('http://127.0.0.1/', { safeUrl: false, dispatcher: agent });
    assert.strictEqual(res.status, 200);
    await agent.close();
});

test('isSafeUrl — rejects private redirect target', async () => {
    const { isSafeUrl } = await import('../lib/safeurl.js');
    const check = await isSafeUrl('http://192.168.0.1/');
    assert.strictEqual(check.safe, false, 'private redirect target must be detected as unsafe');
});

test('safeFetch — rejects custom dispatcher when safeUrl is enabled', async () => {
    const { MockAgent } = await import('undici');
    const agent = new MockAgent();
    await assert.rejects(
        () => safeFetch('http://example.com/', { dispatcher: agent }),
        (err: Error) => {
            assert.ok(err.message.includes('Custom dispatchers are not permitted'));
            return true;
        },
    );
});

test('safeFetch — allows custom dispatcher when safeUrl is disabled', async () => {
    const { MockAgent } = await import('undici');
    const agent = new MockAgent();
    agent.disableNetConnect();
    const client = agent.get('http://example.com');
    client.intercept({ path: '/', method: 'GET' }).reply(200, '{}');
    const res = await safeFetch('http://example.com/', { safeUrl: false, dispatcher: agent });
    assert.strictEqual(res.status, 200);
    await agent.close();
});

test('safeFetch — aborts a slow request after the timeout', async () => {
    const { MockAgent } = await import('undici');
    const agent = new MockAgent();
    agent.disableNetConnect();
    const client = agent.get('http://example.com');
    client.intercept({ path: '/', method: 'GET' }).reply(200, '{}').delay(1000);

    await assert.rejects(
        () => safeFetch('http://example.com/', { safeUrl: false, dispatcher: agent, timeout: 50 }),
        (err: Error) => {
            assert.strictEqual(err.name, 'TimeoutError');
            return true;
        },
    );
    await agent.close();
});

test('safeFetch — timeout: 0 disables the timeout', async () => {
    const { MockAgent } = await import('undici');
    const agent = new MockAgent();
    agent.disableNetConnect();
    const client = agent.get('http://example.com');
    client.intercept({ path: '/', method: 'GET' }).reply(200, '{}').delay(50);

    const res = await safeFetch('http://example.com/', { safeUrl: false, dispatcher: agent, timeout: 0 });
    assert.strictEqual(res.status, 200);
    await agent.close();
});

test('safeFetch — caller signal still aborts alongside the timeout', async () => {
    const { MockAgent } = await import('undici');
    const agent = new MockAgent();
    agent.disableNetConnect();
    const client = agent.get('http://example.com');
    client.intercept({ path: '/', method: 'GET' }).reply(200, '{}').delay(1000);

    const controller = new AbortController();
    const p = safeFetch('http://example.com/', {
        safeUrl: false,
        dispatcher: agent,
        signal: controller.signal,
    });
    controller.abort();

    await assert.rejects(p, (err: Error) => {
        assert.strictEqual(err.name, 'AbortError');
        return true;
    });
    await agent.close();
});

test('TypedResponse — preserves wrapped response url', () => {
    const raw = new Response('{}', { status: 200 });
    const typed = new TypedResponse(raw);
    assert.strictEqual(typed.url, raw.url);
});

test('TypedResponse.typed() — valid body matches schema', async () => {
    const Schema = Type.Object({
        name: Type.String(),
        age: Type.Number(),
    });

    const payload = { name: 'Alice', age: 30 };
    const res = makeTypedResponse(payload);
    const result = await res.typed(Schema);
    assert.deepStrictEqual(result, payload);
});

test('TypedResponse.typed() — invalid body throws validation error', async () => {
    const Schema = Type.Object({
        name: Type.String(),
        age: Type.Number(),
    });

    const bad = { name: 'Bob', age: 'not-a-number' };
    const res = makeTypedResponse(bad);
    await assert.rejects(
        () => res.typed(Schema),
        (err: Error) => {
            assert.ok(err.message.includes('Internal Validation Error'));
            return true;
        },
    );
});

test('TypedResponse.typed() — reuses compiled schema cache', async () => {
    const Schema = Type.Object({ id: Type.Number() });

    const res1 = makeTypedResponse({ id: 1 });
    const res2 = makeTypedResponse({ id: 2 });

    assert.deepStrictEqual(await res1.typed(Schema), { id: 1 });
    assert.deepStrictEqual(await res2.typed(Schema), { id: 2 });
});

test('TypedResponse.typed() — coerces string to integer by default', async () => {
    const Schema = Type.Object({ expires_in: Type.Integer() });

    const res = makeTypedResponse({ expires_in: '14400' });
    const result = await res.typed(Schema);
    assert.strictEqual(result.expires_in, 14400);
    assert.strictEqual(typeof result.expires_in, 'number');
});

test('TypedResponse.typed() — coerces string to number by default', async () => {
    const Schema = Type.Object({ score: Type.Number() });

    const res = makeTypedResponse({ score: '3.14' });
    const result = await res.typed(Schema);
    assert.strictEqual(result.score, 3.14);
});

test('TypedResponse.typed() — coerces number to string by default', async () => {
    const Schema = Type.Object({ id: Type.String() });

    const res = makeTypedResponse({ id: 42 });
    const result = await res.typed(Schema);
    assert.strictEqual(result.id, '42');
});

test('TypedResponse.typed() — coerce: false rejects string where integer expected', async () => {
    const Schema = Type.Object({ expires_in: Type.Integer() });

    const res = makeTypedResponse({ expires_in: '14400' });
    await assert.rejects(
        () => res.typed(Schema, { coerce: false }),
        (err: Error) => {
            assert.ok(err.message.includes('Internal Validation Error'));
            return true;
        },
    );
});

test('TypedResponse.typed() — coerce: false passes when types already match', async () => {
    const Schema = Type.Object({ expires_in: Type.Integer() });

    const res = makeTypedResponse({ expires_in: 14400 });
    const result = await res.typed(Schema, { coerce: false });
    assert.strictEqual(result.expires_in, 14400);
});

async function listen(handler: http.RequestListener): Promise<{ origin: string; close: () => Promise<void> }> {
    const server = http.createServer(handler);
    await new Promise<void>((resolve) => {
        server.listen(0, '127.0.0.1', resolve);
    });

    return {
        origin: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
        close: () => new Promise<void>((resolve) => {
            server.close(() => {
                resolve();
            });
        }),
    };
}

test('safeFetch — maxBytes', async (t) => {
    const upstream = await listen((req, res) => {
        if (req.url === '/small') {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.end('{"name":"ok"}');
        } else if (req.url === '/declared') {
            res.writeHead(200, { 'content-length': '4096' });
            res.end(Buffer.alloc(4096));
        } else {
            res.writeHead(200, { 'content-type': 'application/json' });
            res.write('"');
            for (let i = 0; i < 64; i++) res.write('a'.repeat(1024));
            res.end('"');
        }
    });

    t.after(() => upstream.close());

    await t.test('body under the limit reads normally and keeps its url', async () => {
        const res = await safeFetch(`${upstream.origin}/small`, { safeUrl: false, maxBytes: 1024 });

        assert.strictEqual(res.url, `${upstream.origin}/small`);
        assert.deepStrictEqual(await res.typed(Type.Object({ name: Type.String() })), { name: 'ok' });
    });

    await t.test('declared Content-Length over the limit is refused', async () => {
        await assert.rejects(
            () => safeFetch(`${upstream.origin}/declared`, { safeUrl: false, maxBytes: 1024 }),
            /Response body exceeds the 1024 byte limit/,
        );
    });

    await t.test('undeclared body over the limit fails while reading', async () => {
        const res = await safeFetch(`${upstream.origin}/chunked`, { safeUrl: false, maxBytes: 1024 });

        await assert.rejects(() => res.text(), /Response body exceeds the 1024 byte limit/);
    });

    await t.test('unlimited when omitted', async () => {
        const res = await safeFetch(`${upstream.origin}/chunked`, { safeUrl: false });

        assert.strictEqual((await res.text()).length, 64 * 1024 + 2);
    });
});

test('safeFetch — credentials are dropped on a cross-origin redirect', async (t) => {
    const seen: Array<{ host: string; headers: http.IncomingHttpHeaders }> = [];

    const other = await listen((req, res) => {
        seen.push({ host: 'other', headers: req.headers });
        res.writeHead(200);
        res.end('ok');
    });

    const origin = await listen((req, res) => {
        seen.push({ host: 'origin', headers: req.headers });

        if (req.url === '/cross') {
            res.writeHead(302, { location: `${other.origin}/landed` });
        } else if (req.url === '/same') {
            res.writeHead(302, { location: '/landed' });
        } else {
            res.writeHead(200);
        }

        res.end();
    });

    t.after(async () => {
        await origin.close();
        await other.close();
    });

    const init = {
        safeUrlAllow: [origin.origin, other.origin],
        sensitiveHeaders: ['X-Custom-Session'],
        headers: {
            'Authorization': 'Bearer one',
            'X-Esri-Authorization': 'Bearer two',
            'Cookie': 'a=b',
            'X-Api-Key': 'three',
            'X-Custom-Session': 'four',
            'Accept': 'application/json',
            'Referer': 'https://app.example.com',
        },
    };

    await t.test('same-origin redirect keeps every header', async () => {
        seen.length = 0;
        const res = await safeFetch(`${origin.origin}/same`, init);

        assert.strictEqual(res.status, 200);
        assert.strictEqual(seen.length, 2);
        assert.strictEqual(seen[1].headers.authorization, 'Bearer one');
        assert.strictEqual(seen[1].headers['x-esri-authorization'], 'Bearer two');
        assert.strictEqual(seen[1].headers['x-custom-session'], 'four');
    });

    await t.test('cross-origin redirect drops credentials and keeps the rest', async () => {
        seen.length = 0;
        const res = await safeFetch(`${origin.origin}/cross`, init);

        assert.strictEqual(await res.text(), 'ok');
        assert.strictEqual(seen.length, 2);
        assert.strictEqual(seen[0].headers.authorization, 'Bearer one');

        const landed = seen[1];
        assert.strictEqual(landed.host, 'other');
        for (const name of ['authorization', 'x-esri-authorization', 'cookie', 'x-api-key', 'x-custom-session']) {
            assert.strictEqual(landed.headers[name], undefined, `${name} must not be forwarded`);
        }
        assert.strictEqual(landed.headers.accept, 'application/json');
        assert.strictEqual(landed.headers.referer, 'https://app.example.com');
    });
});
