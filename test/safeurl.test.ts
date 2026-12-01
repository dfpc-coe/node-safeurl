import test from 'node:test';
import assert from 'node:assert';
import { isSafeUrl, isPrivateIPv4, isPrivateIPv6 } from '../lib/safeurl.js';

test('isSafeUrl — valid public URLs', async (t) => {
    await t.test('http public URL is safe', async () => {
        const r = await isSafeUrl('http://example.com/path');
        assert.strictEqual(r.safe, true);
        assert.ok(r.url instanceof URL);
        assert.strictEqual(r.reason, undefined);
    });

    await t.test('https public URL is safe', async () => {
        const r = await isSafeUrl('https://example.com/path');
        assert.strictEqual(r.safe, true);
    });

    await t.test('URL with port is safe', async () => {
        const r = await isSafeUrl('https://example.com:8443/api');
        assert.strictEqual(r.safe, true);
    });

    await t.test('URL with query string and fragment is safe', async () => {
        const r = await isSafeUrl('https://example.com/search?q=foo&page=1#section');
        assert.strictEqual(r.safe, true);
    });

    await t.test('URL with credentials on a safe host is safe', async () => {
        const r = await isSafeUrl('https://user:pass@example.com/');
        assert.strictEqual(r.safe, true);
    });

    await t.test('subdomain of public host is safe', async () => {
        const r = await isSafeUrl('https://api.example.com/v2');
        assert.strictEqual(r.safe, true);
    });

    await t.test('well-known public IPs are safe', async () => {
        assert.strictEqual((await isSafeUrl('http://8.8.8.8/')).safe, true);
        assert.strictEqual((await isSafeUrl('http://1.1.1.1/')).safe, true);
        assert.strictEqual((await isSafeUrl('http://93.184.216.34/')).safe, true);
    });
});

test('isSafeUrl — invalid / unparseable URLs', async (t) => {
    await t.test('empty string is unsafe', async () => {
        const r = await isSafeUrl('');
        assert.strictEqual(r.safe, false);
        assert.ok(r.reason?.includes('invalid URL'));
    });

    await t.test('bare hostname is unsafe', async () => {
        const r = await isSafeUrl('example.com');
        assert.strictEqual(r.safe, false);
        assert.ok(r.reason?.includes('invalid URL'));
    });

    await t.test('path-only string is unsafe', async () => {
        const r = await isSafeUrl('/etc/passwd');
        assert.strictEqual(r.safe, false);
    });

    await t.test('random garbage string is unsafe', async () => {
        const r = await isSafeUrl('not a url at all!!');
        assert.strictEqual(r.safe, false);
    });
});

test('isSafeUrl — blocked schemes', async (t) => {
    const blocked = [
        'file:///etc/passwd',
        'ftp://example.com/file',
        'ftps://example.com/file',
        'data:text/html,<script>alert(1)</script>',
        'javascript:alert(1)',
        'about:blank',
        'blob:https://example.com/uuid',
        'custom://example.com/',
        'ssh://example.com/',
        'ldap://example.com/',
    ];

    for (const href of blocked) {
        await t.test(`scheme blocked: ${href.split(':')[0]}://`, async () => {
            const r = await isSafeUrl(href);
            assert.strictEqual(r.safe, false, `expected ${href} to be unsafe`);
            assert.ok(r.reason?.includes('unsupported protocol'), `expected protocol reason for ${href}`);
        });
    }
});

test('isSafeUrl — blocked hostnames', async (t) => {
    await t.test('localhost is blocked', async () => {
        const r = await isSafeUrl('http://localhost/');
        assert.strictEqual(r.safe, false);
        assert.ok(r.reason?.includes('blocked hostname'));
    });

    await t.test('LOCALHOST (uppercase) is blocked', async () => {
        const r = await isSafeUrl('http://LOCALHOST/');
        assert.strictEqual(r.safe, false);
        assert.ok(r.reason?.includes('blocked hostname'));
    });

    await t.test('localhost with port is blocked', async () => {
        const r = await isSafeUrl('http://localhost:8080/admin');
        assert.strictEqual(r.safe, false);
        assert.ok(r.reason?.includes('blocked hostname'));
    });

    await t.test('IPv6 loopback ::1 is blocked', async () => {
        const r = await isSafeUrl('http://[::1]/');
        assert.strictEqual(r.safe, false);
        assert.ok(r.reason?.includes('blocked IP'));
    });

    await t.test('IPv6 loopback ::1 with port is blocked', async () => {
        const r = await isSafeUrl('http://[::1]:9200/');
        assert.strictEqual(r.safe, false);
    });

    await t.test('0.0.0.0 is blocked', async () => {
        const r = await isSafeUrl('http://0.0.0.0/');
        assert.strictEqual(r.safe, false);
        assert.ok(r.reason?.includes('blocked hostname'));
    });

    await t.test('localhost. (trailing dot) is blocked', async () => {
        const r = await isSafeUrl('http://localhost./');
        assert.strictEqual(r.safe, false);
        assert.ok(r.reason?.includes('blocked hostname'));
    });

    await t.test('foo.localhost subdomain is blocked', async () => {
        const r = await isSafeUrl('http://foo.localhost/');
        assert.strictEqual(r.safe, false);
        assert.ok(r.reason?.includes('blocked hostname'));
    });

    await t.test('foo.localhost. (trailing dot subdomain) is blocked', async () => {
        const r = await isSafeUrl('http://foo.localhost./');
        assert.strictEqual(r.safe, false);
        assert.ok(r.reason?.includes('blocked hostname'));
    });
});

test('isSafeUrl — RFC 1918 / loopback / special ranges blocked', async (t) => {
    const blocked: Array<[string, string]> = [
        ['http://127.0.0.1/', '127.0.0.1'],
        ['http://127.1.2.3/', '127.1.2.3'],
        ['http://127.255.255.255/', '127.255.255.255'],
        ['http://10.0.0.1/', '10.0.0.1'],
        ['http://10.10.10.10/', '10.10.10.10'],
        ['http://10.255.255.255/', '10.255.255.255'],
        ['http://172.16.0.1/', '172.16.0.1'],
        ['http://172.20.0.1/', '172.20.0.1'],
        ['http://172.31.255.255/', '172.31.255.255'],
        ['http://192.168.0.1/', '192.168.0.1'],
        ['http://192.168.1.2/', '192.168.1.2'],
        ['http://192.168.255.255/', '192.168.255.255'],
        ['http://169.254.0.1/', '169.254.0.1'],
        ['http://169.254.169.254/', '169.254.169.254'],
        ['http://169.254.255.255/', '169.254.255.255'],
        ['http://100.64.0.1/', '100.64.0.1'],
        ['http://100.100.0.1/', '100.100.0.1'],
        ['http://100.127.255.255/', '100.127.255.255'],
    ];

    for (const [url, label] of blocked) {
        await t.test(`${label} is blocked`, async () => {
            const r = await isSafeUrl(url);
            assert.strictEqual(r.safe, false, `expected ${label} to be blocked`);
            assert.ok(r.reason?.includes('blocked IP'), `expected IP blocked reason for ${label}`);
        });
    }
});

test('isSafeUrl — IPs just outside private ranges are allowed', async (t) => {
    const allowed: Array<[string, string]> = [
        ['http://11.0.0.1/', '11.0.0.1'],
        ['http://172.15.255.255/', '172.15.255.255'],
        ['http://172.32.0.1/', '172.32.0.1'],
        ['http://100.63.255.255/', '100.63.255.255'],
        ['http://100.128.0.1/', '100.128.0.1'],
        ['http://169.253.255.255/', '169.253.255.255'],
        ['http://169.255.0.1/', '169.255.0.1'],
    ];

    for (const [url, label] of allowed) {
        await t.test(`${label} is NOT in a private range`, async () => {
            const r = await isSafeUrl(url);
            assert.strictEqual(r.safe, true, `expected ${label} to be safe`);
        });
    }
});

test('isSafeUrl — private IPv6 literal addresses blocked', async (t) => {
    const blocked: Array<[string, string]> = [
        ['http://[fc00::1]/', 'fc00::1'],
        ['http://[fd00::1]/', 'fd00::1'],
        ['http://[fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]/', 'fdff:ffff:…'],
        ['http://[fe80::1]/', 'fe80::1'],
        ['http://[fe80::1%25eth0]/', 'fe80::1%25eth0 (zone id percent-encoded)'],
        ['http://[febf::1]/', 'febf::1'],
        ['http://[::ffff:10.0.0.1]/', '::ffff:10.0.0.1 (IPv4-mapped private)'],
        ['http://[::ffff:192.168.1.1]/', '::ffff:192.168.1.1 (IPv4-mapped RFC1918)'],
    ];

    for (const [url, label] of blocked) {
        await t.test(`${label} is blocked`, async () => {
            const r = await isSafeUrl(url);
            assert.strictEqual(r.safe, false, `expected ${label} to be blocked`);
        });
    }

    await t.test('public IPv6 address is safe', async () => {
        const r = await isSafeUrl('http://[2606:4700:4700::1111]/');
        assert.strictEqual(r.safe, true);
    });
});

test('isPrivateIPv6 — loopback and unspecified', async (t) => {
    await t.test('::1 is private', () => { assert.strictEqual(isPrivateIPv6('::1'), true); });
    await t.test(':: is private', () => { assert.strictEqual(isPrivateIPv6('::'), true); });
});

test('isPrivateIPv6 — ULA fc00::/7', async (t) => {
    await t.test('fc00::1', () => { assert.strictEqual(isPrivateIPv6('fc00::1'), true); });
    await t.test('fd00::1', () => { assert.strictEqual(isPrivateIPv6('fd00::1'), true); });
    await t.test('fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff', () => {
        assert.strictEqual(isPrivateIPv6('fdff:ffff:ffff:ffff:ffff:ffff:ffff:ffff'), true);
    });
    await t.test('fe00:: is NOT ULA (just above fc00::/7)', () => {
        assert.strictEqual(isPrivateIPv6('fe00::'), false);
    });
});

test('isPrivateIPv6 — link-local fe80::/10', async (t) => {
    await t.test('fe80::1', () => { assert.strictEqual(isPrivateIPv6('fe80::1'), true); });
    await t.test('fe80::1%eth0 (zone id stripped)', () => {
        assert.strictEqual(isPrivateIPv6('fe80::1%eth0'), true);
    });
    await t.test('febf::1', () => { assert.strictEqual(isPrivateIPv6('febf::1'), true); });
    await t.test('fec0:: is private (deprecated site-local in @microsoft/antissrf)', () => {
        assert.strictEqual(isPrivateIPv6('fec0::'), true);
    });
});

test('isPrivateIPv6 — IPv4-mapped ::ffff:0:0/96', async (t) => {
    await t.test('::ffff:10.0.0.1 (private v4)', () => {
        assert.strictEqual(isPrivateIPv6('::ffff:a00:1'), true);
    });
    await t.test('::ffff:192.168.1.1 (private v4)', () => {
        assert.strictEqual(isPrivateIPv6('::ffff:c0a8:101'), true);
    });
    await t.test('::ffff:8.8.8.8 (public v4)', () => {
        assert.strictEqual(isPrivateIPv6('::ffff:808:808'), false);
    });
});

test('isPrivateIPv6 — public addresses', async (t) => {
    await t.test('2606:4700:4700::1111 is NOT private (Cloudflare DNS)', () => {
        assert.strictEqual(isPrivateIPv6('2606:4700:4700::1111'), false);
    });
    await t.test('2001:4860:4860::8888 is NOT private (Google DNS)', () => {
        assert.strictEqual(isPrivateIPv6('2001:4860:4860::8888'), false);
    });
    await t.test('2001:db8::1 is private (documentation prefix in @microsoft/antissrf)', () => {
        assert.strictEqual(isPrivateIPv6('2001:db8::1'), true);
    });
});

test('isSafeUrl — NAT64 64:ff9b::/96 blocked', async (t) => {
    await t.test('64:ff9b::7f00:1 (NAT64 for 127.0.0.1) is blocked', async () => {
        const r = await isSafeUrl('http://[64:ff9b::7f00:1]/');
        assert.strictEqual(r.safe, false);
    });

    await t.test('64:ff9b::c0a8:101 (NAT64 for 192.168.1.1) is blocked', async () => {
        const r = await isSafeUrl('http://[64:ff9b::c0a8:101]/');
        assert.strictEqual(r.safe, false);
    });
});

test('isSafeUrl — IPv6 zone ID bypass prevented', async (t) => {
    await t.test('fe80::1%25eth0 (percent-encoded zone id) is blocked', async () => {
        const r = await isSafeUrl('http://[fe80::1%25eth0]/');
        assert.strictEqual(r.safe, false);
    });
});

test('isPrivateIPv4 — loopback 127.0.0.0/8', async (t) => {
    await t.test('127.0.0.1', () => { assert.strictEqual(isPrivateIPv4('127.0.0.1'), true); });
    await t.test('127.0.0.0', () => { assert.strictEqual(isPrivateIPv4('127.0.0.0'), true); });
    await t.test('127.255.255.255', () => { assert.strictEqual(isPrivateIPv4('127.255.255.255'), true); });
    await t.test('128.0.0.1 is NOT loopback', () => { assert.strictEqual(isPrivateIPv4('128.0.0.1'), false); });
});

test('isPrivateIPv4 — RFC 1918 10.0.0.0/8', async (t) => {
    await t.test('10.0.0.0', () => { assert.strictEqual(isPrivateIPv4('10.0.0.0'), true); });
    await t.test('10.0.0.1', () => { assert.strictEqual(isPrivateIPv4('10.0.0.1'), true); });
    await t.test('10.255.255.255', () => { assert.strictEqual(isPrivateIPv4('10.255.255.255'), true); });
    await t.test('9.255.255.255 is NOT 10/8', () => { assert.strictEqual(isPrivateIPv4('9.255.255.255'), false); });
    await t.test('11.0.0.0 is NOT 10/8', () => { assert.strictEqual(isPrivateIPv4('11.0.0.0'), false); });
});

test('isPrivateIPv4 — RFC 1918 172.16.0.0/12', async (t) => {
    await t.test('172.16.0.1', () => { assert.strictEqual(isPrivateIPv4('172.16.0.1'), true); });
    await t.test('172.20.0.0', () => { assert.strictEqual(isPrivateIPv4('172.20.0.0'), true); });
    await t.test('172.31.255.255', () => { assert.strictEqual(isPrivateIPv4('172.31.255.255'), true); });
    await t.test('172.15.255.255 is below range', () => { assert.strictEqual(isPrivateIPv4('172.15.255.255'), false); });
    await t.test('172.32.0.0 is above range', () => { assert.strictEqual(isPrivateIPv4('172.32.0.0'), false); });
    await t.test('171.16.0.1 wrong first octet', () => { assert.strictEqual(isPrivateIPv4('171.16.0.1'), false); });
});

test('isPrivateIPv4 — RFC 1918 192.168.0.0/16', async (t) => {
    await t.test('192.168.0.0', () => { assert.strictEqual(isPrivateIPv4('192.168.0.0'), true); });
    await t.test('192.168.1.1', () => { assert.strictEqual(isPrivateIPv4('192.168.1.1'), true); });
    await t.test('192.168.255.255', () => { assert.strictEqual(isPrivateIPv4('192.168.255.255'), true); });
    await t.test('192.167.255.255 is below range', () => { assert.strictEqual(isPrivateIPv4('192.167.255.255'), false); });
    await t.test('192.169.0.0 is above range', () => { assert.strictEqual(isPrivateIPv4('192.169.0.0'), false); });
});

test('isPrivateIPv4 — link-local 169.254.0.0/16', async (t) => {
    await t.test('169.254.0.1', () => { assert.strictEqual(isPrivateIPv4('169.254.0.1'), true); });
    await t.test('169.254.169.254 (metadata)', () => { assert.strictEqual(isPrivateIPv4('169.254.169.254'), true); });
    await t.test('169.254.255.255', () => { assert.strictEqual(isPrivateIPv4('169.254.255.255'), true); });
    await t.test('169.253.255.255 is below range', () => { assert.strictEqual(isPrivateIPv4('169.253.255.255'), false); });
    await t.test('169.255.0.0 is above range', () => { assert.strictEqual(isPrivateIPv4('169.255.0.0'), false); });
});

test('isPrivateIPv4 — CGNAT 100.64.0.0/10', async (t) => {
    await t.test('100.64.0.0', () => { assert.strictEqual(isPrivateIPv4('100.64.0.0'), true); });
    await t.test('100.64.0.1', () => { assert.strictEqual(isPrivateIPv4('100.64.0.1'), true); });
    await t.test('100.100.0.1', () => { assert.strictEqual(isPrivateIPv4('100.100.0.1'), true); });
    await t.test('100.127.255.255', () => { assert.strictEqual(isPrivateIPv4('100.127.255.255'), true); });
    await t.test('100.63.255.255 is below range', () => { assert.strictEqual(isPrivateIPv4('100.63.255.255'), false); });
    await t.test('100.128.0.0 is above range', () => { assert.strictEqual(isPrivateIPv4('100.128.0.0'), false); });
});

test('isPrivateIPv4 — public IPs', async (t) => {
    const publicIPs = ['8.8.8.8', '1.1.1.1', '93.184.216.34', '151.101.1.140'];
    for (const ip of publicIPs) {
        await t.test(`${ip} is NOT private`, () => {
            assert.strictEqual(isPrivateIPv4(ip), false);
        });
    }
    await t.test('0.0.0.0 is private (reserved range)', () => {
        assert.strictEqual(isPrivateIPv4('0.0.0.0'), true);
    });
    await t.test('255.255.255.255 is private (reserved/multicast range)', () => {
        assert.strictEqual(isPrivateIPv4('255.255.255.255'), true);
    });
});

test('isPrivateIPv4 — invalid / non-IPv4 inputs', async (t) => {
    const invalid = [
        '',
        'localhost',
        '::1',
        'example.com',
        '256.0.0.1',
        '-1.0.0.1',
        '1.2.3',
        '1.2.3.4.5',
        '1.2.3.abc',
        '1.2.3.',
        '.1.2.3',
        '1.2.3.4/24',
        'NaN.0.0.1',
    ];

    for (const input of invalid) {
        await t.test(`"${input}" returns false`, () => {
            assert.strictEqual(isPrivateIPv4(input), false, `expected isPrivateIPv4(${JSON.stringify(input)}) to be false`);
        });
    }
});

test('isPrivateIPv4 — Number() coercion edge cases', async (t) => {
    await t.test('"  10.0.0.1  " is treated as 10.0.0.1 (private)', () => {
        assert.strictEqual(isPrivateIPv4('  10.0.0.1  '), true);
    });

    await t.test('"10.0.0.01" is treated as 10.0.0.1 (private)', () => {
        assert.strictEqual(isPrivateIPv4('10.0.0.01'), true);
    });
});

test('isSafeUrl — allow list (string comparison)', async (t) => {
    await t.test('exact origin match bypasses blocked private IP literal', async () => {
        const r = await isSafeUrl('http://10.0.0.1/api', { allow: ['http://10.0.0.1'] });
        assert.strictEqual(r.safe, true);
    });

    await t.test('origin with port match bypasses blocked private IP literal', async () => {
        const r = await isSafeUrl('http://10.0.0.1:8080/api', { allow: ['http://10.0.0.1:8080'] });
        assert.strictEqual(r.safe, true);
    });

    await t.test('bare hostname match bypasses blocked private IP literal', async () => {
        const r = await isSafeUrl('http://10.0.0.1/api', { allow: ['10.0.0.1'] });
        assert.strictEqual(r.safe, true);
    });

    await t.test('allow list origin with path is treated as origin-only match', async () => {
        // new URL('http://10.0.0.1/other-path').origin === 'http://10.0.0.1'
        const r = await isSafeUrl('http://10.0.0.1/api', { allow: ['http://10.0.0.1/other-path'] });
        assert.strictEqual(r.safe, true);
    });

    await t.test('allow list bypasses blocked localhost hostname', async () => {
        const r = await isSafeUrl('http://localhost/api', { allow: ['http://localhost'] });
        assert.strictEqual(r.safe, true);
    });

    await t.test('non-matching allow list does not bypass private IP literal', async () => {
        const r = await isSafeUrl('http://10.0.0.1/api', { allow: ['http://10.0.0.2'] });
        assert.strictEqual(r.safe, false);
        assert.ok(r.reason?.includes('blocked IP'));
    });

    await t.test('port mismatch in origin does not match — different origin', async () => {
        const r = await isSafeUrl('http://10.0.0.1:9997/api', { allow: ['http://10.0.0.1:8080'] });
        assert.strictEqual(r.safe, false);
        assert.ok(r.reason?.includes('blocked IP'));
    });
});

test('isSafeUrl — allow list (DNS-based: resolves to same IP as allowed hostname)', async (t) => {
    // These tests verify that when a URL's hostname resolves to a private IP that is
    // also what an allow-listed hostname resolves to, the URL is considered safe.
    // They use IP literals in the allow list to exercise the resolveAllowedIPs path
    // without requiring real DNS lookups to private addresses.

    await t.test('allow list with IP literal allows URL whose hostname is that same IP literal', async () => {
        // IP literal in allow list matches the URL's IP literal hostname via string comparison
        // (before DNS check), so this exercises the early-return path.
        const r = await isSafeUrl('http://192.168.1.1/api', { allow: ['http://192.168.1.1'] });
        assert.strictEqual(r.safe, true);
    });

    await t.test('allow list with mismatched IP does not allow private IP', async () => {
        const r = await isSafeUrl('http://192.168.1.2/api', { allow: ['http://192.168.1.1'] });
        assert.strictEqual(r.safe, false);
        assert.ok(r.reason?.includes('blocked IP'));
    });
});
