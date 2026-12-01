import { lookup } from 'node:dns/promises';
import { IPAddressRanges } from '@microsoft/antissrf';
import ipaddr from 'ipaddr.js';

// Pre-built (CIDR, parsed-range) pairs from Microsoft's maintained SSRF-prevention
// IP address database.  Covers loopback, RFC 1918, link-local, CGNAT, ULA,
// multicast, and all other special-purpose address blocks.
// Kept current by updating @microsoft/antissrf.
interface BlockEntry {
    cidr: string;
    range: [ipaddr.IPv4 | ipaddr.IPv6, number];
}

const blocked: BlockEntry[] = IPAddressRanges.recommendedLatest
    .map((cidr) => {
        try {
            const r = ipaddr.parseCIDR(cidr);
            return { cidr, range: r };
        } catch {
            return null;
        }
    })
    .filter((e): e is BlockEntry => e !== null);

/** Returns true when `address` matches any blocked (private/special-purpose) CIDR. */
export function isBlockedIP(address: string): boolean {
    let parsed: ipaddr.IPv4 | ipaddr.IPv6;
    try {
        parsed = ipaddr.parse(address);
    } catch {
        return false;
    }

    // If the address is an IPv4-mapped IPv6 (::ffff:x.x.x.x), unwrap to IPv4
    // so it can be checked against IPv4 CIDR ranges.
    if (parsed instanceof ipaddr.IPv6 && parsed.isIPv4MappedAddress()) {
        parsed = parsed.toIPv4Address();
    }

    for (const entry of blocked) {
        // Only compare within the same address family
        if (entry.range[0].kind() !== parsed.kind()) continue;
        // oxlint-disable-next-line unicorn/prefer-regexp-test
        if (parsed.match(entry.range)) return true;
    }
    return false;
}

/**
 * Returns true for IPv4 addresses that fall in private / special-purpose ranges.
 * Delegates to `@microsoft/antissrf` `IPAddressRanges.recommendedLatest`.
 */
export function isPrivateIPv4(hostname: string): boolean {
    // Must be exactly four segments; each must be non-empty, numeric, and within 0–255.
    // Number() normalizes whitespace-padded and zero-prefixed strings (e.g. "01" → 1,
    // "  10  " → 10), which handles forms that ipaddr.parse() would otherwise reject.
    const segments = hostname.split('.');
    if (segments.length !== 4) return false;
    const parts = segments.map(Number);
    if (parts.some((p, i) => segments[i].trim() === '' || Number.isNaN(p) || p < 0 || p > 255)) return false;
    return isBlockedIP(parts.join('.'));
}

/**
 * Returns true for IPv6 addresses that fall in private / special-purpose ranges.
 * Delegates to `@microsoft/antissrf` `IPAddressRanges.recommendedLatest`.
 */
export function isPrivateIPv6(address: string): boolean {
    // Strip zone ID (e.g. %eth0) and normalise to lowercase
    const addr = address.toLowerCase().split('%')[0];
    if (!addr.includes(':')) return false;
    return isBlockedIP(addr);
}

/**
 * Options for `isSafeUrl`.
 */
export interface SafeUrlOptions {
    /**
     * Explicit list of origins (e.g. `["http://internal-api:8080"]`) or bare
     * hostnames (e.g. `["internal-api"]`) that are always considered safe,
     * bypassing the SSRF block-list and DNS checks.  Use this to allow known
     * private-network endpoints that the caller has already authorised.
     */
    allow?: string[];
}

/**
 * Extracts the hostname from an allow-list entry.
 * For origin-style entries (those containing `://`) the hostname is parsed from the URL.
 * For bare-hostname entries the value is normalised directly.
 * Returns `null` when the entry cannot be parsed.
 */
function extractAllowedHostname(entry: string): string | null {
    if (entry.includes('://')) {
        try {
            return new URL(entry).hostname.toLowerCase().replaceAll(/^\[|\]$/g, '').replace(/\.$/, '');
        } catch {
            return null;
        }
    }
    const h = entry.toLowerCase().replaceAll(/^\[|\]$/g, '').replace(/\.$/, '');
    return h || null;
}

/**
 * Normalises a hostname for comparison: lowercase, IPv6 brackets and any trailing
 * dot removed, and any zone ID (e.g. `%eth0`, or the percent-encoded `%25eth0`)
 * stripped.  Zone IDs are valid in IPv6 link-local syntax but ipaddr.js cannot parse
 * the percent-encoded form, causing isBlockedIP() to return false and silently
 * allowing addresses like fe80::1%25eth0 through the block-list check.
 */
export function normalizeHostname(hostname: string): string {
    return hostname.toLowerCase().replaceAll(/^\[|\]$/g, '').replaceAll(/\.$/g, '').split('%')[0];
}

/**
 * Returns true when `url` matches any entry in `allow`.
 * Entries containing `://` are matched as full origins, everything else as a
 * bare hostname.
 */
export function matchesAllowList(url: URL, allow?: string[]): boolean {
    if (!allow || allow.length === 0) return false;

    for (const entry of allow) {
        if (entry.includes('://')) {
            let allowedOrigin: string;
            try {
                allowedOrigin = new URL(entry).origin;
            } catch {
                continue;
            }
            if (url.origin === allowedOrigin) return true;
        } else {
            const allowedHost = entry.toLowerCase().replaceAll(/^\[|\]$/g, '').replace(/\.$/, '');
            const urlHost = url.hostname.toLowerCase().replaceAll(/^\[|\]$/g, '').replace(/\.$/, '');
            if (urlHost === allowedHost) return true;
        }
    }

    return false;
}

/**
 * Block-list check for a hostname taken literally - no DNS involved.
 * Returns the reason the hostname is blocked, or null when it is acceptable.
 * `hostname` is expected to be normalized by {@link normalizeHostname}.
 */
export function blockedHostnameReason(hostname: string): string | null {
    // Block known-bad hostname literals, including all subdomains of localhost
    // (modern OS resolvers route *.localhost to 127.0.0.1).
    if (hostname === 'localhost' || hostname.endsWith('.localhost') || hostname === '0.0.0.0') {
        return `blocked hostname: ${hostname}`;
    }

    // Block private / special-purpose IP literals via the antissrf block list.
    // This catches addresses like 127.0.0.1, 10.x.x.x, 192.168.x.x, fc00::, ::1, etc.
    if (isBlockedIP(hostname)) {
        return `blocked IP address: ${hostname}`;
    }

    return null;
}

/**
 * Block-list check for the addresses a hostname resolved to.
 * Returns the reason the resolution is blocked, or null when every address is
 * acceptable.  A blocked address is tolerated only when it is one that an
 * allow-list entry itself resolves to.
 */
export async function blockedAddressReason(addresses: string[], allow?: string[]): Promise<string | null> {
    // Resolved lazily — only populated when a blocked IP is encountered and
    // the caller supplied an allow list.
    let allowedIPs: Set<string> | null = null;

    for (const address of addresses) {
        if (!isBlockedIP(address)) continue;

        // Before rejecting, check whether this blocked IP is one that an
        // allow-list hostname resolves to.  This handles cases where the URL
        // uses a different port or is a DNS alias of an explicitly-allowed
        // internal host (e.g. allow=['http://media'] but URL is http://media:9997).
        if (allow && allow.length > 0) {
            allowedIPs ??= await resolveAllowedIPs(allow);
            if (allowedIPs.has(address)) continue;
        }

        return `hostname resolves to blocked IP: ${address}`;
    }

    return null;
}

/**
 * Resolves every hostname extracted from the allow list to its DNS addresses.
 * IP literals are added directly without a DNS round-trip.
 * Used as a last-resort check when the URL hostname resolves to a blocked IP
 * but may be a DNS alias or port-variant of an explicitly-allowed internal host.
 */
async function resolveAllowedIPs(allow: string[]): Promise<Set<string>> {
    const ips = new Set<string>();

    await Promise.allSettled(allow.map(async (entry) => {
        const allowedHostname = extractAllowedHostname(entry);
        if (!allowedHostname) return;

        // If the allow entry is already an IP literal, record it directly.
        try {
            ips.add(ipaddr.parse(allowedHostname).toString());
            return;
        } catch {
            // Not an IP literal — fall through to DNS resolution.
        }

        try {
            const records = await lookup(allowedHostname, { all: true });
            for (const r of records) ips.add(r.address);
        } catch {
            // DNS lookup failed for the allowed hostname; silently skip it.
        }
    }));

    return ips;
}

export async function isSafeUrl(href: string, opts: SafeUrlOptions = {}): Promise<{ safe: boolean; url?: URL; reason?: string }> {
    let url: URL;
    try {
        url = new URL(href);
    } catch {
        return { safe: false, reason: `invalid URL: ${href}` };
    }

    // Explicit allow-list check: if the URL's origin or hostname exactly matches
    // any entry in `allow`, skip all SSRF checks and return safe immediately.
    if (matchesAllowList(url, opts.allow)) return { safe: true, url };

    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
        return { safe: false, url, reason: `unsupported protocol: ${url.protocol}` };
    }

    const hostname = normalizeHostname(url.hostname);

    const hostnameReason = blockedHostnameReason(hostname);
    if (hostnameReason) return { safe: false, url, reason: hostnameReason };

    // Resolve the hostname via DNS and reject any result that maps to a private address.
    // This guards against SSRF via public-looking hostnames that resolve to internal IPs.
    // Fail open on DNS errors so that unreachable-but-legitimate hosts are not silently
    // blocked; the subsequent fetch will surface any connectivity issues on its own.
    try {
        const records = await lookup(hostname, { all: true });
        const addressReason = await blockedAddressReason(records.map((r) => r.address), opts.allow);
        if (addressReason) return { safe: false, url, reason: addressReason };
    } catch {
        // DNS lookup failed (NXDOMAIN, no network) — allow and let the fetch fail
    }

    return { safe: true, url };
}
