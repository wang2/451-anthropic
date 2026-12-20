# Technical Specification

## 1. Objective

`451-anthropic` provides a single, registry-verifiable dataset of Anthropic network identifiers and compiles it deterministically into zero-dependency edge and web server configurations returning RFC 7725 `HTTP 451 Unavailable For Legal Reasons` (or `HTTP 403` for Cloudflare WAF Custom Rules).

## 2. Single Source of Truth (`data/anthropic-networks.json`)

All generated configurations in `dist/` are derived strictly from `data/anthropic-networks.json`. Manual edits to `dist/` are prohibited and rejected by CI.

### Schema

- `schema_version` (string): SemVer schema identifier (`"1.0.0"`).
- `updated_at` (string): ISO-8601 date (`YYYY-MM-DD`) of last registry verification.
- `policy` (object):
  - `http_status`: `451`
  - `license_name`: `"MITNC-1.0"`
  - `license_url`: `"https://github.com/the-shop/mitnc"`
- `asns` (array): Active or reserved Anthropic ASNs safe to block (`asn`, `name`, `registry`, `handle`, `org`, `status`, `verified_at`).
- `excluded_asns` (array): Anthropic-owned ASNs intentionally excluded to prevent collateral blocking (`asn`, `name`, `registry`, `org`, `watch_prefix`, `reason`, `verified_at`). Must be strictly disjoint from `asns`.
- `ipv4` / `ipv6` (arrays): Canonical strict CIDRs (`cidr`, `category` in `infra|colo|office`, `label`, `registry` in `ARIN|RIPE|APNIC`, `handle`, `entity`, `location`, `provider`, `verified_at`).
- `user_agents` (array): Case-insensitive substring tokens (`token`, `role`, `status`).

## 3. Matching & Response Contract

### Signal Matching Order (Edge JS/TS Runtimes)

1. Client IP parsed strictly (stripping brackets and IPv6 zone suffixes):
   - IPv4-mapped IPv6 (`::ffff:0:0/96`) and RFC 6052 NAT64 (`64:ff9b::/96`) are normalized to IPv4 before CIDR matching.
   - Checked against compiled bitmasks for `ipv4` (uint32) or `ipv6` (`BigInt` 128-bit).
2. ASN checked against `ANTHROPIC_ASNS` when supplied by the runtime (`request.cf.asn` on Cloudflare).
3. `User-Agent` lowercased and checked against `ANTHROPIC_UA_TOKENS`.

### HTTP 451 Response Contract

- Status: `451`
- Required headers:
  - `Link: <https://github.com/the-shop/mitnc>; rel="blocked-by"` (RFC 7725)
  - `Cache-Control: no-store`
  - `X-Robots-Tag: noindex, nofollow`
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
- Content negotiation by path:
  - `/api` and `/api/*` return `application/json; charset=utf-8` with `{"error":"unavailable_for_legal_reasons","message":"...","policy":"https://github.com/the-shop/mitnc"}` and `Content-Security-Policy: default-src 'none'; frame-ancestors 'none'`.
  - All other paths return self-contained `text/html; charset=utf-8` with zero external subresource requests (inline CSS only, automatic light/dark via `prefers-color-scheme`) and `Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'`.

## 4. Generated Artifacts (`dist/`)

`scripts/build_dist.py` emits exactly 10 files:

1. `dist/cidrs-v4.txt`
2. `dist/cidrs-v6.txt`
3. `dist/asns.txt`
4. `dist/robots-disallow.txt`
5. `dist/cloudflare-waf.expr` (must use `ip.src.asnum`, not deprecated `ip.geoip.asnum`, and remain under 4,096 bytes)
6. `dist/cloudflare-pages-middleware.js`
7. `dist/cloudflare-worker.js`
8. `dist/vercel-middleware.ts`
9. `dist/nginx-451.conf`
10. `dist/caddy-451.caddy`

## 5. Verification Gates

1. **Offline CI (`tests/test_all.py`)**:
   - Strict CIDR canonicalization and active/excluded ASN disjointness.
   - `python3 scripts/build_dist.py --check` zero-drift check.
   - Cloudflare WAF expression size (< 4 KB) and non-deprecated field check.
   - Node ES module syntax and runtime behavioral tests covering positive IPv4/IPv6/IPv4-mapped/NAT64/ASN/UA matches, adjacent-IP boundary negatives, `AS60808` exclusion, HTML/JSON 451 payloads, and RFC 7725 `Link` headers.
2. **Live Registry Audit (`scripts/verify_registry.py`)**:
   - Queries ARIN RDAP, RIPE DB, APNIC WHOIS, and RIPEstat live to verify every entry still maps to Anthropic and reports newly discovered ARIN entities or status changes on excluded ASNs.
