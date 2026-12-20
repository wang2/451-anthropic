# Architecture Decision Records

## ADR-001: RFC 7725 HTTP 451 over Silent Drop or Tarpit

- **Context**: Site operators blocking Anthropic networks can either return standard HTTP 403/451, silently drop connections, or artificially stall responses (tarpit).
- **Rejected options**:
  - Artificial sleep/tarpit on serverless edges (Cloudflare Workers / Vercel Edge) consumes the operator's own concurrency and CPU budget without meaningfully hurting crawlers.
  - Silent TCP RST cannot be forged cleanly from HTTP-layer edge runtimes and creates ambiguous diagnostics.
- **Decision**: Standardize all programmable edge/web middlewares on RFC 7725 `HTTP 451 Unavailable For Legal Reasons` with `Link: <https://github.com/the-shop/mitnc>; rel="blocked-by"`, self-contained HTML (zero subresource loops), and JSON for `/api/*`. Provide `403` only for Cloudflare Custom WAF Rules, where Free plans do not allow custom response status/bodies.
- **Verification**: `tests/test_all.py` asserts status `451`, RFC 7725 `Link` header, strict CSP, and zero external subresource links in HTML output.

## ADR-002: Registry-Verified Single Source of Truth and Explicit `AS60808` Exclusion

- **Context**: Unverified community IP lists frequently include shared cloud ranges or stale transfers, causing collateral damage to unrelated sites and users.
- **Rejected options**:
  - Blocking generic AWS/GCP/Cloudflare WARP/Zscaler pools (unacceptable false positives).
  - Blocking `AS60808` solely because ARIN lists `AP-2440` as registrant.
- **Decision**: Require every CIDR and ASN in `data/anthropic-networks.json` to map directly to an Anthropic registry record (ARIN RDAP, RIPE DB, or APNIC WHOIS), and track `AS60808` in `excluded_asns` until RIPEstat confirms legacy Mitel Networks prefix `209.249.57.0/24` is no longer announced under it.
- **Verification**: `scripts/verify_registry.py` audits every active entry live against RIRs and checks `AS60808` BGP announcements; `tests/test_all.py` asserts `AS60808` is never matched.

## ADR-003: Zero-Dependency Generated Artifacts in `dist/`

- **Context**: Operators run diverse hosting stacks (Cloudflare WAF, Cloudflare Pages, Cloudflare Workers, Vercel, Nginx, Caddy) and want copy-paste files without installing npm packages or running build toolchains.
- **Decision**: Maintain `data/anthropic-networks.json` as the sole editable source and generate all 10 platform files into `dist/` via a zero-dependency Python stdlib script (`scripts/build_dist.py`), enforced by `build_dist.py --check` in CI.
- **Verification**: `tests/test_all.py` executes `build_dist.py --check` and Node runtime tests on generated JS targets.
