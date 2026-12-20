# 451-anthropic

**[`MITNC-1.0`](https://github.com/the-shop/mitnc) is the license. `451-anthropic` is the firewall.**

Registry-verified Anthropic datacenter, AWS-dedicated, ASN, and global office IP ranges, compiled into zero-dependency **RFC 7725 `HTTP 451 Unavailable For Legal Reasons`** configs for Cloudflare, Vercel, Nginx, Caddy, and `robots.txt`.

> Running live on [shuoh.me](https://shuoh.me/).

## Why this exists

Putting `MITNC-1.0` in a `LICENSE` file sets legal terms. Putting `Disallow: /` in `robots.txt` asks nicely. Neither enforces anything at the network edge.

`451-anthropic` closes the gap with a single, auditable dataset verified directly against **ARIN RDAP**, **RIPE DB**, and **APNIC WHOIS**, then compiled into drop-in configs that return a clean, standards-compliant **HTTP `451`** with `Link: <https://github.com/the-shop/mitnc>; rel="blocked-by"`.

| Layer | Project / Mechanism | Enforcement |
| :--- | :--- | :--- |
| Legal | [`MITNC-1.0`](https://github.com/the-shop/mitnc) | Contractual & TDM opt-out |
| Crawler etiquette | `robots.txt` | Voluntary honor system |
| **Network & edge** | **`451-anthropic`** | **Active edge blocking (`HTTP 451` / WAF `403`)** |

## What is covered

Every prefix and ASN in [`data/anthropic-networks.json`](data/anthropic-networks.json) is verified against public RIR records (no guesswork, no shared residential ISPs):

* **Direct Anthropic infrastructure (ARIN `AP-2440`)**: `160.79.104.0/21`, `153.61.0.0/16`, `2607:6bc0::/32`
* **AWS-dedicated Anthropic block**: `216.73.216.0/22` (`AWS-ANTHROPIC`, announced via AWS `AS16509`; missed if you only block Anthropic ASNs)
* **Anthropic ASNs**: `AS399358` (active), `AS400243`, `AS401551`, `AS4167`
* **Colocation / peering links**: San Francisco (`365 Main St`) and San Jose (`Equinix SV5`)
* **Global corporate office DIA circuits (SWIP-registered)**:
  * San Francisco (`500` / `543` / `405 Howard St`, `181` / `199 Fremont St`, IPv4 + IPv6)
  * New York (`155 Ave of the Americas`)
  * Seattle (`400 Fairview Ave N`, `700 Dexter Ave N`)
  * Cambridge, MA (`1 Kendall Sq`)
  * London (`NET-GB-Anthropic`, RIPE)
  * Dublin (`NET-IE-Anthropic`, RIPE)
  * Hong Kong (`ANTHROPIC` HKBN, APNIC)
* **Crawler User-Agents**: `ClaudeBot`, `Claude-SearchBot`, `Claude-User`, `Claude-Web`, `anthropic-ai`

### Deliberate collateral-damage guard (`AS60808`)

`AS60808` was transferred to Anthropic (`AP-2440`) in April 2026, but public BGP tables still show a legacy Mitel Networks prefix (`209.249.57.0/24`) announced under it. **`AS60808` is intentionally excluded** from all active blocklists until that prefix clears, so unrelated networks are never affected.

## Quickstart (pick your stack)

All ready-to-use files live in [`dist/`](dist/) and are deterministically built from [`data/anthropic-networks.json`](data/anthropic-networks.json).

### 1. Cloudflare WAF Custom Rule (zero code, 30 seconds)

Copy [`dist/cloudflare-waf.expr`](dist/cloudflare-waf.expr) into **Cloudflare Dashboard -> Security -> WAF -> Custom rules -> Edit expression** and set Action to **Block** (`403`). Uses Cloudflare's current `ip.src.asnum` field and stays well under the 4 KB Free-plan expression limit.

### 2. Cloudflare Pages Functions (custom `HTTP 451` page + API JSON `451`)

Save [`dist/cloudflare-pages-middleware.js`](dist/cloudflare-pages-middleware.js) as `functions/_middleware.js` in your Cloudflare Pages repository. It returns a self-contained light/dark `HTTP 451` page (zero external requests, strict CSP, `MITNC-1.0` policy link) for web routes and JSON `451` for `/api/*`.

### 3. Cloudflare Workers

Deploy [`dist/cloudflare-worker.js`](dist/cloudflare-worker.js) in front of any Cloudflare-proxied route. Non-matching traffic passes straight through via `fetch(request)`.

### 4. Vercel Edge / Next.js Middleware

Copy [`dist/vercel-middleware.ts`](dist/vercel-middleware.ts) to `middleware.ts` at your project root. Works out of the box with `@vercel/functions`; for Next.js, swap `next()` for `NextResponse.next()` from `next/server`.

### 5. Nginx

Include [`dist/nginx-451.conf`](dist/nginx-451.conf) inside your `http { ... }` block, then add this inside your `server { ... }` block:

```nginx
if ($block_anthropic) {
    add_header Link '<https://github.com/the-shop/mitnc>; rel="blocked-by"' always;
    add_header X-Robots-Tag "noindex, nofollow" always;
    return 451;
}
```

### 6. Caddy v2

Import [`dist/caddy-451.caddy`](dist/caddy-451.caddy) in your `Caddyfile` and add `import block_anthropic` inside any site block.

### 7. Plain lists & `robots.txt`

* IPv4 CIDRs: [`dist/cidrs-v4.txt`](dist/cidrs-v4.txt)
* IPv6 CIDRs: [`dist/cidrs-v6.txt`](dist/cidrs-v6.txt)
* ASNs: [`dist/asns.txt`](dist/asns.txt)
* `robots.txt` block: [`dist/robots-disallow.txt`](dist/robots-disallow.txt)

## Verify every IP yourself

Do not trust a blocklist blindly. Run the zero-dependency live verifier to audit every ASN and CIDR directly against ARIN RDAP, RIPE DB, APNIC WHOIS, and RIPEstat:

```bash
python3 scripts/verify_registry.py
```

Rebuild and test all generated configs locally:

```bash
python3 scripts/build_dist.py
python3 tests/test_all.py
```

## Honest limits

This blocks Anthropic's direct infrastructure, documented outbound ranges, AWS-dedicated pool, crawlers, and static office DIA circuits. It **cannot** and **does not attempt to** block:

1. Employees browsing from home ISPs or mobile carriers.
2. Corporate laptops routed through shared multi-tenant SASE/Zero-Trust gateways (such as Zscaler or Cloudflare WARP).
3. Ad-hoc scrapers running on generic shared AWS/GCP/Azure IPs with spoofed browser User-Agents.

Blocking shared consumer ISPs or public SASE pools would cause massive collateral damage and is explicitly out of scope.

## License

Licensed under [`MITNC-1.0`](LICENSE) (MIT + NO CLAUDE License). See [`NOTICE`](NOTICE) for upstream license and public registry attributions.
