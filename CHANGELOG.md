# Changelog

## 0.1.0 (2026-12-20)

- Initial release with registry-verified dataset (`data/anthropic-networks.json`): 20 IPv4 CIDRs, 3 IPv6 CIDRs, 4 ASNs, 5 crawler UAs, and explicit `AS60808` collateral-damage exclusion.
- Added zero-dependency generator (`scripts/build_dist.py`) producing 10 artifacts under `dist/` (Cloudflare WAF, Cloudflare Pages middleware, Cloudflare Worker, Vercel Edge middleware, Nginx, Caddy v2, `robots.txt`, and plain CIDR/ASN lists).
- Added live RIR audit script (`scripts/verify_registry.py`) covering ARIN RDAP, RIPE DB, APNIC WHOIS, and RIPEstat BGP routing.
- Added offline guard & Node runtime test suite (`tests/test_all.py`), CI workflow, and weekly registry verification workflow.
- Licensed under `MITNC-1.0`.
