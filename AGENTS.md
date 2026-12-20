# AGENTS.md

Repository rules for `451-anthropic`.

## Source of Truth & Generation

- `data/anthropic-networks.json` is the single editable source of truth for all CIDRs, ASNs, exclusions, and crawler UAs.
- Never edit files in `dist/` by hand. Always run `python3 scripts/build_dist.py` after updating `data/anthropic-networks.json`.
- Keep all scripts and generated edge runtimes strictly zero-dependency (Python stdlib for `scripts/` and `tests/`, pure Web Fetch APIs for Cloudflare/Vercel outputs).

## Accuracy & Safety Red Lines

- Every IP range or ASN added to `data/anthropic-networks.json` must be directly verifiable against ARIN RDAP, RIPE DB, or APNIC WHOIS via `python3 scripts/verify_registry.py`.
- Never include residential ISPs, shared multi-tenant SASE/VPN egress pools, or ASNs still announcing unrelated third-party prefixes (such as `AS60808` while Mitel's `209.249.57.0/24` remains announced).
- Use Cloudflare's current `ip.src.asnum` field (never deprecated `ip.geoip.asnum`) and keep `dist/cloudflare-waf.expr` under 4,096 bytes.
- Never include em dashes (`U+2014`) in authored documentation, scripts, or generated `dist/` files (`LICENSE` remains verbatim to upstream `MITNC-1.0`).

## Verification

Before opening or merging any PR:

```bash
python3 scripts/build_dist.py --check
python3 tests/test_all.py
```

When modifying network records, also run `python3 scripts/verify_registry.py`.
