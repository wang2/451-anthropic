#!/usr/bin/env python3
"""Deterministic generator for all dist/ firewall and edge artifacts.

Single source of truth: data/anthropic-networks.json.
Usage:
  python3 scripts/build_dist.py          # Generate/overwrite dist/*
  python3 scripts/build_dist.py --check  # Exit non-zero if dist/* is out of sync
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import pathlib
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_FILE = ROOT / "data" / "anthropic-networks.json"
DIST_DIR = ROOT / "dist"


def load_data() -> dict:
    data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    for entry in data["ipv4"]:
        net = ipaddress.IPv4Network(entry["cidr"], strict=True)
        assert str(net) == entry["cidr"], f"Non-canonical IPv4 CIDR: {entry['cidr']}"
    for entry in data["ipv6"]:
        net = ipaddress.IPv6Network(entry["cidr"], strict=True)
        assert str(net) == entry["cidr"], f"Non-canonical IPv6 CIDR: {entry['cidr']}"
    active_asns = {a["asn"] for a in data["asns"]}
    excluded_asns = {a["asn"] for a in data["excluded_asns"]}
    overlap = active_asns & excluded_asns
    assert not overlap, f"ASN overlap between active and excluded: {overlap}"
    return data


def js_matcher_core(data: dict) -> str:
    asns_lines = "\n".join(
        f"  {a['asn']}, // {a['name']} ({a['status']})" for a in data["asns"]
    )
    v4_lines = ",\n".join(
        f'  {{ cidr: "{e["cidr"]}", label: "{e["label"]}" }}' for e in data["ipv4"]
    )
    v6_lines = ",\n".join(
        f'  {{ cidr: "{e["cidr"]}", label: "{e["label"]}" }}' for e in data["ipv6"]
    )
    ua_lines = ",\n".join(
        f'  "{u["token"].lower()}"' for u in data["user_agents"]
    )
    license_url = data["policy"]["license_url"]
    license_name = data["policy"]["license_name"]

    return f"""export const ANTHROPIC_ASNS = new Set([
{asns_lines}
]);

export const ANTHROPIC_IPV4_CIDRS = [
{v4_lines}
];

export const ANTHROPIC_IPV6_CIDRS = [
{v6_lines}
];

export const ANTHROPIC_UA_TOKENS = [
{ua_lines}
];

function parseIpv4ToUint32(ip) {{
  const parts = ip.split(".");
  if (parts.length !== 4) return null;
  let value = 0;
  for (const part of parts) {{
    if (!/^\\d{{1,3}}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith("0")) return null;
    const n = Number(part);
    if (n < 0 || n > 255) return null;
    value = (value * 256) + n;
  }}
  return value >>> 0;
}}

function parseIpv6ToBigInt(rawIp) {{
  let ip = rawIp.toLowerCase();
  if (ip.includes(".")) {{
    const lastColon = ip.lastIndexOf(":");
    if (lastColon === -1) return null;
    const v4 = parseIpv4ToUint32(ip.slice(lastColon + 1));
    if (v4 === null) return null;
    const hi = ((v4 >>> 16) & 0xffff).toString(16);
    const lo = (v4 & 0xffff).toString(16);
    ip = `${{ip.slice(0, lastColon)}}:${{hi}}:${{lo}}`;
  }}

  const halves = ip.split("::");
  if (halves.length > 2) return null;

  let groups;
  if (halves.length === 1) {{
    const parts = halves[0].split(":");
    if (parts.length !== 8 || parts.some((g) => g === "")) return null;
    groups = parts;
  }} else {{
    const left = halves[0] ? halves[0].split(":") : [];
    const right = halves[1] ? halves[1].split(":") : [];
    if (left.some((g) => g === "") || right.some((g) => g === "")) return null;
    const missing = 8 - (left.length + right.length);
    if (missing < 1) return null;
    groups = [...left, ...Array(missing).fill("0"), ...right];
  }}

  let value = 0n;
  for (const g of groups) {{
    if (!/^[0-9a-f]{{1,4}}$/.test(g)) return null;
    value = (value << 16n) | BigInt(parseInt(g, 16));
  }}
  return value;
}}

function parseIp(rawIp) {{
  if (!rawIp || typeof rawIp !== "string") return null;
  let ip = rawIp.trim();
  if (!ip) return null;
  if (ip.startsWith("[") && ip.endsWith("]")) {{
    ip = ip.slice(1, -1);
  }}
  const pct = ip.indexOf("%");
  if (pct !== -1) {{
    ip = ip.slice(0, pct);
  }}
  ip = ip.trim();
  if (!ip) return null;

  if (!ip.includes(":")) {{
    const v4 = parseIpv4ToUint32(ip);
    return v4 === null ? null : {{ family: 4, value: v4 }};
  }}

  const v6 = parseIpv6ToBigInt(ip);
  if (v6 === null) return null;

  // Normalize IPv4-mapped (::ffff:0:0/96) and RFC 6052 NAT64 (64:ff9b::/96) to IPv4.
  const prefix96 = v6 >> 32n;
  if (prefix96 === 0xffffn || prefix96 === 0x0064ff9b0000000000000000n) {{
    return {{ family: 4, value: Number(v6 & 0xffffffffn) >>> 0 }};
  }}

  return {{ family: 6, value: v6 }};
}}

const COMPILED_V4 = ANTHROPIC_IPV4_CIDRS.map(({{ cidr, label }}) => {{
  const [net, bitsStr] = cidr.split("/");
  const bits = Number(bitsStr);
  const ip = parseIpv4ToUint32(net);
  if (ip === null || !Number.isInteger(bits) || bits < 0 || bits > 32) {{
    throw new Error(`Invalid IPv4 CIDR: ${{cidr}}`);
  }}
  const mask = bits === 0 ? 0 : ((0xffffffff << (32 - bits)) >>> 0);
  return {{ network: (ip & mask) >>> 0, mask, cidr, label }};
}});

const FULL_V6_MASK = (1n << 128n) - 1n;

const COMPILED_V6 = ANTHROPIC_IPV6_CIDRS.map(({{ cidr, label }}) => {{
  const [net, bitsStr] = cidr.split("/");
  const bits = Number(bitsStr);
  const ip = parseIpv6ToBigInt(net);
  if (ip === null || !Number.isInteger(bits) || bits < 0 || bits > 128) {{
    throw new Error(`Invalid IPv6 CIDR: ${{cidr}}`);
  }}
  const shift = BigInt(128 - bits);
  const mask = bits === 0 ? 0n : ((FULL_V6_MASK << shift) & FULL_V6_MASK);
  return {{ network: ip & mask, mask, cidr, label }};
}});

export function matchAnthropicSignals({{ ip = "", asn = null, userAgent = "" }}) {{
  const parsed = parseIp(ip);
  const parsedAsn = Number(asn);
  const cleanAsn = Number.isInteger(parsedAsn) && parsedAsn > 0 ? parsedAsn : null;

  if (parsed) {{
    if (parsed.family === 4) {{
      for (const entry of COMPILED_V4) {{
        if (((parsed.value & entry.mask) >>> 0) === entry.network) {{
          return {{ kind: "cidr_v4", label: entry.label, cidr: entry.cidr, asn: cleanAsn }};
        }}
      }}
    }} else {{
      for (const entry of COMPILED_V6) {{
        if ((parsed.value & entry.mask) === entry.network) {{
          return {{ kind: "cidr_v6", label: entry.label, cidr: entry.cidr, asn: cleanAsn }};
        }}
      }}
    }}
  }}

  if (cleanAsn !== null && ANTHROPIC_ASNS.has(cleanAsn)) {{
    return {{ kind: "asn", label: `asn:AS${{cleanAsn}}`, cidr: null, asn: cleanAsn }};
  }}

  const ua = String(userAgent || "").toLowerCase();
  if (ua) {{
    for (const token of ANTHROPIC_UA_TOKENS) {{
      if (ua.includes(token)) {{
        return {{ kind: "ua", label: `ua:${{token}}`, cidr: null, asn: cleanAsn }};
      }}
    }}
  }}

  return null;
}}

const HTML_451 = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>451 · Unavailable on Anthropic Networks</title>
  <meta name="color-scheme" content="light dark">
  <style>
    :root {{
      --bg: #FFFFFF;
      --fg: #0B0B0C;
      --muted: #4A4D52;
      --rule: #0B0B0C;
      --band-bg: #0B0B0C;
      --band-fg: #FFFFFF;
      --accent: #E10600;
      color-scheme: light dark;
    }}
    @media (prefers-color-scheme: dark) {{
      :root {{
        --bg: #0A0A0B;
        --fg: #F2F3F5;
        --muted: #A0A4AC;
        --rule: #2A2C32;
        --band-bg: #16181D;
        --band-fg: #F2F3F5;
        --accent: #FF2E1F;
      }}
    }}
    * {{ box-sizing: border-box; margin: 0; padding: 0; }}
    html, body {{ height: 100%; }}
    body {{
      background: var(--bg);
      color: var(--fg);
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Helvetica, Arial, sans-serif;
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 24px;
      -webkit-font-smoothing: antialiased;
    }}
    .card {{
      width: 100%;
      max-width: 520px;
      border: 1px solid var(--rule);
      background: var(--bg);
    }}
    .band {{
      background: var(--band-bg);
      color: var(--band-fg);
      padding: 10px 18px;
      display: flex;
      justify-content: space-between;
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.08em;
    }}
    .body {{ padding: 28px 24px 22px; }}
    .code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.1em;
      color: var(--accent);
      margin-bottom: 10px;
    }}
    h1 {{
      font-size: 28px;
      font-weight: 700;
      letter-spacing: -0.025em;
      line-height: 1.15;
      margin-bottom: 14px;
    }}
    p {{
      font-size: 14px;
      line-height: 1.65;
      color: var(--muted);
      margin-bottom: 12px;
    }}
    p:last-of-type {{ margin-bottom: 0; }}
    a {{
      color: var(--fg);
      text-decoration: underline;
      text-underline-offset: 3px;
    }}
    .meta {{
      margin-top: 22px;
      padding-top: 14px;
      border-top: 1px solid var(--rule);
      font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
      font-size: 11px;
      letter-spacing: 0.06em;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }}
  </style>
</head>
<body>
  <main class="card">
    <div class="band">
      <span>HTTP 451</span>
      <span>NO ANTHROPIC</span>
    </div>
    <div class="body">
      <div class="code">451 &middot; UNAVAILABLE FOR LEGAL REASONS</div>
      <h1>Unavailable on Anthropic networks.</h1>
      <p>This site blocks Anthropic infrastructure, crawlers, and corporate office networks in alignment with <a href="{license_url}" rel="noopener noreferrer">{license_name}</a>.</p>
      <p>Switch to a personal network if you are browsing off the clock.</p>
      <div class="meta">
        <span>POLICY: {license_name}</span>
        <span>RFC 7725</span>
      </div>
    </div>
  </main>
</body>
</html>
`;

export function create451Response(isApi = false) {{
  const baseHeaders = {{
    "Cache-Control": "no-store",
    "Link": '<{license_url}>; rel="blocked-by"',
    "X-Robots-Tag": "noindex, nofollow",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
  }};

  if (isApi) {{
    return new Response(
      JSON.stringify({{
        error: "unavailable_for_legal_reasons",
        message: "This site is unavailable on Anthropic networks.",
        policy: "{license_url}",
      }}),
      {{
        status: 451,
        headers: {{
          ...baseHeaders,
          "Content-Type": "application/json; charset=utf-8",
          "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
        }},
      }}
    );
  }}

  return new Response(HTML_451, {{
    status: 451,
    headers: {{
      ...baseHeaders,
      "Content-Type": "text/html; charset=utf-8",
      "Content-Security-Policy":
        "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
    }},
  }});
}}"""


def build_artifacts(data: dict) -> dict[str, str]:
    updated = data["updated_at"]
    license_url = data["policy"]["license_url"]
    license_name = data["policy"]["license_name"]
    v4_cidrs = [e["cidr"] for e in data["ipv4"]]
    v6_cidrs = [e["cidr"] for e in data["ipv6"]]
    all_cidrs = v4_cidrs + v6_cidrs
    asns = [str(a["asn"]) for a in data["asns"]]
    ua_tokens_raw = [u["token"] for u in data["user_agents"]]
    ua_tokens_lower = [u["token"].lower() for u in data["user_agents"]]

    header_comment = (
        f"# Generated by scripts/build_dist.py from data/anthropic-networks.json ({updated})\n"
        f"# Do not edit by hand. Policy: {license_name} ({license_url})\n"
    )
    js_header = (
        f"// Generated by scripts/build_dist.py from data/anthropic-networks.json ({updated})\n"
        f"// Do not edit by hand. Policy: {license_name} ({license_url})\n\n"
    )

    artifacts: dict[str, str] = {}

    # 1. Plain lists
    artifacts["cidrs-v4.txt"] = header_comment + "\n".join(v4_cidrs) + "\n"
    artifacts["cidrs-v6.txt"] = header_comment + "\n".join(v6_cidrs) + "\n"
    artifacts["asns.txt"] = header_comment + "\n".join(f"AS{a}" for a in asns) + "\n"

    # 2. robots.txt disallow snippet
    robots_blocks = [f"User-agent: {tok}\nDisallow: /" for tok in ua_tokens_raw]
    artifacts["robots-disallow.txt"] = header_comment + "\n" + "\n\n".join(robots_blocks) + "\n"

    # 3. Cloudflare Custom WAF Rule expression (uses current ip.src.asnum field)
    ua_expr = " or ".join(f'(lower(http.user_agent) contains "{tok}")' for tok in ua_tokens_lower)
    waf_expr = (
        f"(ip.src in {{{' '.join(all_cidrs)}}}) or "
        f"(ip.src.asnum in {{{' '.join(asns)}}}) or "
        f"{ua_expr}\n"
    )
    artifacts["cloudflare-waf.expr"] = waf_expr

    core_js = js_matcher_core(data)

    # 4. Cloudflare Pages Functions middleware (drop-in functions/_middleware.js)
    artifacts["cloudflare-pages-middleware.js"] = (
        js_header
        + "// Drop-in Cloudflare Pages middleware (save as functions/_middleware.js).\n\n"
        + core_js
        + """

export function matchAnthropicRequest(request) {
  return matchAnthropicSignals({
    ip: request?.headers?.get("CF-Connecting-IP") || "",
    asn: request?.cf?.asn ?? null,
    userAgent: request?.headers?.get("User-Agent") || "",
  });
}

export async function onRequest(context) {
  const match = matchAnthropicRequest(context.request);
  if (match) {
    const pathname = new URL(context.request.url).pathname;
    const isApi = pathname === "/api" || pathname.startsWith("/api/");
    return create451Response(isApi);
  }
  return context.next();
}
"""
    )

    # 5. Standalone Cloudflare Worker
    artifacts["cloudflare-worker.js"] = (
        js_header
        + "// Drop-in Cloudflare Worker returning RFC 7725 HTTP 451 for Anthropic networks.\n\n"
        + core_js
        + """

export function matchAnthropicRequest(request) {
  return matchAnthropicSignals({
    ip: request?.headers?.get("CF-Connecting-IP") || "",
    asn: request?.cf?.asn ?? null,
    userAgent: request?.headers?.get("User-Agent") || "",
  });
}

export default {
  async fetch(request) {
    const match = matchAnthropicRequest(request);
    if (match) {
      const pathname = new URL(request.url).pathname;
      const isApi = pathname === "/api" || pathname.startsWith("/api/");
      return create451Response(isApi);
    }
    return fetch(request);
  },
};
"""
    )

    # 6. Vercel Routing Middleware (TypeScript; 1-line swap for Next.js NextResponse.next())
    ts_core = (
        core_js
        .replace("function parseIpv4ToUint32(ip)", "function parseIpv4ToUint32(ip: string): number | null")
        .replace("function parseIpv6ToBigInt(rawIp)", "function parseIpv6ToBigInt(rawIp: string): bigint | null")
        .replace("function parseIp(rawIp)", "function parseIp(rawIp: string): { family: 4; value: number } | { family: 6; value: bigint } | null")
        .replace(
            'export function matchAnthropicSignals({ ip = "", asn = null, userAgent = "" })',
            'export function matchAnthropicSignals({ ip = "", asn = null, userAgent = "" }: { ip?: string; asn?: number | string | null; userAgent?: string })',
        )
        .replace("export function create451Response(isApi = false)", "export function create451Response(isApi = false): Response")
    )
    artifacts["vercel-middleware.ts"] = (
        js_header
        + "// Drop-in Vercel Routing Middleware (save as middleware.ts at repo root).\n"
        + "// For Next.js projects, replace `@vercel/functions` `next()` with `NextResponse.next()` from `next/server`.\n\n"
        + 'import { next } from "@vercel/functions";\n\n'
        + ts_core
        + """

function extractClientIp(request: Request): string {
  const vercelIp = request.headers.get("x-vercel-forwarded-for");
  if (vercelIp) return vercelIp.split(",")[0].trim();
  const realIp = request.headers.get("x-real-ip");
  if (realIp) return realIp.trim();
  const xff = request.headers.get("x-forwarded-for");
  if (xff) return xff.split(",")[0].trim();
  return "";
}

export function matchAnthropicRequest(request: Request) {
  return matchAnthropicSignals({
    ip: extractClientIp(request),
    asn: null,
    userAgent: request.headers.get("user-agent") || "",
  });
}

export default function middleware(request: Request) {
  const match = matchAnthropicRequest(request);
  if (match) {
    const pathname = new URL(request.url).pathname;
    const isApi = pathname === "/api" || pathname.startsWith("/api/");
    return create451Response(isApi);
  }
  return next();
}

export const config = {
  matcher: "/:path*",
};
"""
    )

    # 7. Nginx config (include in http {} block)
    geo_entries = "\n".join(f"    {c} 1;" for c in all_cidrs)
    ua_regex = "|".join(ua_tokens_lower)
    artifacts["nginx-451.conf"] = (
        header_comment
        + "# Include this file inside your nginx `http { ... }` block, then add the\n"
        + "# snippet below inside each `server { ... }` block:\n"
        + "#\n"
        + "#   if ($block_anthropic) {\n"
        + f'#     add_header Link \'<{license_url}>; rel="blocked-by"\' always;\n'
        + '#     add_header X-Robots-Tag "noindex, nofollow" always;\n'
        + "#     return 451;\n"
        + "#   }\n\n"
        + "geo $anthropic_ip {\n"
        + "    default 0;\n"
        + geo_entries
        + "\n}\n\n"
        + "map $http_user_agent $anthropic_ua {\n"
        + "    default 0;\n"
        + f"    ~*({ua_regex}) 1;\n"
        + "}\n\n"
        + 'map "$anthropic_ip:$anthropic_ua" $block_anthropic {\n'
        + '    "0:0"   0;\n'
        + "    default 1;\n"
        + "}\n"
    )

    # 8. Caddy v2 reusable snippet
    caddy_cidrs = " ".join(all_cidrs)
    caddy_msg = (
        f"451 Unavailable For Legal Reasons. This site blocks Anthropic infrastructure, "
        f"crawlers, and corporate office networks ({license_name}: {license_url})."
    )
    artifacts["caddy-451.caddy"] = (
        header_comment
        + "# Import this snippet in your Caddyfile and call `import block_anthropic` inside any site block.\n\n"
        + "(block_anthropic) {\n"
        + "    @anthropic_net {\n"
        + f"        remote_ip {caddy_cidrs}\n"
        + "    }\n"
        + "    @anthropic_ua {\n"
        + f"        header_regexp User-Agent (?i)({ua_regex})\n"
        + "    }\n"
        + "    handle @anthropic_net {\n"
        + f'        header Link "<{license_url}>; rel=\\"blocked-by\\""\n'
        + '        header X-Robots-Tag "noindex, nofollow"\n'
        + '        header Content-Type "text/plain; charset=utf-8"\n'
        + f'        respond "{caddy_msg}" 451\n'
        + "    }\n"
        + "    handle @anthropic_ua {\n"
        + f'        header Link "<{license_url}>; rel=\\"blocked-by\\""\n'
        + '        header X-Robots-Tag "noindex, nofollow"\n'
        + '        header Content-Type "text/plain; charset=utf-8"\n'
        + f'        respond "{caddy_msg}" 451\n'
        + "    }\n"
        + "}\n"
    )

    return artifacts


def main() -> int:
    parser = argparse.ArgumentParser(description="Build or check dist/ artifacts from data/anthropic-networks.json")
    parser.add_argument("--check", action="store_true", help="Fail if dist/ differs from freshly generated output")
    args = parser.parse_args()

    data = load_data()
    artifacts = build_artifacts(data)

    if args.check:
        mismatches = []
        existing = {p.name for p in DIST_DIR.iterdir() if p.is_file()} if DIST_DIR.exists() else set()
        expected = set(artifacts.keys())
        for extra in sorted(existing - expected):
            mismatches.append(f"unexpected file dist/{extra}")
        for name, content in sorted(artifacts.items()):
            path = DIST_DIR / name
            if not path.is_file():
                mismatches.append(f"missing dist/{name}")
            elif path.read_text(encoding="utf-8") != content:
                mismatches.append(f"out-of-sync dist/{name}")
        if mismatches:
            print("FAIL: dist/ is out of sync with data/anthropic-networks.json:", file=sys.stderr)
            for m in mismatches:
                print(f"  - {m}", file=sys.stderr)
            return 1
        print(f"PASS: all {len(artifacts)} dist/ artifacts match data/anthropic-networks.json")
        return 0

    DIST_DIR.mkdir(parents=True, exist_ok=True)
    for name, content in sorted(artifacts.items()):
        (DIST_DIR / name).write_text(content, encoding="utf-8")
    print(f"Generated {len(artifacts)} artifacts in {DIST_DIR.relative_to(ROOT)}/")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
