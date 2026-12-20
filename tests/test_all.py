#!/usr/bin/env python3
"""Offline schema, drift, syntax, and edge-runtime tests for 451-anthropic."""

from __future__ import annotations

import ipaddress
import json
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_FILE = ROOT / "data" / "anthropic-networks.json"
DIST_DIR = ROOT / "dist"


class RepoGuardTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.data = json.loads(DATA_FILE.read_text(encoding="utf-8"))

    def test_data_schema_and_strict_cidrs(self) -> None:
        self.assertEqual(self.data["policy"]["http_status"], 451)
        self.assertEqual(self.data["policy"]["license_name"], "MITNC-1.0")
        self.assertEqual(self.data["policy"]["license_url"], "https://github.com/the-shop/mitnc")

        v4_seen = set()
        for entry in self.data["ipv4"]:
            net = ipaddress.IPv4Network(entry["cidr"], strict=True)
            self.assertEqual(str(net), entry["cidr"])
            self.assertNotIn(entry["cidr"], v4_seen)
            v4_seen.add(entry["cidr"])
            self.assertIn(entry["category"], {"infra", "colo", "office"})
            self.assertIn(entry["registry"], {"ARIN", "RIPE", "APNIC"})

        v6_seen = set()
        for entry in self.data["ipv6"]:
            net = ipaddress.IPv6Network(entry["cidr"], strict=True)
            self.assertEqual(str(net), entry["cidr"])
            self.assertNotIn(entry["cidr"], v6_seen)
            v6_seen.add(entry["cidr"])

        active_asns = {a["asn"] for a in self.data["asns"]}
        excluded_asns = {a["asn"] for a in self.data["excluded_asns"]}
        self.assertIn(399358, active_asns)
        self.assertIn(60808, excluded_asns)
        self.assertFalse(active_asns & excluded_asns)

    def test_dist_in_sync_with_data(self) -> None:
        res = subprocess.run(
            [sys.executable, str(ROOT / "scripts" / "build_dist.py"), "--check"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(res.returncode, 0, res.stderr or res.stdout)

    def test_cloudflare_waf_expression_invariants(self) -> None:
        expr = (DIST_DIR / "cloudflare-waf.expr").read_text(encoding="utf-8").strip()
        self.assertIn("ip.src.asnum in {", expr)
        self.assertNotIn("ip.geoip.asnum", expr, "Deprecated Cloudflare field ip.geoip.asnum must not be used")
        self.assertNotIn("60808", expr, "Excluded AS60808 must not appear in WAF expression")
        self.assertLess(len(expr.encode("utf-8")), 4096, "Cloudflare Custom WAF rule expression must stay under 4KB")

    def test_no_em_dashes_in_authored_files(self) -> None:
        for path in sorted(ROOT.rglob("*")):
            if not path.is_file():
                continue
            rel = path.relative_to(ROOT).as_posix()
            if rel.startswith(".git/") or rel == "LICENSE":
                continue
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("\u2014", text, f"Em dash found in {rel}")

    def test_nginx_and_caddy_configs_contain_all_cidrs(self) -> None:
        nginx_cfg = (DIST_DIR / "nginx-451.conf").read_text(encoding="utf-8")
        caddy_cfg = (DIST_DIR / "caddy-451.caddy").read_text(encoding="utf-8")
        for entry in self.data["ipv4"] + self.data["ipv6"]:
            self.assertIn(entry["cidr"], nginx_cfg)
            self.assertIn(entry["cidr"], caddy_cfg)
        self.assertIn("https://github.com/the-shop/mitnc", nginx_cfg)
        self.assertIn("https://github.com/the-shop/mitnc", caddy_cfg)

    def test_js_edge_runtimes_when_node_available(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("node not installed")

        for fname in ("cloudflare-pages-middleware.js", "cloudflare-worker.js"):
            code = (DIST_DIR / fname).read_text(encoding="utf-8")
            chk = subprocess.run(
                [node_bin, "--input-type=module", "--check"],
                input=code,
                capture_output=True,
                text=True,
            )
            self.assertEqual(chk.returncode, 0, f"Syntax error in dist/{fname}:\n{chk.stderr}")

        harness = r"""
const assert = require("assert");
const { pathToFileURL } = require("url");

(async () => {
  const pages = await import(pathToFileURL(process.env.PAGES_FILE).href);
  const worker = await import(pathToFileURL(process.env.WORKER_FILE).href);

  function makeReq(url, { ip = "1.1.1.1", asn = 13335, ua = "Mozilla/5.0" } = {}) {
    const req = new Request(url, {
      headers: {
        "CF-Connecting-IP": ip,
        "User-Agent": ua,
      },
    });
    Object.defineProperty(req, "cf", { value: { asn } });
    return req;
  }

  const positiveCases = [
    ["160.79.104.1", 13335, "Mozilla/5.0", "infra:arin-ap2440-outbound"],
    ["153.61.208.10", 13335, "Mozilla/5.0", "infra:arin-ap2440-core"],
    ["216.73.216.5", 16509, "Mozilla/5.0", "infra:aws-anthropic"],
    ["208.185.42.185", 6461, "Mozilla/5.0", "office:sf-500-howard"],
    ["69.64.194.115", 22298, "Mozilla/5.0", "office:nyc-155-aoa"],
    ["80.169.116.242", 2856, "Mozilla/5.0", "office:london-gb"],
    ["62.23.128.66", 5466, "Mozilla/5.0", "office:dublin-ie"],
    ["203.80.233.57", 9269, "Mozilla/5.0", "office:hongkong-hkbn"],
    ["2607:6bc0:11::1", 13335, "Mozilla/5.0", "infra:arin-ap2440-v6"],
    ["[2001:1890:1e22:9b00::42]", 7018, "Mozilla/5.0", "office:sf-howard-att-v6-a"],
    ["::ffff:160.79.104.9", 13335, "Mozilla/5.0", "infra:arin-ap2440-outbound"],
    ["64:ff9b::d0b9:2ab9", 13335, "Mozilla/5.0", "office:sf-500-howard"],
    ["93.184.216.34", 399358, "Mozilla/5.0", "asn:AS399358"],
    ["93.184.216.34", 13335, "ClaudeBot/1.0", "ua:claudebot"],
    ["93.184.216.34", 13335, "Claude-SearchBot/1.0", "ua:claude-searchbot"],
  ];

  for (const [ip, asn, ua, expLabel] of positiveCases) {
    const req = makeReq("https://example.com/", { ip, asn, ua });
    const match = pages.matchAnthropicRequest(req);
    assert.ok(match, `Expected match for ${ip} AS${asn} ${ua}`);
    assert.strictEqual(match.label, expLabel);

    const pRes = await pages.onRequest({
      request: req,
      next: async () => new Response("OK", { status: 200 }),
    });
    assert.strictEqual(pRes.status, 451);
    assert.strictEqual(pRes.headers.get("Link"), '<https://github.com/the-shop/mitnc>; rel="blocked-by"');
    const html = await pRes.text();
    assert.ok(html.includes("https://github.com/the-shop/mitnc"));
    assert.ok(html.includes("MITNC-1.0"));

    const wRes = await worker.default.fetch(req);
    assert.strictEqual(wRes.status, 451);
  }

  const apiRes = await pages.onRequest({
    request: makeReq("https://example.com/api/ping", { ip: "208.185.42.185", asn: 6461 }),
    next: async () => new Response("OK", { status: 200 }),
  });
  assert.strictEqual(apiRes.status, 451);
  const apiJson = await apiRes.json();
  assert.strictEqual(apiJson.error, "unavailable_for_legal_reasons");
  assert.strictEqual(apiJson.policy, "https://github.com/the-shop/mitnc");

  const negativeCases = [
    ["1.1.1.1", 13335, "Mozilla/5.0"],
    ["160.79.112.0", 13335, "Mozilla/5.0"],
    ["153.62.0.0", 13335, "Mozilla/5.0"],
    ["216.73.220.0", 16509, "Mozilla/5.0"],
    ["208.185.42.192", 6461, "Mozilla/5.0"],
    ["209.249.57.10", 60808, "Mozilla/5.0"],
    ["8.8.8.8", 15169, "GPTBot/1.0"],
  ];

  for (const [ip, asn, ua] of negativeCases) {
    const req = makeReq("https://example.com/", { ip, asn, ua });
    assert.strictEqual(pages.matchAnthropicRequest(req), null, `Unexpected match for ${ip} AS${asn} ${ua}`);
    const pRes = await pages.onRequest({
      request: req,
      next: async () => new Response("OK", { status: 200 }),
    });
    assert.strictEqual(pRes.status, 200);
  }
})().catch((err) => {
  console.error(err);
  process.exit(1);
});
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = pathlib.Path(tmpdir)
            (tmp_root / "package.json").write_text('{"type":"module"}\n', encoding="utf-8")
            shutil.copy2(DIST_DIR / "cloudflare-pages-middleware.js", tmp_root / "pages.js")
            shutil.copy2(DIST_DIR / "cloudflare-worker.js", tmp_root / "worker.js")
            res = subprocess.run(
                [node_bin, "-e", harness],
                env={
                    **os.environ,
                    "PAGES_FILE": str(tmp_root / "pages.js"),
                    "WORKER_FILE": str(tmp_root / "worker.js"),
                },
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, f"Edge runtime test failed:\n{res.stderr}")


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(RepoGuardTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)
