#!/usr/bin/env python3
"""Live registry audit for data/anthropic-networks.json.

Verifies every listed ASN and IPv4/IPv6 CIDR directly against public RIR
registries (ARIN RDAP, RIPE DB, APNIC WHOIS) and checks RIPEstat BGP status
for excluded ASNs and newly registered ARIN Anthropic entities.
"""

from __future__ import annotations

import ipaddress
import json
import pathlib
import socket
import sys
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_FILE = ROOT / "data" / "anthropic-networks.json"
USER_AGENT = "451-anthropic-registry-verifier/1.0"


def fetch_json(url: str, timeout: int = 15) -> dict:
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": USER_AGENT})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def flatten_text(obj) -> str:
    return json.dumps(obj, ensure_ascii=False).lower()


def verify_arin_asn(asn: int) -> tuple[bool, str]:
    data = fetch_json(f"https://rdap.arin.net/registry/autnum/{asn}")
    ok = "anthropic" in flatten_text(data)
    return ok, f"{data.get('handle')} ({data.get('name')})"


def verify_arin_cidr(cidr: str) -> tuple[bool, str]:
    net = ipaddress.ip_network(cidr, strict=True)
    data = fetch_json(f"https://rdap.arin.net/registry/ip/{net.network_address}")
    ok = "anthropic" in flatten_text(data)
    return ok, f"{data.get('handle')} ({data.get('name')})"


def verify_ripe_cidr(cidr: str) -> tuple[bool, str]:
    net = ipaddress.ip_network(cidr, strict=True)
    key = f"{net.network_address} - {net.broadcast_address}"
    url = f"https://rest.db.ripe.net/ripe/inetnum/{urllib.request.quote(key)}.json"
    data = fetch_json(url)
    ok = "anthropic" in flatten_text(data)
    return ok, key


def verify_apnic_cidr(cidr: str) -> tuple[bool, str]:
    net = ipaddress.ip_network(cidr, strict=True)
    with socket.create_connection(("whois.apnic.net", 43), timeout=10) as sock:
        sock.sendall(f"{net.network_address}\r\n".encode("ascii"))
        chunks = []
        while True:
            buf = sock.recv(4096)
            if not buf:
                break
            chunks.append(buf)
    txt = b"".join(chunks).decode("utf-8", errors="ignore")
    ok = "anthropic" in txt.lower()
    netname = next((line.split(":", 1)[1].strip() for line in txt.splitlines() if line.lower().startswith("netname:")), "unknown")
    return ok, f"netname={netname}"


def check_excluded_asn(entry: dict) -> str:
    asn = entry["asn"]
    watch = entry.get("watch_prefix", "")
    data = fetch_json(f"https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS{asn}")
    prefixes = [p["prefix"] for p in data.get("data", {}).get("prefixes", [])]
    still_present = watch in prefixes if watch else bool(prefixes)
    return f"AS{asn} announced={prefixes} (watch_prefix_still_announced={still_present})"


def discover_new_arin_entities(known_entities: set[str]) -> list[str]:
    data = fetch_json("https://rdap.arin.net/registry/entities?fn=Anthropic*")
    new_handles = []
    for ent in data.get("entitySearchResults", []):
        handle = ent.get("handle", "")
        if handle and handle not in known_entities and not handle.endswith("-ARIN"):
            new_handles.append(handle)
    return sorted(new_handles)


def main() -> int:
    data = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    failures: list[str] = []

    print("=== Verifying ASNs ===")
    for entry in data["asns"]:
        asn = entry["asn"]
        try:
            ok, detail = verify_arin_asn(asn)
            status = "PASS" if ok else "FAIL"
            print(f"  [{status}] AS{asn}: {detail}")
            if not ok:
                failures.append(f"AS{asn} no longer resolves to Anthropic ({detail})")
        except Exception as exc:
            print(f"  [FAIL] AS{asn}: {exc}")
            failures.append(f"AS{asn} lookup error: {exc}")

    print("\n=== Verifying IPv4 & IPv6 CIDRs ===")
    known_entities = {"AP-2440"}
    for entry in data["ipv4"] + data["ipv6"]:
        cidr = entry["cidr"]
        reg = entry["registry"]
        if entry.get("entity"):
            known_entities.add(entry["entity"])
        try:
            if reg == "ARIN":
                ok, detail = verify_arin_cidr(cidr)
            elif reg == "RIPE":
                ok, detail = verify_ripe_cidr(cidr)
            elif reg == "APNIC":
                ok, detail = verify_apnic_cidr(cidr)
            else:
                ok, detail = False, f"unsupported registry {reg}"
            status = "PASS" if ok else "FAIL"
            print(f"  [{status}] {cidr:26s} ({reg:5s}) {entry['label']} -> {detail}")
            if not ok:
                failures.append(f"{cidr} ({reg}) no longer matches Anthropic ({detail})")
        except Exception as exc:
            print(f"  [FAIL] {cidr:26s} ({reg:5s}) {entry['label']} -> {exc}")
            failures.append(f"{cidr} ({reg}) lookup error: {exc}")

    print("\n=== Checking Excluded ASNs ===")
    for entry in data["excluded_asns"]:
        try:
            print(" ", check_excluded_asn(entry))
        except Exception as exc:
            print(f"  [WARN] AS{entry['asn']}: {exc}")

    print("\n=== Checking for New ARIN Entities ===")
    try:
        new_handles = discover_new_arin_entities(known_entities)
        if new_handles:
            print(f"  [NOTICE] Unlisted ARIN Anthropic entities found: {new_handles}")
        else:
            print("  [OK] No unlisted ARIN Anthropic entities found.")
    except Exception as exc:
        print(f"  [WARN] ARIN entity discovery skipped: {exc}")

    if failures:
        print(f"\nFAILED: {len(failures)} verification error(s):", file=sys.stderr)
        for item in failures:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print("\nALL REGISTRY CHECKS PASSED.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
