#!/usr/bin/env python3
"""Regression suite for the harvest-time false-positive filters.

Every assertion here encodes an incident class that actually leaked into
the IOC files during the 2026-12-27 harvest rounds — run before changing
anything in update_signatures.py:

    python3 scripts/test_filters.py
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import update_signatures as u  # noqa: E402

failures = 0


def check(cond: bool, label: str) -> None:
    global failures
    if cond:
        print(f"  ok    {label}")
    else:
        failures += 1
        print(f"  FAIL  {label}")


# ── IPv4 filtering ───────────────────────────────────────────────────────
print("IPv4 reserved/denylist:")
for ip in ("10.0.0.1", "127.0.0.1", "192.168.1.1", "172.16.5.5", "169.254.1.1",
           "224.0.0.1", "255.255.255.255", "100.64.0.1", "203.0.113.5",
           "198.51.100.7", "0.0.0.0"):
    check(u._ipv4_reserved(ip), f"reserved: {ip}")
for ip in ("45.33.10.2", "185.141.27.249", "8.8.4.4"):  # 8.8.4.4 via denylist below
    check(not u._ipv4_reserved(ip), f"public: {ip}")
check("8.8.4.4" in u.IP_DENYLIST and "223.5.5.5" in u.IP_DENYLIST,
      "public resolvers in IP_DENYLIST")

# ── domain filtering ─────────────────────────────────────────────────────
print("Domain denylist / shape:")
for d in ("microsoft.com", "api.twitter.com", "blog.bleepingcomputer.com",
          "evil.example.com", "18.191.47", "304.00", "viberpc.dll",
          "webshell.c", "k5fv...onion.example.onion"):
    check(u._domain_blocked(d), f"blocked: {d}")
for d in ("malware-c2.ru", "corp-microsoft.com", "win-apu.ddns.net",
          "raj2p8z1aae3b.net", "microsoft-home-en.com"):
    check(not u._domain_blocked(d), f"kept: {d}")
check(u._domain_blocked("x.onion"), "reserved TLD .onion")
check(not u._domain_blocked("traveltime.hopto.org"), "dynamic-DNS C2 kept")

# ── text extraction ──────────────────────────────────────────────────────
print("Extraction from mixed text:")
s = u._strings_from_text(
    'see http://evil-c2.ru/x and https://ti.360.net/docs refs, '
    'cidr 1.2.3.0/24, host 5.6.7.8, dns 8.8.8.8, internal 10.0.0.5'
)
check("5.6.7.8" in s["ip"], "public IP extracted")
check("1.2.3.0" not in s["ip"], "CIDR base excluded")
check("8.8.8.8" not in s["ip"], "public resolver excluded")
check("10.0.0.5" not in s["ip"], "RFC1918 excluded")
check("evil-c2.ru" in s["domain"], "C2 domain extracted")
check(not any("360" in x for x in s["url"]), "research-media URL excluded")
check("http://evil-c2.ru/x" in s["url"], "C2 URL extracted")

s2 = u._strings_from_text("download http://urefere.org/opxe.exe,URL now")
check("http://urefere.org/opxe.exe" in s2["url"], "CSV tag stripped from URL")
check(s2["url"] == ["http://urefere.org/opxe.exe"], "no mangled URL variants")

# ── hash extraction ──────────────────────────────────────────────────────
print("Digest extraction:")
# Digests flow through hashes_from_repo; guard the token regex: a SHA-512
# hex run must never yield a bogus 64-char "sha256" sub-match, and mixed
# input must only produce exact-length tokens.
tok = u.HEX_TOKEN.findall(
    "b9c0d0b1f2e3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d0 "
    "d41d8cd98f00b204e9800998ecf8427e abcd"
)
check(tok == ["d41d8cd98f00b204e9800998ecf8427e"], "guarded hex: exact lengths only")

print()
if failures:
    print(f"{failures} FAILURES")
    raise SystemExit(1)
print("all filter checks passed")
