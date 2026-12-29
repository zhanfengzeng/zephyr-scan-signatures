#!/usr/bin/env python3
"""Update signatures from multiple public sources.

Designed to be called by cron for automated signature updates. Fetches YARA
rules and malware hashes from public threat-intelligence repositories and
merges them into this signature repository.

Layout produced (mirrors upstream on every run):

    yara/imported/<source>/   one subdirectory per YARA source
    hashes/{md5,sha1,sha256}.txt   append-only, deduplicated

Sources are fetched as codeload tarballs (https://codeload.github.com) —
plain github.com clones are unreliable behind some networks, while codeload
and raw.githubusercontent.com stay reachable.

Usage:
    # Update everything (hashes + YARA)
    python3 scripts/update_signatures.py

    # Update only one half
    python3 scripts/update_signatures.py --hashes-only
    python3 scripts/update_signatures.py --yara-only

    # Dry run (show what would be updated)
    python3 scripts/update_signatures.py --dry-run

    # Cron example (every 6 hours):
    # 0 */6 * * * cd /opt/zephyr-scan-signatures && python3 scripts/update_signatures.py
"""

from __future__ import annotations

import argparse
import os
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HASH_DIR = REPO_ROOT / "hashes"
YARA_DIR = REPO_ROOT / "yara" / "imported"

DOWNLOAD_TIMEOUT_S = 300

# ── YARA rule sources ────────────────────────────────────────────────────
# Each source is mirrored into yara/imported/<name>/ on every run: files
# deleted upstream disappear here too. `include_subdirs` limits the walk
# (None = whole repository). Duplicate basenames within one source keep
# their parent directory as a prefix ("APT_Foo.yar").
YARA_SOURCES: dict[str, dict] = {
    "signature-base": {
        "repo": "Neo23x0/signature-base",
        "branch": "master",
        "include_subdirs": ["yara"],
        # Files excluded from the mirror: catch-all rules that fire on
        # virtually any input (pure noise in observe mode, poison for
        # verdict scoring) or otherwise unusable upstream stubs.
        "exclude_files": [],
    },
    "yara-rules": {
        "repo": "Yara-Rules/rules",
        "branch": "master",
        "include_subdirs": None,
        # Catch-all "meta" rules that fire on ordinary gateway traffic —
        # measured on 600 benign HL7/JSON/XML samples (2026-12-27 census):
        # contains_base64 529, url 118 (XML namespace URIs), IP 29,
        # Big_Numbers* 23 (long numeric IDs). A content gateway's own
        # decoder layer already owns these views; as YARA evidence they
        # are pure observe-tier noise.
        "exclude_files": [
            "domain.yar",
            "base64.yar",
            "url.yar",
            "ip.yar",
            "crypto_signatures.yar",
        ],
    },
    "strangereal-dailyioc": {
        "repo": "StrangerealIntel/DailyIOC",
        "branch": "master",
        "include_subdirs": None,
        "exclude_files": [],
    },
    "mandiant-redteam": {
        "repo": "mandiant/red_team_tool_countermeasures",
        "branch": "master",
        # Split rule files only — the aggregated all-yara.yar duplicates
        # them rule-for-rule and would collide.
        "include_subdirs": ["rules"],
        "exclude_files": [],
    },
    # Release-asset source (not a git mirror): the latest GitHub release's
    # rules zip. License: CC BY-NC 4.0 — fine for internal gateway use,
    # NOT for redistributing a commercial signature product.
    "yara-forge": {
        "type": "release",
        "repo": "YARAHQ/yara-forge",
        "asset": "yara-forge-rules-full.zip",
        # Ships as ONE ~20 MB aggregated rule file, not split files.
        "include_subdirs": ["full"],
        "exclude_files": [],
    },
    "elastic": {
        "repo": "elastic/protections-artifacts",
        "branch": "main",
        "include_subdirs": None,   # only yara/ + ransomware/ carry *.yar
        "exclude_files": [],
    },
    "reversinglabs": {
        "repo": "reversinglabs/reversinglabs-yara-rules",
        "branch": "develop",
        "include_subdirs": None,
        "exclude_files": [],
    },
    "trellix-atr": {
        "repo": "advanced-threat-research/Yara-Rules",
        "branch": "master",
        "include_subdirs": None,
        "exclude_files": [],
    },
    "chronicle-gcti": {
        "repo": "chronicle/GCTI",
        "branch": "main",
        "include_subdirs": None,
        "exclude_files": [],
    },
    "mandiant-sunburst": {
        "repo": "mandiant/sunburst_countermeasures",
        "branch": "main",
        "include_subdirs": None,
        "exclude_files": [],
    },
    "gossthedog-hunting": {
        "repo": "GossiTheDog/ThreatHunting",
        "branch": "master",
        "include_subdirs": None,
        "exclude_files": [],
    },
}

# ── Hash sources ─────────────────────────────────────────────────────────
# type "loki":   HASH;COMMENT text file (Neo23x0 hash-iocs)
# type "github": repository tarball; hex digests are extracted from all
#                text files (guarded regex, exact length 32/40/64 only)
HASH_SOURCES: dict[str, dict] = {
    "neo23x0-hash-iocs": {
        "type": "loki",
        "url": "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt",
    },
    "eset-malware-ioc": {
        "type": "github",
        "repo": "eset/malware-ioc",
        "branch": "master",
    },
    "pan-unit42-iocs": {
        "type": "github",
        "repo": "pan-unit42/iocs",
        "branch": "master",
    },
    "strangereal-dailyioc": {
        "type": "github",
        "repo": "StrangerealIntel/DailyIOC",
        "branch": "master",
    },
    "mandiant-redteam": {
        "type": "github",
        "repo": "mandiant/red_team_tool_countermeasures",
        "branch": "master",
    },
    "sophoslabs-iocs": {
        "type": "github",
        "repo": "sophoslabs/IoCs",
        "branch": "master",
    },
    "ukraine-cyber-ops": {
        "type": "github",
        "repo": "curated-intel/Ukraine-Cyber-Operations",
        "branch": "main",
    },
    # Disabled: MalwareBazaar (and ThreatFox) require an Auth-Key since
    # 2026 — no anonymous bulk hash feed is available from abuse.ch.
    "malwarebazaar": {
        "type": "api",
        "enabled": False,
    },
}

# Guarded hex token: exactly 32/40/64 hex chars, not embedded in a longer
# hex run (so a SHA-512 never yields a bogus "sha256"). The length is
# checked after matching the 32..64 hex span with lookarounds.
HEX_TOKEN = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32,64}(?![0-9a-fA-F])")

# ── String IOCs (urls.txt / domains.txt / ips.txt — engine V4 layer) ──────
# Harvested from the same repositories as the digests, with a mandatory
# false-positive filter: the engine matches these on word boundaries over
# extracted text and raises CRITICAL findings, so any public/infrastructure
# address or household domain that a research write-up merely MENTIONS
# would block ordinary traffic. Reserved ranges and well-known domains are
# therefore rejected at harvest time — the loader itself has no such guard.

IPV4_TOKEN = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d./])")
DOMAIN_TOKEN = re.compile(
    r"(?<![\w.-])([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+)(?<!\.)",
    re.IGNORECASE,
)
URL_TOKEN = re.compile(r"https?://[^\s'\"<>)\]|,]{4,2048}", re.IGNORECASE)

# TLDs that are really file names suffixes ("payload.dll", "webshell.c")
# — harvested from write-up prose, never C2 infrastructure.
#
# The Windows and script extensions below were added after a corpus audit on
# 2026-12-28 found 2,101 entries in domains.txt whose final label was not a
# real TLD — "11889.cmd", "13435.ocx", "1721894530.sys", "2018.lnk" and the
# like. The filter already rejected ".dll" and ".exe" but not the rest, so
# they accumulated in the file where they can never match a real host.
FILENAME_TLDS = {
    "asp", "aspx", "avi", "bak", "bat", "bin", "bmp", "c", "cc", "cgi", "cmd",
    "conf", "cpp", "cs", "css", "csv", "dat", "db", "dll", "doc", "docx", "dot",
    "exe", "gif", "go", "gz", "htm", "html", "img", "ini", "iso", "jar", "java",
    "jpeg", "jpg", "js", "json", "jsp", "lnk", "log", "md", "mp4", "msi", "ocx",
    "pdb", "php", "pl", "png", "ppt", "pptx", "ps1", "py", "rar",
    "rb", "rs", "rtf", "scr", "sh", "so", "sql", "svg", "swf", "sys", "tar",
    "tmp", "ts", "txt", "vbs", "vhd", "war", "whl", "xls", "xlsx", "xml",
    "yml", "yaml", "zip", "7z",
}

# Hosting / dynamic-DNS brands whose label is only ever valid WITH its real
# TLD. A harvested indicator ending in one of these has had its TLD stripped
# upstream: "evil.duckdns" for "evil.duckdns.org", "abc.trycloudflare" for
# "abc.trycloudflare.com", "x.s3.us-east-2.amazonaws" for "…amazonaws.com".
#
# These are not merely useless, they are provably dead. The engine matches on
# word boundaries and counts "." as a word character, so "evil.duckdns" cannot
# match inside "evil.duckdns.org" — the character after the needle is "." and
# fails the boundary check. Keeping them claims coverage that cannot fire.
#
# Only the FINAL label is tested, so a real host such as "traveltime.hopto.org"
# (final label "org") is kept, and "win-apu.ddns.net" is kept.
BARE_HOSTING_SUFFIXES = {
    "duckdns", "trycloudflare", "amazonaws", "sytes", "firebaseio", "azure",
    "hopto", "zapto", "ddns", "ddnsking", "freeddns", "dynu", "afraid",
    "servehttp", "serveftp", "redirectme", "no-ip", "asuscomm", "tplinkdns",
    "dyndns", "dynserv", "trenddns", "webredirect", "mypets", "activitydmy",
    "publicvm", "ignorelist", "chickenkiller", "3utilities",
}

# TLDs that never indicate reachable C2 infrastructure for a gateway.
RESERVED_TLDS = {"onion", "arpa", "local", "invalid", "test", "example", "localhost"}


def _load_iana_tlds() -> set[str]:
    """Authoritative TLD list, vendored from IANA.

    `scripts/data/iana-tlds.txt` is a snapshot of
    https://data.iana.org/TLD/tlds-alpha-by-domain.txt — the root zone's own
    list, currently 1,435 entries. Refresh it by re-downloading that URL.

    Returns an empty set when the file is absent or unreadable, and callers
    treat that as "no opinion" rather than "reject everything": a missing data
    file must not silently empty the blocklist.
    """
    path = Path(__file__).resolve().parent / "data" / "iana-tlds.txt"
    try:
        return {
            line.strip().lower()
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        }
    except OSError:
        return set()


# Real TLDs according to the root zone. An indicator whose final label is not
# in here cannot name a reachable host, because any genuine domain ends in a
# delegated TLD — so such an entry can never match one. It is also a latent
# false-positive source: a document containing the literal token "x.virus"
# would match an "x.virus" indicator and be blocked.
#
# Checked on 2026-12-28: 1,319 of the entries then in domains.txt had a final
# label IANA has never delegated — ".virus", ".virobj", ".pdf", ".yar", ".xsl",
# ".sct", ".rules" (file-name fragments) and ".devtunnels", ".workers",
# ".linkpc", ".myvnc", ".usrfiles", ".ngrok" (hosts with the TLD stripped).
IANA_TLDS = _load_iana_tlds()

# Public resolvers: mentioned as context in nearly every write-up and
# present in ordinary configuration text — an indicator match on one of
# these would be an instant fleet-wide false positive.
IP_DENYLIST = {
    "8.8.8.8", "8.8.4.4",                    # Google
    "1.1.1.1", "1.0.0.1",                    # Cloudflare
    "9.9.9.9", "149.112.112.112",            # Quad9
    "208.67.222.222", "208.67.220.220",      # OpenDNS
    "114.114.114.114", "223.5.5.5", "223.6.6.6",  # 114DNS / AliDNS
    "119.29.29.29", "182.254.116.116",       # DNSPod
    "77.88.8.8", "77.88.8.1",                # Yandex
}

def _ipv4_reserved(ip: str) -> bool:
    o = [int(x) for x in ip.split(".")]
    if any(x > 255 for x in o):
        return True
    a, b = o[0], o[1]
    return (
        a in (0, 10, 127)                      # this-network, private, loopback
        or (a == 100 and 64 <= b <= 127)       # CGNAT
        or (a == 169 and b == 254)             # link-local
        or (a == 172 and 16 <= b <= 31)        # private
        or (a == 192 and b == 168)             # private
        or (a == 192 and b == 0)               # TEST-NET / GWARD
        or (a == 198 and b in (18, 19, 51, 100))  # benchmark + TEST-NET-2
        or (a == 203 and b == 0)               # TEST-NET-3
        or a >= 224                            # multicast + reserved + broadcast
    )

# Domains a threat-intel write-up mentions as CONTEXT (vendor
# infrastructure, software vendors, standards bodies) rather than as the
# indicator itself. Matching one of these would be an instant fleet-wide
# false positive, so they never enter the list.
DOMAIN_DENYLIST = {
    "example.com", "example.org", "example.net", "example", "test", "invalid",
    "localhost", "local", "arpa", "interop", "onion",
    "microsoft.com", "microsoft.net", "ipv6-microsoft.org",
    "windowsupdate.com", "office.com", "live.com",
    "microsoftonline.com", "msn.com", "bing.com",
    "google.com", "googleapis.com", "gstatic.com", "gmail.com",
    "youtube.com", "android.com", "doubleclick.net",
    "apple.com", "icloud.com", "mzstatic.com",
    "amazon.com", "amazonaws.com", "cloudfront.net",
    "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.com",
    "twitter.com", "x.com", "linkedin.com", "tiktok.com",
    "yahoo.com", "aol.com", "skype.com",
    "cloudflare.com", "akamai.com", "fastly.net",
    "github.com", "githubusercontent.com", "gitlab.com", "npmjs.org",
    "stackoverflow.com", "wikipedia.org", "w3.org", "ietf.org",
    "apache.org", "mozilla.org", "debian.org", "ubuntu.com", "redhat.com",
    "openssl.org", "python.org", "rust-lang.org", "golang.org",
    "cisco.com", "fortinet.com", "paloaltonetworks.com", "sentinelone.com",
    "crowdstrike.com", "mcafee.com", "symantec.com", "virustotal.com",
    "abuse.ch", "malwarebazaar.com", "urlhaus.abuse.ch", "threatfox.abuse.ch",
    "bazaar.abuse.ch", "any.run", "hybrid-analysis.com", "joesandbox.com",
    "slack.com", "zoom.us", "dropbox.com", "box.com", "mediafire.com",
    "mail.ru", "yandex.ru", "vk.com",
    "baidu.com", "qq.com", "weibo.com", "aliyun.com", "163.com",
    "pastebin.com", "telegra.ph", "telegram.org", "discord.com",
    "discordapp.com", "mega.nz", "mega.co.nz",
    # threat-research publications: their article URLs appear in write-up
    # reference sections, not as indicators
    "bleepingcomputer.com", "thehackernews.com", "krebsonsecurity.com",
    "fireeye.com", "mandiant.com", "welivesecurity.com", "virusbulletin.com",
    "securelist.com", "kaspersky.com", "kaspersky.ru", "talosintelligence.com",
    "paloaltonetworks.com", "unit42.paloaltonetworks.com", "proofpoint.com",
    "trendmicro.com", "cybereason.com", "malwarebytes.com", "recordedfuture.com",
    "checkpoint.com", "nccgroup.com", "jpcert.or.jp", "us-cert.gov", "cisa.gov",
    "mitre.org", "attack.mitre.org", "secureworks.com", "sentinelone.com",
    "welivesecurity.com", "avast.com", "avg.com", "eset.com", "sophos.com",
    "360.net", "ti.360.net", "qianxin.com", "threatbook.cn", "venuseye.com.cn",
    # CDN and edge infrastructure. The parent brands above (akamai.com,
    # cloudflare.com) were already listed but the domains that actually
    # appear in harvested data are the edge hostnames, and matching one
    # blocks CDN delivery for every site behind it. The 2026-12-28 corpus
    # audit found e673.dsce9.akamaiedge.net and cloudflarecdn.com in the
    # shipped domains.txt; a document merely referencing such a host was
    # blocked as Malicious.
    "akamaiedge.net", "akamaihd.net", "akamaitechnologies.com", "edgekey.net",
    "edgesuite.net", "cloudflarecdn.com", "cloudflareinsights.com",
    "fastlylb.net", "llnwd.net", "stackpathdns.com", "hwcdn.net", "cdn77.org",
    "kxcdn.com", "msecnd.net", "msedge.net",
    # Microsoft mail and collaboration endpoints named in write-ups as
    # context ("the sample relays through smtp-mail.outlook.com").
    "outlook.com", "office365.com", "office.net", "lync.com",
}

def _domain_blocked(domain: str) -> bool:
    d = domain.lower().rstrip(".")
    parts = d.split(".")
    if len(parts) < 2:
        return True
    tld = parts[-1]
    # A real TLD is alphabetic; digits-only labels mean an IPv4 fragment
    # ("18.191.47", "304.00") slipped through the domain-shaped regex.
    if not (tld.isalpha() and len(tld) >= 2):
        return True
    # Authoritative check against the root zone. Skipped when the vendored list
    # could not be read, so a missing data file degrades to the heuristic above
    # rather than rejecting every indicator.
    if IANA_TLDS and tld not in IANA_TLDS:
        return True
    if tld in FILENAME_TLDS or tld in RESERVED_TLDS:
        return True
    # A bare hosting/dynamic-DNS label is a truncated host, never a real one.
    # Tested on the FINAL label only, so "traveltime.hopto.org" is kept while
    # "traveltime.hopto" is rejected. See BARE_HOSTING_SUFFIXES.
    if tld in BARE_HOSTING_SUFFIXES:
        return True
    if all(p.isdigit() for p in parts):
        return True
    # block the exact domain and every parent (denylisting twitter.com
    # also denies api.twitter.com)
    for i in range(len(parts) - 1):
        if ".".join(parts[i:]) in DOMAIN_DENYLIST:
            return True
    return False

# Files whose digests we never harvest (rule sources embed hex byte
# patterns like { 6A 2E ... } or pe.characteristics constants).
SKIP_SUFFIXES = {
    ".yar", ".yara", ".py", ".js", ".json", ".yaml", ".yml", ".gitignore",
    ".png", ".jpg", ".gif", ".pdf", ".zip", ".gz", ".pcap", ".exe", ".dll",
    ".bin", ".woff", ".svg", ".stix", ".xml",
}


# ── fetching ─────────────────────────────────────────────────────────────

def http_get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "zephyr-scan-signatures-updater"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch_repo(repo: str, branch: str, cache: Path) -> Path:
    """Download a GitHub repository tarball and extract it.

    Returns the extracted repository root (the directory that held README
    etc., i.e. `<cache>/<repo>-<branch>`). A tarball already present in
    the cache is reused (extracted if needed) — point `ZS_SIG_CACHE` at a
    persistent directory to work offline; cron runs leave it unset and
    always fetch fresh.
    """
    slug = repo.split("/")[-1]
    url = f"https://codeload.github.com/{repo}/tar.gz/refs/heads/{branch}"
    dest = cache / f"{slug}-{branch}"
    tar_path = cache / f"{slug}.tar.gz"

    if dest.exists():
        return dest

    if not tar_path.exists():
        print(f"  downloading {url} ...")
        tar_path.write_bytes(http_get(url, timeout=DOWNLOAD_TIMEOUT_S))

    with tarfile.open(tar_path, "r:gz") as tf:
        try:
            tf.extractall(cache, filter="data")  # Python ≥ 3.12
        except TypeError:  # noqa: SIM108 — older Pythons lack `filter`
            tf.extractall(cache)

    if not dest.exists():
        raise FileNotFoundError(f"archive extracted but {dest} missing")
    return dest


# ── YARA mirroring ───────────────────────────────────────────────────────

def fetch_release(repo: str, asset: str, cache: Path) -> Path:
    """Download a GitHub release asset (zip) and extract it.

    Resolves the LATEST published release via the API, then downloads the
    named asset. Returns the extracted root directory. Cached like git
    sources: if the extraction directory already exists it is reused.
    """
    import json
    import zipfile

    slug = repo.split("/")[-1]
    dest = cache / f"{slug}-release"
    zip_path = cache / f"{slug}.zip"

    if dest.exists():
        return dest

    print(f"  resolving latest release of {repo} ...")
    meta = json.loads(http_get(f"https://api.github.com/repos/{repo}/releases/latest"))
    url = next(
        (a["browser_download_url"] for a in meta.get("assets", []) if a["name"] == asset),
        None,
    )
    if not url:
        raise FileNotFoundError(f"asset {asset} not found in latest {repo} release")

    if not zip_path.exists():
        print(f"  downloading {url} ...")
        zip_path.write_bytes(http_get(url, timeout=DOWNLOAD_TIMEOUT_S))

    with zipfile.ZipFile(zip_path) as zf:
        zf.extractall(dest)
    roots = [p for p in dest.iterdir() if p.is_dir()]
    if len(roots) == 1:
        return roots[0]
    return dest


def mirror_yara_source(name: str, cfg: dict, cache: Path, dry_run: bool) -> tuple[int, int]:
    """Mirror one YARA source into yara/imported/<name>/.

    Returns (files_written, files_removed_from_previous_mirror).
    """
    dest = YARA_DIR / name
    print(f"  mirroring {cfg['repo']} -> yara/imported/{name}/ ...")

    if cfg.get("type") == "release":
        root = fetch_release(cfg["repo"], cfg["asset"], cache)
    else:
        root = fetch_repo(cfg["repo"], cfg["branch"], cache)

    # Candidate files: everything below the include roots. `.yara` sources
    # are mirrored under their `.yar` name — the engine's loader and this
    # repository's convention both use the three-letter suffix.
    include = cfg.get("include_subdirs")
    roots = [root] if not include else [root / s for s in include if (root / s).exists()]

    candidates: list[Path] = []
    excluded = set(cfg.get("exclude_files", []))
    for r in roots:
        candidates.extend(sorted(p for p in r.rglob("*.yar") if p.is_file()))
        candidates.extend(sorted(p for p in r.rglob("*.yara") if p.is_file()))
    if excluded:
        before = len(candidates)
        candidates = [p for p in candidates if p.name not in excluded]
        print(f"    excluded {before - len(candidates)} blocklisted file(s)")

    # Drop upstream files that define no compilable rule: comment-only
    # placeholders ("moved to ..."), `include "..."` indexes whose paths do
    # not survive the flatten anyway, and malformed headers (rule names must
    # be valid YARA identifiers — hyphenated names fail compilation).
    rule_def = re.compile(r"\brule\s+[A-Za-z_][A-Za-z0-9_]*\s*(:[\w\s]+)?\{")
    kept: list[Path] = []
    for p in candidates:
        try:
            if rule_def.search(p.read_text(encoding="utf-8", errors="replace")):
                kept.append(p)
        except OSError:
            pass
    candidates = kept

    # Flatten; on basename collision prefix the parent directory.
    taken: set[str] = set()
    plan: list[tuple[Path, str]] = []
    for p in candidates:
        target_name = p.with_suffix(".yar").name
        if target_name in taken:
            target_name = f"{p.parent.name}_{p.with_suffix('.yar').name}"
            if target_name in taken:
                print(f"    WARNING: duplicate {target_name}, skipping", file=sys.stderr)
                continue
        taken.add(target_name)
        plan.append((p, target_name))

    previous = {p.name for p in dest.glob("*.yar")} if dest.exists() else set()
    now = set(t for _, t in plan)

    if dry_run:
        print(f"    [DRY RUN] {len(plan)} files (was {len(previous)})")
        return 0, 0

    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    for src, target_name in plan:
        shutil.copyfile(src, dest / target_name)

    removed = len(previous - now)
    print(f"    {len(plan)} rule files (was {len(previous)}, {removed} removed upstream)")
    return len(plan), removed


# ── hash harvesting ──────────────────────────────────────────────────────

def hashes_from_loki(url: str) -> dict[str, list[str]]:
    """Neo23x0 hash-iocs format: `HASH;COMMENT` per line."""
    print(f"  fetching {url} ...")
    out: dict[str, list[str]] = {"md5": [], "sha1": [], "sha256": []}
    try:
        content = http_get(url).decode("utf-8", errors="replace")
    except Exception as e:
        print(f"    Error: {e}", file=sys.stderr)
        return out

    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        value = line.split(";", 1)[0].strip().lower()
        if len(value) == 32:
            out["md5"].append(value)
        elif len(value) == 40:
            out["sha1"].append(value)
        elif len(value) == 64:
            out["sha256"].append(value)

    print(f"    found {len(out['sha256'])} sha256, {len(out['sha1'])} sha1, {len(out['md5'])} md5")
    return out


def hashes_from_text(path: Path) -> dict[str, list[str]]:
    """Extract exact-length hex digests from one text file."""
    out: dict[str, list[str]] = {"md5": [], "sha1": [], "sha256": []}
    try:
        raw = path.read_bytes()
        if b"\x00" in raw[:4096] or len(raw) > 8 * 1024 * 1024:
            return out
        text = raw.decode("utf-8", errors="replace")
    except OSError:
        return out

    for match in HEX_TOKEN.finditer(text):
        token = match.group(0).lower()
        n = len(token)
        if n == 32:
            out["md5"].append(token)
        elif n == 40:
            out["sha1"].append(token)
        elif n == 64:
            out["sha256"].append(token)
    return out


def hashes_from_repo(repo: str, branch: str, cache: Path) -> dict[str, list[str]]:
    """Harvest digests from every text file of a repository tarball."""
    print(f"  harvesting {repo} ...")
    total: dict[str, list[str]] = {"md5": [], "sha1": [], "sha256": []}
    root = fetch_repo(repo, branch, cache)

    files = [
        p for p in sorted(root.rglob("*"))
        if p.is_file()
        and p.suffix.lower() not in SKIP_SUFFIXES
        and ".git" not in p.parts
    ]
    for p in files:
        for algo, values in hashes_from_text(p).items():
            total[algo].extend(values)

    for algo in total:
        total[algo] = sorted(set(total[algo]))
    print(
        f"    {len(files)} text files -> {len(total['sha256'])} sha256, "
        f"{len(total['sha1'])} sha1, {len(total['md5'])} md5"
    )
    return total


def _strings_from_text(text: str) -> dict[str, list[str]]:
    """Extract url/domain/ip indicators from one text blob (pre-filtered)."""
    out: dict[str, list[str]] = {"url": [], "domain": [], "ip": []}
    low = text.lower()

    for m in IPV4_TOKEN.finditer(text):
        ip = m.group(1)
        if not _ipv4_reserved(ip) and ip not in IP_DENYLIST:
            out["ip"].append(ip)

    for m in DOMAIN_TOKEN.finditer(low):
        domain = m.group(1)
        if not _domain_blocked(domain):
            out["domain"].append(domain)

    for m in URL_TOKEN.finditer(text):
        url = m.group(0).rstrip(".,;:!?'\"")
        if len(url) > 2046:
            continue
        host = url.split("://", 1)[1].split("/", 1)[0]
        host = host.rsplit("@", 1)[-1].split(":", 1)[0]
        if host in IP_DENYLIST or _domain_blocked(host) or (
            IPV4_TOKEN.fullmatch(host) and _ipv4_reserved(host)
        ):
            continue
        out["url"].append(url)

    return out


def strings_from_repo(repo: str, branch: str, cache: Path) -> dict[str, list[str]]:
    """Harvest string indicators from every text file of a repository."""
    print(f"  harvesting string IOCs from {repo} ...")
    total: dict[str, list[str]] = {"url": [], "domain": [], "ip": []}
    root = fetch_repo(repo, branch, cache)

    files = [
        p for p in sorted(root.rglob("*"))
        if p.is_file()
        and p.suffix.lower() not in SKIP_SUFFIXES
        and ".git" not in p.parts
    ]
    for p in files:
        try:
            raw = p.read_bytes()
            if b"\x00" in raw[:4096] or len(raw) > 8 * 1024 * 1024:
                continue
            text = raw.decode("utf-8", errors="replace")
        except OSError:
            continue
        for kind, values in _strings_from_text(text).items():
            total[kind].extend(values)

    for kind in total:
        total[kind] = sorted(set(total[kind]))
    print(
        f"    {len(files)} text files -> {len(total['domain'])} domains, "
        f"{len(total['url'])} urls, {len(total['ip'])} ips"
    )
    return total


def update_string_iocs(dry_run: bool) -> int:
    """Maintain urls.txt / domains.txt / ips.txt beside the digest lists."""
    print("\n=== Updating String IOCs ===")
    merged: dict[str, set[str]] = {"url": set(), "domain": set(), "ip": set()}

    cache = _cache_dir()
    for name in ("eset-malware-ioc", "strangereal-dailyioc"):
        cfg = HASH_SOURCES[name]
        try:
            fetched = strings_from_repo(cfg["repo"], cfg["branch"], cache)
        except Exception as e:
            print(f"    source {name} failed: {e}", file=sys.stderr)
            continue
        for kind in merged:
            merged[kind].update(fetched[kind])

    total_added = 0
    for kind, fname in (("domain", "domains.txt"), ("url", "urls.txt"), ("ip", "ips.txt")):
        path = HASH_DIR / fname
        values = sorted(merged[kind])
        if dry_run:
            print(f"  [DRY RUN] {kind}: up to {len(values)} candidates for {fname}")
            continue
        added = update_hash_file(path, values)
        print(f"  {kind}: +{added} new ({fname} now {sum(1 for _ in path.open())} lines)")
        total_added += added
    return total_added


def update_hash_file(path: Path, new_hashes: list[str]) -> int:
    """Append unseen hashes. Returns the number added."""
    if not new_hashes:
        return 0

    existing: set[str] = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                existing.add(line.split()[0].lower())

    added = 0
    with path.open("a", encoding="utf-8") as f:
        for value in new_hashes:
            if value not in existing:
                f.write(f"{value}\n")
                added += 1
                existing.add(value)
    return added


# ── orchestration ────────────────────────────────────────────────────────

def _cache_dir() -> Path:
    """Scratch space for source tarballs.

    `ZS_SIG_CACHE` pins a persistent directory (development convenience —
    reuse downloaded tarballs across runs); unset, every run gets a fresh
    temporary directory so cron always fetches current data.
    """
    override = os.environ.get("ZS_SIG_CACHE")
    if override:
        p = Path(override)
        p.mkdir(parents=True, exist_ok=True)
        return p
    return Path(tempfile.mkdtemp(prefix="zs-sig-"))


def update_hashes(dry_run: bool) -> int:
    print("\n=== Updating Hash Signatures ===")
    merged: dict[str, set[str]] = {"md5": set(), "sha1": set(), "sha256": set()}

    cache = _cache_dir()
    for name, cfg in HASH_SOURCES.items():
        if not cfg.get("enabled", True):
            continue
        try:
            if cfg["type"] == "loki":
                fetched = hashes_from_loki(cfg["url"])
            elif cfg["type"] == "github":
                fetched = hashes_from_repo(cfg["repo"], cfg["branch"], cache)
            else:
                continue
        except Exception as e:
            print(f"    source {name} failed: {e}", file=sys.stderr)
            continue
        for algo in merged:
            merged[algo].update(fetched[algo])

    total_added = 0
    for algo in ("md5", "sha1", "sha256"):
        path = HASH_DIR / f"{algo}.txt"
        values = sorted(merged[algo])
        if dry_run:
            print(f"  [DRY RUN] {algo}: up to {len(values)} candidates for {path.name}")
            continue
        added = update_hash_file(path, values)
        print(f"  {algo}: +{added} new (file now {sum(1 for _ in path.open())} lines)")
        total_added += added
    return total_added


def update_yara_rules(dry_run: bool) -> int:
    print("\n=== Updating YARA Rules ===")
    total = 0
    cache = _cache_dir()
    for name, cfg in YARA_SOURCES.items():
        try:
            written, _removed = mirror_yara_source(name, cfg, cache, dry_run)
            total += written
        except Exception as e:
            print(f"    source {name} failed: {e}", file=sys.stderr)
    return total


def count_inventory() -> dict:
    """Exact counts of everything the README anchor block reports."""
    yara_files = sum(1 for p in (REPO_ROOT / "yara").rglob("*.yar") if p.is_file())
    counts = {"yara_files": yara_files}
    for algo in ("sha256", "sha1", "md5"):
        path = HASH_DIR / f"{algo}.txt"
        counts[algo] = sum(
            1 for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        ) if path.exists() else 0
    for kind in ("domains", "ips", "urls"):
        path = HASH_DIR / f"{kind}.txt"
        counts[kind] = sum(
            1 for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")
        ) if path.exists() else 0
    return counts


def _counts_line(c: dict) -> str:
    hashes = c["sha256"] + c["sha1"] + c["md5"]
    strings = c["domains"] + c["ips"] + c["urls"]
    return (
        f"> **{c['yara_files']:,}** YARA files · **{hashes:,}** hash IOCs "
        f"(sha256 {c['sha256']:,} · sha1 {c['sha1']:,} · md5 {c['md5']:,}) · "
        f"**{strings:,}** string IOCs ({c['domains']:,} domains · "
        f"{c['ips']:,} IPs · {c['urls']:,} URLs)"
    )


def refresh_readme_counts() -> bool:
    """Rewrite the README counts anchor block from the live tree.

    Keeps README.md from drifting as cron updates grow the files. Returns
    True when the block changed.
    """
    readme = REPO_ROOT / "README.md"
    text = readme.read_text(encoding="utf-8")
    begin, end = "<!-- sig-counts:begin -->", "<!-- sig-counts:end -->"
    if begin not in text or end not in text:
        print("  README counts anchor block missing; skipped", file=sys.stderr)
        return False

    head, rest = text.split(begin, 1)
    _, tail = rest.split(end, 1)
    block = begin + "\n" + _counts_line(count_inventory()) + "\n" + end
    new_text = head + block + tail
    if new_text != text:
        readme.write_text(new_text, encoding="utf-8")
        print("  README counts refreshed")
        return True
    return False


def git_commit_and_push(dry_run: bool) -> bool:
    import subprocess

    print("\n=== Committing Changes ===")
    status = subprocess.run(
        ["git", "status", "--porcelain"], capture_output=True, text=True, cwd=REPO_ROOT
    )
    if not status.stdout.strip():
        print("  No changes to commit")
        return False

    if dry_run:
        print("  [DRY RUN] Would commit and push changes")
        return True

    try:
        subprocess.run(["git", "add", "-A"], cwd=REPO_ROOT, check=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        subprocess.run(
            ["git", "commit", "-m", f"chore: update signatures ({timestamp})"],
            cwd=REPO_ROOT,
            check=True,
        )
        subprocess.run(["git", "push"], cwd=REPO_ROOT, check=True)
        print("  Changes committed and pushed")
        return True
    except subprocess.CalledProcessError as e:
        print(f"  Error: {e}", file=sys.stderr)
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Update signatures from public sources")
    parser.add_argument("--hashes-only", action="store_true")
    parser.add_argument("--yara-only", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-git", action="store_true", help="Skip git commit and push")
    args = parser.parse_args()

    print(f"ZephyrScan Signatures Update - {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    print("=" * 60)

    total_changes = 0
    if not args.yara_only:
        total_changes += update_hashes(args.dry_run)
        total_changes += update_string_iocs(args.dry_run)
    if not args.hashes_only:
        total_changes += update_yara_rules(args.dry_run)

    if not args.dry_run:
        refresh_readme_counts()

    if total_changes > 0 and not args.no_git:
        git_commit_and_push(args.dry_run)

    print(f"\nTotal changes: {total_changes}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
