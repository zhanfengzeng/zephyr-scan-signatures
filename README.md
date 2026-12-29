<div align="center">

# 📚 ZephyrScan Signatures

### Detection signatures for [ZephyrScan](https://github.com/zhanfengzeng/zephyr-scan)

YARA rules and hash signatures for the ZephyrScan scanning engine.

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

[📦 Contents](#-contents) · [🚀 Quick Start](#-quick-start) · [🔄 Updating](#-updating) · [➕ Adding Rules](#-adding-rules)

</div>

---

## 📦 Contents

<!-- sig-counts:begin -->
> **3,262** YARA files · **220,217** hash IOCs (sha256 138,151 · sha1 34,629 · md5 47,437) · **2,796** string IOCs (1,846 domains · 728 IPs · 222 URLs)
<!-- sig-counts:end -->

(Exact counts above are refreshed automatically by `update_signatures.py`
after every run; the compiled-rule figure is engine-measured and updated
manually after engine verification runs.)

| Type | Scale | Source |
|---|---|---|
| 🧬 YARA rules | ~3,260 files | ZephyrScan curated + 11 community mirrors |
| #️⃣ Hash IOCs | ~173,000 | Neo23x0 · Unit42 · ESET · DailyIOC · Mandiant · Sophos · Ukraine-Cyber-Ops |
| 🧭 String IOCs | ~4,600 | ESET · DailyIOC (V4 layer) |

Curated sets (`documents/`, `binary/`, `office/`, `pdf/`): XML/HL7/JSON
threats, PE/ELF packers and droppers, Office exploit carriers
(CVE-2017-0199 OLE2Link, CVE-2017-11882 Equation Editor, DDE injection),
PDF JavaScript/auto-exec/embedded-EXE combos.

Imported mirrors cover 🎯 APT groups, 🧬 generic malware, 🕵️ crimeware,
🦠 malware families, 💥 exploits, 🕸️ web shells, 🔧 red-team tooling and
a 11.9k-rule machine-generated family corpus (YARA Forge).

## 🚀 Quick Start

```bash
git clone https://github.com/zhanfengzeng/zephyr-scan-signatures.git
```

```toml
# conf/zephyrscan.toml
[scan]
rules_dir = "./zephyr-scan-signatures/yara"
```

Rules load automatically at startup.

## 🗂️ Structure

```
zephyr-scan-signatures/
├── yara/
│   ├── documents/           # XML / HL7 / JSON rules (curated, strict)
│   ├── binary/              # PE / ELF rules (curated, strict)
│   ├── office/              # Office exploit carriers (curated, strict)
│   ├── pdf/                 # PDF threats (curated, strict)
│   └── imported/            # Community mirrors (fault-tolerant)
│       ├── signature-base/        # Neo23x0/signature-base
│       ├── yara-rules/            # Yara-Rules/rules
│       ├── strangereal-dailyioc/  # StrangerealIntel/DailyIOC
│       ├── mandiant-redteam/      # red_team_tool_countermeasures
│       ├── yara-forge/            # YARAHQ/yara-forge (one 19.7 MB rule file)
│       ├── elastic/              # elastic/protections-artifacts
│       ├── reversinglabs/        # reversinglabs/reversinglabs-yara-rules
│       ├── trellix-atr/          # advanced-threat-research/Yara-Rules
│       ├── chronicle-gcti/       # chronicle/GCTI
│       ├── mandiant-sunburst/    # mandiant/sunburst_countermeasures
│       └── gossthedog-hunting/   # GossiTheDog/ThreatHunting
├── hashes/            # md5.txt / sha1.txt / sha256.txt + string IOCs
│                      # (urls.txt / domains.txt / ips.txt — engine V4
│                      #  layer, word-boundary matching over extracted
│                      #  text, critical findings)
└── scripts/           # Update + validation tooling
```

### Trust tiers

The engine loads these two halves differently (V1/D1):

- **Curated** (`documents/`, `binary/`, `office/`, `pdf/`) — compiled
  strictly; one broken file fails the load. Findings drive verdicts at
  full severity.
- **Imported** (`imported/`) — opt-in (`scan.rules_imported_enabled =
  true`), compiled file-by-file (incompatible files are skipped and
  counted), and findings run in **observe mode**: recorded, never block
  on their own. ~21% of community files do not compile under yara-x
  (androguard module, custom identifiers, legacy regexes) and are
  skipped automatically. Loading the full 28k-rule library takes the
  engine ~4 minutes at startup (three compile passes).
- Catch-all noise rules that fire on virtually any payload (e.g.
  `domain.yar`, `base64.yar` matching every base64-bearing document) are
  **excluded from the mirror** via `exclude_files` in
  `scripts/update_signatures.py` — they turn the observe tier into
  permanent noise.

### Enabling the imported library

Measured with the full 28k-rule library (2026-12-27, corpus gate,
300 malicious / 900 benign):

| Posture | Detection | Benign false flags |
|---|---|---|
| imported OFF (default, 1000 ms) | **100.0%** | 0 / 900 |
| mutated corpus (D3 gate) | **100.0%** | 0 / 900 |
| imported ON, **2000 ms** (recommended) | **100.0%** | **0 / 900 — gate PASS** |

All three postures measured after the 2026-12-27 curated-rule
hardening round (below). The 1000 ms budget with imported ON still
times out on large payloads (fail-closed `rules.scan_timeout` blocks,
not rule matches — after curation the community rules match ZERO
benign corpus samples). The budget is charged **per decoded view**:
deeply obfuscated payloads multiply it, so do not over-raise it —
at 2500 ms, 39 multi-view malicious samples exceeded the 30 s request
deadline.

Recommended pairing when enabling `scan.rules_imported_enabled`:

```toml
[scan]
rules_imported_enabled = true
rules_scan_timeout_ms  = 2000   # scale with library size; measured sweet spot
```

Timeouts fail closed — an undersized budget surfaces as blocked benign
traffic (`rules.scan_timeout` findings), not as weakened detection.

## 🔄 Updating

```mermaid
flowchart LR
    A["🌐 Community Sources<br/>Neo23x0 · Yara-Rules · DailyIOC · yara-forge<br/>Elastic · ReversingLabs · Trellix · GCTI · Mandiant · Unit42 · ESET"] --> B["🔄 update_signatures.py<br/>tarball mirror + hash harvest"]
    B --> C["📦 This repository<br/>yara/ · hashes/"]
    C -->|hot-reload| D["⚡ ZephyrScan<br/>scan engine"]

    classDef src fill:#e3f2fd,stroke:#1565c0,color:#0d47a1
    classDef tool fill:#fff8e1,stroke:#f9a825,color:#e65100
    classDef repo fill:#e8f5e9,stroke:#2e7d32,color:#1b5e20
    classDef eng fill:#f3e5f5,stroke:#6a1b9a,color:#4a148c

    class A src
    class B tool
    class C repo
    class D eng
```

```bash
# Manual update (hashes + YARA)
python3 scripts/update_signatures.py

# Scheduled update via cron
./scripts/install.sh --install-dir /opt/zephyr-scan-signatures --cron

# Hot-reload into a running engine (no restart)
curl -X POST http://localhost:8080/api/v1/rules/reload
```

Update options: `--hashes-only`, `--yara-only`, `--dry-run`, `--no-git`.
Sources are fetched as codeload tarballs — works even where plain
`github.com` clones are blocked.

### ⏰ Update cadence

| Cadence | Command |
|---|---|
| Every 6 hours | `0 */6 * * * cd /opt/zephyr-scan-signatures && python3 scripts/update_signatures.py` |
| Hashes every 12h | `0 */12 * * * ... update_signatures.py --hashes-only` |
| YARA daily at 2 AM | `0 2 * * * ... update_signatures.py --yara-only` |

ZephyrScan hot-reloads changed rule files every 60 seconds by default (`rules_hot_reload = true`).

See the [deployment guide](https://github.com/zhanfengzeng/zephyr-scan/blob/main/docs/deployment.md) for full setup.

## ➕ Adding Rules

1. Add `.yar` files under `yara/documents/`, `yara/binary/`, `yara/office/` or `yara/pdf/`
2. Include `meta.severity` and `meta.description` in each rule
3. Validate: `python3 scripts/validate.py --all`
4. Open a pull request

### 📝 Rule format

```yara
rule rule_name_here {
    meta:
        description = "Human-readable description"   // becomes the finding message
        severity = "critical"                       // critical | warn | info
        category = "trojan"                         // trojan | packer | ransomware | exploit | ...
        author = "Your Name"
        date = "2026-01-01"
    strings:
        $a = "suspicious string"
    condition:
        $a
}
```

`severity` drives the verdict: a single `critical` finding blocks the payload regardless of score.

### ✅ Validation

`scripts/validate.py` checks before you submit:

- **YARA files** — syntax, required `meta` fields (`severity`, `description`)
- **Hash files** — one hash per line, correct length for MD5 (32) / SHA1 (40) / SHA256 (64)
- **Feature files** — structural integrity of auxiliary signature data

```bash
python3 scripts/validate.py --all          # everything
python3 scripts/validate.py --dir yara/    # YARA only
python3 scripts/validate.py --hashes hashes/  # hashes only
```

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full contribution guide.

## 🌐 Sources

### YARA rules

| Source | Mirror path | License |
|---|---|---|
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) | `yara/imported/signature-base/` | DRL 1.1 |
| [Yara-Rules/rules](https://github.com/Yara-Rules/rules) | `yara/imported/yara-rules/` | GPLv2 (per-file headers) |
| [StrangerealIntel/DailyIOC](https://github.com/StrangerealIntel/DailyIOC) | `yara/imported/strangereal-dailyioc/` | upstream repo |
| [mandiant/red_team_tool_countermeasures](https://github.com/mandiant/red_team_tool_countermeasures) | `yara/imported/mandiant-redteam/` | Apache 2.0 |
| [YARAHQ/yara-forge](https://github.com/YARAHQ/yara-forge) | `yara/imported/yara-forge/` | **CC BY-NC 4.0** — internal use OK, no commercial redistribution |
| [elastic/protections-artifacts](https://github.com/elastic/protections-artifacts) | `yara/imported/elastic/` | **Elastic License 2.0** — internal use OK, no managed-service offering |
| [reversinglabs/reversinglabs-yara-rules](https://github.com/reversinglabs/reversinglabs-yara-rules) | `yara/imported/reversinglabs/` | MIT |
| [advanced-threat-research/Yara-Rules](https://github.com/advanced-threat-research/Yara-Rules) | `yara/imported/trellix-atr/` | Apache 2.0 |
| [chronicle/GCTI](https://github.com/chronicle/GCTI) | `yara/imported/chronicle-gcti/` | Apache 2.0 |
| [mandiant/sunburst_countermeasures](https://github.com/mandiant/sunburst_countermeasures) | `yara/imported/mandiant-sunburst/` | BSD-2-Clause |
| [GossiTheDog/ThreatHunting](https://github.com/GossiTheDog/ThreatHunting) | `yara/imported/gossthedog-hunting/` | **GPLv3** (rule content mirror — internal use) |

### Hash IOCs

| Source | Content | License |
|---|---|---|
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) `iocs/hash-iocs.txt` | curated hash IOCs | DRL 1.1 |
| [pan-unit42/iocs](https://github.com/pan-unit42/iocs) | campaign sha256/sha1/md5 | upstream repo |
| [eset/malware-ioc](https://github.com/eset/malware-ioc) | `samples.{md5,sha1,sha256}` per family | BSD-2-Clause |
| [StrangerealIntel/DailyIOC](https://github.com/StrangerealIntel/DailyIOC) | daily campaign hashes | upstream repo |
| [mandiant/red_team_tool_countermeasures](https://github.com/mandiant/red_team_tool_countermeasures) | red-team tool hashes | Apache 2.0 |
| [sophoslabs/IoCs](https://github.com/sophoslabs/IoCs) | 137 CSV IOC dumps (sha1-heavy) | public IOC feed, no explicit license |
| [curated-intel/Ukraine-Cyber-Operations](https://github.com/curated-intel/Ukraine-Cyber-Operations) | Ukraine campaign IOCs | community feed, no explicit license |
| [MalwareBazaar](https://bazaar.abuse.ch) | 🔑 requires Auth-Key since 2026 — not wired | — |

### String IOCs (V4)

`urls.txt` / `domains.txt` / `ips.txt` are harvested from ESET and
DailyIOC write-ups with a **false-positive filter at harvest time** —
the engine matches them on word boundaries over extracted text and
raises critical findings, so the updater rejects reserved ranges
(RFC1918/loopback/multicast/TEST-NET/CGNAT), public resolvers
(8.8.8.8, 1.1.1.1, 223.5.5.5 …), CIDR bases, vendor and
threat-research domains mentioned as context (microsoft.com, bleepingcomputer.com,
welivesecurity.com …), CDN and edge infrastructure (akamaiedge.net,
cloudflarecdn.com, outlook.com — a match there blocks delivery for every
site behind that CDN), file names posing as domains (`payload.dll`,
`11889.cmd`, `x.virus`), hosts whose TLD was stripped upstream (`evil.duckdns`
for `evil.duckdns.org`) and reserved TLDs (`.onion`, `.invalid` …) before
anything reaches the engine.

The TLD check is authoritative rather than heuristic: `scripts/data/iana-tlds.txt`
is a vendored snapshot of the IANA root-zone list (1,435 TLDs, 2026-12-28), and
an indicator whose final label IANA has never delegated is rejected, because it
can never name a reachable host.

The engine's own loader applies a matching denylist as a second line of defence,
so a hand-edited `domains.txt` cannot introduce a fleet-wide false positive
either — see `src/pipeline/ioc.rs`.

A 2026-12-28 audit of the shipped `domains.txt` found 1,861 of 3,707 entries
failing these checks and they were removed: 1,319 with a TLD IANA has never
delegated, 313 truncated hosts, 224 file names posing as domains and 5 CDN or
vendor domains. `ips.txt` was clean — no reserved, private or unparseable
entries — and was left unchanged. See `docs/fp-gate-2026-12-28.md`.

## 📄 License

[Apache 2.0](LICENSE) for ZephyrScan-authored content (curated rules,
scripts, documentation). Mirrored files under `yara/imported/` and
harvested hashes remain under their upstream licenses listed above.
