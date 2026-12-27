<div align="center">

# 📚 ZephyrScan Signatures

### Detection signatures for [ZephyrScan](https://github.com/zhanfengzeng/zephyr-scan)

YARA rules and hash signatures for the ZephyrScan scanning engine.

[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

[📦 Contents](#-contents) · [🚀 Quick Start](#-quick-start) · [🔄 Updating](#-updating) · [➕ Adding Rules](#-adding-rules)

</div>

---

## 📦 Contents

| Type | Count | Source |
|---|---|---|
| 🧬 YARA files | 1,521 (~16,300 compiled rules) | ZephyrScan curated + 3 community mirrors |
| #️⃣ SHA256 | 113,196 | Neo23x0 · Unit42 · ESET |
| #️⃣ SHA1 | 10,000 | Neo23x0 · Unit42 · ESET |
| #️⃣ MD5 | 9,292 | Neo23x0 · Unit42 · ESET |

Curated sets (`documents/`, `binary/`, `office/`, `pdf/`): XML/HL7/JSON
threats, PE/ELF packers and droppers, Office exploit carriers
(CVE-2017-0199 OLE2Link, CVE-2017-11882 Equation Editor, DDE injection),
PDF JavaScript/auto-exec/embedded-EXE combos.

Imported mirrors cover 🎯 APT groups, 🧬 generic malware, 🕵️ crimeware,
🦠 malware families, 💥 exploits, 🕸️ web shells and more.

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
│       ├── signature-base/      # Neo23x0/signature-base
│       ├── yara-rules/          # Yara-Rules/rules
│       └── strangereal-dailyioc/  # StrangerealIntel/DailyIOC
├── hashes/            # md5.txt / sha1.txt / sha256.txt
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
  on their own. ~13% of community files do not compile under yara-x
  (androguard module, custom identifiers, legacy regexes) and are
  skipped automatically.
- Catch-all noise rules that fire on virtually any payload (e.g.
  `domain.yar`, `base64.yar` matching every base64-bearing document) are
  **excluded from the mirror** via `exclude_files` in
  `scripts/update_signatures.py` — they turn the observe tier into
  permanent noise.

### Enabling the imported library

Measured with the full 16k-rule library (2026-12-27, corpus gate,
300 malicious / 900 benign):

| Posture | Detection | Benign false flags |
|---|---|---|
| imported OFF (default, 1000 ms) | 89.0% | 0 / 900 |
| imported ON, 1000 ms budget | 92.7%¹ | 38 / 900 — all `rules.scan_timeout` |
| imported ON, **1500 ms** (recommended) | **92.7%** | **0 / 900 — gate PASS** |
| imported ON, 2500 ms budget | 93.5%² | 0 / 900 |

¹ with timeout-blocked payloads counted as detections.
² 39 multi-view payloads exceeded the 30 s request deadline and dropped
out of the denominator — the rule budget is charged **per decoded view**,
so large budgets multiply on deeply obfuscated samples.

16k rules need a bigger per-scan budget than the ~750-rule default, but
not an unbounded one. Recommended pairing when enabling
`scan.rules_imported_enabled`:

```toml
[scan]
rules_imported_enabled = true
rules_scan_timeout_ms  = 1500   # scale with library size; measured sweet spot
```

Timeouts fail closed — an undersized budget surfaces as blocked benign
traffic (`rules.scan_timeout` findings), not as weakened detection.

## 🔄 Updating

```mermaid
flowchart LR
    A["🌐 Community Sources<br/>Neo23x0 · Yara-Rules · DailyIOC<br/>Unit42 · ESET"] --> B["🔄 update_signatures.py<br/>tarball mirror + hash harvest"]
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

### Hash IOCs

| Source | Content | License |
|---|---|---|
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) `iocs/hash-iocs.txt` | curated hash IOCs | DRL 1.1 |
| [pan-unit42/iocs](https://github.com/pan-unit42/iocs) | campaign sha256/sha1/md5 | upstream repo |
| [eset/malware-ioc](https://github.com/eset/malware-ioc) | `samples.{md5,sha1,sha256}` per family | BSD-2-Clause |
| [MalwareBazaar](https://bazaar.abuse.ch) | 🔑 requires Auth-Key since 2026 — not wired | — |

## 📄 License

[Apache 2.0](LICENSE) for ZephyrScan-authored content (curated rules,
scripts, documentation). Mirrored files under `yara/imported/` and
harvested hashes remain under their upstream licenses listed above.
