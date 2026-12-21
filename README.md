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
| 🧬 YARA rules | 760+ | ZephyrScan + Neo23x0 |
| #️⃣ SHA256 | 1,177 | Neo23x0 |
| #️⃣ SHA1 | 913 | Neo23x0 |
| #️⃣ MD5 | 986 | Neo23x0 |

Imported rules cover: 🎯 APT groups (317), 🧬 generic malware (170), 🕵️ crimeware (92), 🦠 malware families (50), 💥 exploits (57), 🕸️ web shells (9), and more.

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
│   ├── documents/    # XML / HL7 / JSON rules
│   ├── binary/       # PE / ELF rules
│   └── imported/     # Community rules (Neo23x0)
├── hashes/           # MD5 / SHA1 / SHA256
└── scripts/          # Update + validation tooling
```

## 🔄 Updating

```mermaid
flowchart LR
    A["🌐 Community Sources<br/>Neo23x0 · Yara-Rules · MalwareBazaar"] --> B["🔄 update_signatures.py<br/>hashes + YARA"]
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

Update options: `--hashes-only`, `--yara-only`, `--days 30`, `--dry-run`.

### ⏰ Update cadence

| Cadence | Command |
|---|---|
| Every 6 hours | `0 */6 * * * cd /opt/zephyr-scan-signatures && python3 scripts/update_signatures.py` |
| Hashes every 12h | `0 */12 * * * ... update_signatures.py --hashes-only` |
| YARA daily at 2 AM | `0 2 * * * ... update_signatures.py --yara-only` |

ZephyrScan hot-reloads changed rule files every 60 seconds by default (`rules_hot_reload = true`).

See the [deployment guide](https://github.com/zhanfengzeng/zephyr-scan/blob/main/docs/deployment.md) for full setup.

## ➕ Adding Rules

1. Add `.yar` files under `yara/documents/` or `yara/binary/`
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

| Source | Note |
|---|---|
| [Neo23x0/signature-base](https://github.com/Neo23x0/signature-base) | ✅ Active |
| [MalwareBazaar](https://bazaar.abuse.ch) | 🔑 Requires API key |
| [VirusTotal](https://www.virustotal.com) | 🔑 Requires API key |

## 📄 License

[Apache 2.0](LICENSE)
