# ZephyrScan Signatures

Signature database for [ZephyrScan](https://github.com/zhanfengzeng/zephyr-scan) content security scanning engine.

## Quick Start

```bash
# 1. Clone the signatures repository
git clone https://github.com/zhanfengzeng/zephyr-scan-signatures.git

# 2. Configure ZephyrScan
# Edit conf/zephyrscan.toml:
[scan]
rules_dir = "./zephyr-scan-signatures/yara"

# 3. Restart ZephyrScan — rules are loaded automatically
```

## Repository Structure

```
zephyr-scan-signatures/
├── yara/                # YARA rules
│   ├── documents/       # XML/HL7/JSON document rules
│   │   ├── xml.yar
│   │   ├── hl7.yar
│   │   └── eicar.yar
│   ├── binary/          # PE/ELF binary rules
│   │   └── malware.yar
│   └── imported/        # Third-party rules (Neo23x0, Yara-Rules)
├── hashes/              # Hash signatures
│   ├── md5.txt
│   ├── sha1.txt
│   └── sha256.txt
└── scripts/             # Utility scripts
    ├── update_signatures.py  # Auto-update script
    ├── install.sh            # Installation script
    ├── cron.example          # Cron configuration example
    └── validate.py           # Validation script
```

## Usage with ZephyrScan

### Deploy signatures

```bash
git clone https://github.com/zhanfengzeng/zephyr-scan-signatures.git /opt/zephyr-scan-signatures
```

### Configure engine

```toml
# conf/zephyrscan.toml
[scan]
rules_dir = "/opt/zephyr-scan-signatures/yara"
```

### Update signatures manually

```bash
cd /opt/zephyr-scan-signatures && python3 scripts/update_signatures.py
```

### Update signatures automatically (cron)

```bash
# Install with cron job
./scripts/install.sh --install-dir /opt/zephyr-scan-signatures --cron

# Or manually add to /etc/cron.d/zephyr-signatures
0 */6 * * * root cd /opt/zephyr-scan-signatures && python3 scripts/update_signatures.py >> /var/log/zephyr-signatures-update.log 2>&1
```

### Trigger hot-reload after update

```bash
curl -X POST http://localhost:8080/api/v1/rules/reload
```

## Current Signatures

| Type | Count | Source |
|---|---|---|
| YARA rules | 760+ | ZephyrScan + Neo23x0 |
| SHA256 hashes | 1,177 | Neo23x0 hash-iocs |
| SHA1 hashes | 913 | Neo23x0 hash-iocs |
| MD5 hashes | 986 | Neo23x0 hash-iocs |

## Scripts

### update_signatures.py

Automated signature update script designed for cron:

```bash
# Update all signatures (hashes + YARA)
python3 scripts/update_signatures.py

# Update only hashes
python3 scripts/update_signatures.py --hashes-only

# Update only YARA rules
python3 scripts/update_signatures.py --yara-only

# Dry run (show what would be updated)
python3 scripts/update_signatures.py --dry-run

# Custom time range
python3 scripts/update_signatures.py --days 30
```

### install.sh

Installation script with cron setup:

```bash
# Install to default directory
./scripts/install.sh

# Install with cron job
./scripts/install.sh --cron

# Custom installation directory
./scripts/install.sh --install-dir /custom/path --cron
```

### validate.py

Validate signature files:

```bash
# Validate all signatures
python3 scripts/validate.py --all

# Validate only YARA rules
python3 scripts/validate.py --dir yara/

# Validate only hashes
python3 scripts/validate.py --hashes hashes/
```

## Adding Rules

See [CONTRIBUTING.md](CONTRIBUTING.md) for rule authoring guidelines.

Quick summary:
1. Place `.yar` files in `yara/{documents,binary}/`
2. Include `meta.severity` and `meta.description`
3. Validate: `python scripts/validate.py --all`
4. Submit pull request

## Hash Sources

Current sources:

| Source | URL | Status |
|---|---|---|
| Neo23x0 hash-iocs | https://github.com/Neo23x0/signature-base | ✅ Active |
| MalwareBazaar | https://bazaar.abuse.ch | ⚠️ Requires API key |
| VirusTotal | https://www.virustotal.com | ⚠️ Requires API key |

## License

Apache 2.0 — see [LICENSE](LICENSE).
