# ZephyrScan Signatures

Signature database for [ZephyrScan](https://github.com/zhanfengzeng/zephyr-scan) content security scanning engine.

## Quick Start

```bash
# 1. Clone the signatures repository
git clone https://github.com/zhanfengzeng/zephyr-scan-signatures.git

# 2. Configure ZephyrScan
# Edit conf/zephyrscan.toml:
[scan]
signatures_dir = "./zephyr-scan-signatures"

# 3. Restart ZephyrScan — rules are loaded automatically
```

## Repository Structure

```
zephyr-scan-signatures/
├── yara/                # YARA rules
│   ├── documents/       # XML/HL7/JSON document rules
│   │   ├── xml.yar
│   │   └── hl7.yar
│   └── binary/          # PE/ELF binary rules
│       └── malware.yar
├── hashes/              # Hash signatures
│   ├── md5.txt
│   ├── sha1.txt
│   └── sha256.txt
└── scripts/             # Validation utilities
    └── validate.py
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
rules_dir = "rules"                              # Built-in fallback rules
signatures_dir = "/opt/zephyr-scan-signatures"   # Signature repository
```

### Update signatures

```bash
cd /opt/zephyr-scan-signatures && git pull
curl -X POST http://localhost:8080/api/v1/rules/reload
```

### Verify loaded rules

```bash
curl http://localhost:8080/api/v1/status | jq '.rules_loaded'
```

## Current Rules

| Directory | Rules | Description |
|---|---|---|
| `yara/documents/` | 8 | XML/HL7 document threat detection |
| `yara/binary/` | 7 | PE/ELF binary threat detection |

## Adding Rules

See [CONTRIBUTING.md](CONTRIBUTING.md) for rule authoring guidelines.

Quick summary:
1. Place `.yar` files in `yara/{documents,binary}/`
2. Include `meta.severity` and `meta.description`
3. Validate: `python scripts/validate.py --all`
4. Submit pull request

## License

Apache 2.0 — see [LICENSE](LICENSE).
