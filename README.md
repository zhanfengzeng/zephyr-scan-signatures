# ZephyrScan Signatures

Signature database for [ZephyrScan](https://github.com/zhanfengzeng/zephyr-scan) content security scanning engine.

## Repository Structure

```
zephyr-scan-signatures/
├── yara/                    # YARA rules (primary detection layer)
│   ├── documents/           # Structured document rules (XML/HL7/JSON)
│   ├── binary/              # Binary detection rules
│   │   ├── pe/              # PE executable rules (packers, trojans, ransomware)
│   │   ├── elf/             # ELF executable rules (Linux malware, rootkits)
│   │   └── macho/           # Mach-O rules (macOS malware)
│   ├── office/              # Office document rules (VBA macros, RTF, OLE)
│   ├── pdf/                 # PDF threat rules
│   └── archive/             # Archive rules (ZIP, RAR)
├── hashes/                  # Hash signatures (known malicious files)
│   ├── md5/                 # MD5 hash lists
│   ├── sha1/                # SHA1 hash lists
│   └── sha256/              # SHA256 hash lists
├── features/                # Feature/pattern signatures
│   ├── pe_strings/          # PE feature strings
│   ├── network/             # Network indicators
│   └── behavioral/          # Behavioral patterns
├── threat-intel/            # Threat intelligence
│   ├── iocs/                # Indicators of compromise
│   └── threat-actors/       # Threat actor profiles
├── schemas/                 # Signature format specifications
└── scripts/                 # Validation and utility scripts
```

## Signature Layers

| Layer | Type | Description | Detection Method |
|---|---|---|---|
| L1 | YARA rules | Pattern matching, structural detection | Real-time scanning |
| L2 | Hash database | Known malicious file exact match | Fast lookup |
| L3 | Feature signatures | Behavioral/string patterns | Heuristic enhancement |
| L4 | Threat intelligence | IOCs/compromise indicators | Contextual correlation |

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

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for rule authoring guidelines.

## License

Apache 2.0 — see [LICENSE](LICENSE).
