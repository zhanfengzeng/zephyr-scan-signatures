# YARA Rules

YARA rules for ZephyrScan content security scanning engine.

## Directory Structure

```
yara/
├── documents/       # XML/HL7/JSON document rules (curated, strict)
├── binary/          # PE/ELF binary rules (curated, strict)
├── office/          # Office exploit carriers (curated, strict)
├── pdf/             # PDF threat rules (curated, strict)
└── imported/        # Community mirrors (opt-in, observe mode)
    ├── signature-base/
    ├── yara-rules/
    ├── strangereal-dailyioc/
    ├── mandiant-redteam/
    └── yara-forge/
```

## Rule Format

All rules must follow the [ZephyrScan rule format](../../CONTRIBUTING.md#1-yara-rules):

```yara
rule rule_name {
    meta:
        description = "..."
        severity = "critical"  // critical | warn | info
        category = "..."
    strings:
        $pattern = "..."
    condition:
        any of ($pattern)
}
```

## Loading Rules

Rules are loaded by ZephyrScan's yara-x backend:

```bash
# Import into engine
python scripts/import_rules.py https://github.com/zhanfengzeng/zephyr-scan-signatures

# Hot-reload
curl -X POST http://localhost:8080/api/v1/rules/reload
```

## Future Directories

Create these directories when adding rules:

| Directory | Content |
|---|---|
| `archive/` | Archive rules (ZIP, RAR) |
