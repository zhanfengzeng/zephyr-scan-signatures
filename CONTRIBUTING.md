# Contributing to ZephyrScan Signatures

Thank you for contributing! This repository contains signature files for the ZephyrScan content security scanning engine.

## How to Contribute

### 1. YARA Rules

Place rules in the appropriate directory:

| Directory | Content |
|---|---|
| `yara/documents/` | XML/HL7/JSON document rules |
| `yara/binary/` | PE/ELF executable rules |
| `yara/office/` | Office document rules (VBA, RTF, OLE) |
| `yara/pdf/` | PDF threat rules |

**Future directories** (create when needed):
- `yara/archive/` — Archive rules (ZIP, RAR)

**Note** — `yara/imported/` holds automated mirrors of community rule
sets; do not hand-edit files there (the next `update_signatures.py` run
overwrites them). New upstream rules arrive via that script; curated
ZephyrScan rules go in the directories above. |

**Rule format requirements:**

```yara
rule rule_name_here {
    meta:
        description = "Human-readable description"
        severity = "critical"  // critical | warn | info
        category = "trojan"    // trojan | packer | ransomware | exploit | etc.
        author = "Your Name"
        date = "2026-01-01"
        reference = "https://example.com/reference"
    strings:
        $pattern1 = "suspicious string"
    condition:
        any of ($pattern1)
}
```

**Severity levels:**

| Level | Meaning |
|---|---|
| `critical` | Confirmed malware, always blocks |
| `warn` | Suspicious, may indicate threat |
| `info` | Informational, no action required |

### 2. Hash Signatures

Place hash files in `hashes/{md5,sha1,sha256}/`:

```text
# Format: one hash per line
# Optional: comment after hash
d41d8cd98f00b204e9800998ecf8427e  # empty file
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  # empty file
```

### 3. Feature Signatures

Place feature files in `features/{pe_strings,network,behavioral}/`:

```text
# Format: one pattern per line
# Optional: comment after pattern
VirtualAlloc
WriteProcessMemory
CreateRemoteThread
```

### 4. Threat Intelligence

Place IOC files in `threat-intel/iocs/`:

```text
# Format: one indicator per line
# Optional: comment after indicator
192.168.1.100    # C2 server
malicious-domain.com
```

## Validation

Before submitting, validate your rules:

```bash
# Validate YARA rules
python scripts/validate.py --dir yara/

# Validate hash files
python scripts/validate.py --hashes hashes/
```

## Pull Request Process

1. Fork the repository
2. Create a feature branch: `git checkout -b feature/my-rules`
3. Add your signatures
4. Run validation: `python scripts/validate.py`
5. Commit with conventional format: `feat(yara): add trojan detection rules`
6. Push and create a pull request

## License

By contributing, you agree that your contributions will be licensed under the Apache 2.0 License.
