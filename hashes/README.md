# Hash Signatures

Hash-based signatures for known malicious files. These provide fast, exact-match detection.

## Directory Structure

```
hashes/
├── md5.txt       # MD5 hashes (32 chars)
├── sha1.txt      # SHA1 hashes (40 chars)
└── sha256.txt    # SHA256 hashes (64 chars)
```

## File Format

One hash per line, with optional comment:

```text
# Comments start with #
# Format: <hash>  # <optional description>
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  # empty file
```

## Hash Sources

Harvested automatically by `scripts/update_signatures.py`:

| Source | URL | License |
|---|---|---|
| Neo23x0 signature-base | https://github.com/Neo23x0/signature-base | DRL 1.1 |
| pan-unit42 iocs | https://github.com/pan-unit42/iocs | upstream repo |
| eset malware-ioc | https://github.com/eset/malware-ioc | BSD-2-Clause |
| StrangerealIntel DailyIOC | https://github.com/StrangerealIntel/DailyIOC | upstream repo |
| mandiant red_team_tool_countermeasures | https://github.com/mandiant/red_team_tool_countermeasures | Apache 2.0 |

Manual sources (require credentials, not wired):

| Source | URL | Note |
|---|---|---|
| MalwareBazaar | https://bazaar.abuse.ch | Auth-Key required since 2026 |
| VirusTotal | https://www.virustotal.com | API key required |
| AlienVault OTX | https://otx.alienvault.com | API key required |
