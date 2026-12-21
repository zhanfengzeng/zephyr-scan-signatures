# Hash Signatures

Hash-based signatures for known malicious files. These provide fast, exact-match detection.

## Directory Structure

```
hashes/
├── md5/        # MD5 hash lists
├── sha1/       # SHA1 hash lists
└── sha256/     # SHA256 hash lists
```

## File Format

One hash per line, with optional comment:

```text
# Comments start with #
# Format: <hash>  # <optional description>
d41d8cd98f00b204e9800998ecf8427e  # empty file
e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  # empty file
```

## Hash Sources

Recommended sources for malware hashes:

| Source | URL | License |
|---|---|---|
| MalwareBazaar | https://bazaar.abuse.ch | CC0 |
| VirusTotal | https://www.virustotal.com | API required |
| AlienVault OTX | https://otx.alienvault.com | CC0 |
| AbuseIPDB | https://www.abuseipdb.com | CC0 |

## Merging Hashes

Use the merge script to combine hash sources:

```bash
python scripts/merge_hashes.py --sources hashes/sha256/ --output hashes/sha256/malicious.txt
```
