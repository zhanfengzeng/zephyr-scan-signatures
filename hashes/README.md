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

Recommended sources for malware hashes:

| Source | URL | License |
|---|---|---|
| MalwareBazaar | https://bazaar.abuse.ch | CC0 |
| VirusTotal | https://www.virustotal.com | API required |
| AlienVault OTX | https://otx.alienvault.com | CC0 |
| AbuseIPDB | https://www.abuseipdb.com | CC0 |
