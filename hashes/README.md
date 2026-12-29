# Hash Signatures

Hash-based signatures for known malicious files. These provide fast, exact-match detection.

## Directory Structure

```
hashes/
├── md5.txt       # MD5 hashes (32 chars)
├── sha1.txt      # SHA1 hashes (40 chars)
├── sha256.txt    # SHA256 hashes (64 chars)
├── domains.txt   # String IOCs — C2/malware domains (V4 layer)
├── urls.txt      # String IOCs — payload/C2 URLs
└── ips.txt       # String IOCs — malicious hosts
```

String IOC files are harvested by the same updater with a
false-positive filter (reserved ranges, public resolvers, vendor and
research-publication domains, file names, reserved TLDs are rejected
at harvest time — see the main README's "String IOCs (V4)" section).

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


## Added 2026-12-28

The corpus grew from 173,431 to 220,217 digests. Sources added, each parsed with
an explicit parser for its documented format:

| Source | Terms | Contribution |
|---|---|---|
| [romainmarcoux/malicious-hash](https://github.com/romainmarcoux/malicious-hash) | MIT (Copyright (c) 2025 Romain MARCOUX) | MD5, SHA-1, SHA-256 |
| [Botvrij.eu](https://www.botvrij.eu/) | Free for private and commercial use, no resale | MD5 |
| [CERT-FR (ANSSI)](https://misp.cert.ssi.gouv.fr/) | French national CERT public MISP feed | MD5 |
| [TweetFeed](https://github.com/0xDanielLopez/TweetFeed) | Public threat-intel feed | MD5, SHA-256 |
| [APTnotes](https://github.com/aptnotes/data) | Public APT campaign report dataset | SHA-1 |
| [ACIDRIPP](https://cybersecurity.acidripp.com/en/threat-feed/) | CC BY 4.0 | SHA-256 |
| [threatview.io](https://threatview.io/) | Publicly published blocklist | MD5, SHA-1 |

`romainmarcoux/malicious-hash` is MIT licensed and aggregates abuse.ch
MalwareBazaar and URLhaus plus AlienVault OTX. It has been maintained since
2023, is rebuilt hourly, and is published for direct consumption by **Fortinet
FortiGate** firewalls as an external malware-hash threat feed. Its maintainer
orders digests by the number of corroborating sources, so this repository takes
the front of each file first — the best-corroborated material.

**Nothing in these files is generated or synthesised.**

## False-positive filtering

Every digest, existing and new, is checked against two exclusion sets before it
ships. Both were found by measurement rather than assumed:

- **Degenerate digests** — the digest of trivial content (empty string, single
  bytes, the numbers 0–100000, common words, whitespace). The gate run on
  2026-12-28 found three in the shipped corpus, including `sha256("")`. All
  three were removed.
- **Legitimate system binaries** — malware distribution routinely bundles genuine
  signed vendor DLLs for side-loading, so their digests reach the feeds. Checked
  against 324,329 files from `C:\Windows` and both `Program Files` trees.

Full findings: [../docs/fp-gate-2026-12-28.md](../docs/fp-gate-2026-12-28.md).

## String IOC false positives

`domains.txt`, `ips.txt` and `urls.txt` are matched by the engine on word
boundaries over the **extracted text** of structured documents (XML, HL7 v2,
JSON) and raise **Critical** findings — so a bad entry here does not produce a
log line, it blocks delivery. Two audits shaped the current content:

**2026-12-28.** `domains.txt` shipped 3,707 entries, of which 1,861 could never
match a real host or would have matched benign infrastructure:

| Removed | Count | Example |
|---|---:|---|
| TLD IANA has never delegated | 1,319 | `…​.virus`, `…​.virobj`, `…​.yar` |
| Truncated host, TLD stripped upstream | 313 | `evil.duckdns` for `evil.duckdns.org` |
| File name posing as a domain | 224 | `11889.cmd`, `13435.ocx`, `2018.lnk` |
| CDN / vendor infrastructure | 5 | `e673.dsce9.akamaiedge.net`, `cloudflarecdn.com`, `smtp-mail.outlook.com` |

The truncated hosts are provably dead rather than merely useless: the engine
counts `.` as a word character, so `evil.duckdns` cannot match inside
`evil.duckdns.org` — the boundary check fails. The CDN entries were actively
harmful: a document merely referencing an Akamai edge hostname was blocked as
Malicious. `ips.txt` was audited at the same time and holds no reserved, private
or unparseable addresses, so it was left unchanged.

`domains.txt` is now 1,846 entries, every one of which ends in a TLD IANA has
delegated, with zero duplicates.

Reproduce both checks with `python3 scripts/test_filters.py`.
