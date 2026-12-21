# Threat Intelligence

Indicators of Compromise (IOCs) and threat actor profiles for contextual detection.

## Directory Structure

```
threat-intel/
├── iocs/             # Indicators of compromise
│   ├── ips.txt       # Malicious IP addresses
│   ├── domains.txt   # Malicious domains
│   └── urls.txt      # Malicious URLs
└── threat-actors/    # Threat actor profiles
    └── profiles.json # Actor profiles (JSON)
```

## IOC File Format

One indicator per line, with optional comment:

```text
# Comments start with #
# Format: <indicator>  # <optional description>
192.168.1.100    # C2 server
malicious-domain.com  # phishing domain
```

## IOC Types

| Type | Description | Example |
|---|---|---|
| IP | Malicious IP addresses | `192.168.1.100` |
| Domain | Malicious domains | `malicious.com` |
| URL | Malicious URLs | `http://malicious.com/payload` |
| Hash | File hashes | `d41d8cd98f00b204e9800998ecf8427e` |

## Sources

| Source | URL | License |
|---|---|---|
| AlienVault OTX | https://otx.alienvault.com | CC0 |
| AbuseIPDB | https://www.abuseipdb.com | CC0 |
| MalwareBazaar | https://bazaar.abuse.ch | CC0 |
| PhishTank | https://www.phishtank.com | CC0 |
