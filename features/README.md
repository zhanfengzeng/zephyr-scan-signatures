# Feature Signatures

Feature-based signatures for behavioral and pattern detection. These enhance heuristic analysis.

## Directory Structure

```
features/
├── pe_strings/       # PE feature strings
├── network/          # Network indicators
└── behavioral/       # Behavioral patterns
```

## File Format

One pattern per line, with optional comment:

```text
# Comments start with #
# Format: <pattern>  # <optional description>
VirtualAlloc
WriteProcessMemory  # process injection API
CreateRemoteThread
```

## Feature Types

| Type | Description | Example |
|---|---|---|
| PE strings | Suspicious strings in PE files | `VirtualAlloc`, `URLDownloadToFile` |
| Network | Network-related indicators | User-agent strings, C2 domains |
| Behavioral | Behavioral patterns | API call sequences, registry keys |
