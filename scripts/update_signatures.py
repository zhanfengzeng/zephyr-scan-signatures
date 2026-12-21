#!/usr/bin/env python3
"""Update signatures from multiple sources.

This script is designed to be called by cron for automated signature updates.
It fetches malware hashes from multiple sources and updates the signature files.

Usage:
    # Update all signatures
    python scripts/update_signatures.py

    # Update only hashes
    python scripts/update_signatures.py --hashes-only

    # Update only YARA rules
    python scripts/update_signatures.py --yara-only

    # Dry run (show what would be updated)
    python scripts/update_signatures.py --dry-run

    # Cron example (every 6 hours):
    # 0 */6 * * * cd /opt/zephyr-scan-signatures && python3 scripts/update_signatures.py
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.request
from datetime import datetime
from pathlib import Path

# Hash sources configuration
HASH_SOURCES = {
    "neo23x0_hash_iocs": {
        "url": "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt",
        "type": "file",
        "format": "loki",
        "enabled": True,
    },
    "malwarebazaar": {
        "url": "https://bazaar.abuse.ch/api/v1/",
        "type": "api",
        "enabled": False,  # Requires API key (since Oct 2026)
    },
}

# YARA rule sources
YARA_SOURCES = {
    "signature-base": {
        "url": "https://github.com/Neo23x0/signature-base",
        "type": "git",
        "enabled": True,
    },
    "yara-rules": {
        "url": "https://github.com/Yara-Rules/rules",
        "type": "git",
        "enabled": True,
    },
}

# Output paths
REPO_ROOT = Path(__file__).parent.parent
HASH_DIR = REPO_ROOT / "hashes"
YARA_DIR = REPO_ROOT / "yara"


def fetch_malwarebazaar_hashes(days: int = 7) -> dict[str, list[str]]:
    """Fetch recent malware hashes from MalwareBazaar."""
    print(f"  Fetching from MalwareBazaar (last {days} days)...")

    hashes: dict[str, list[str]] = {"sha256": [], "sha1": [], "md5": []}

    try:
        query = f"get_recent&selector={days}d"
        req = urllib.request.Request(
            "https://bazaar.abuse.ch/api/v1/",
            data=f"query={query}".encode(),
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        with urllib.request.urlopen(req, timeout=30) as response:
            data = json.loads(response.read().decode())
    except Exception as e:
        print(f"    Error: {e}", file=sys.stderr)
        return hashes

    if data.get("query_status") != "ok":
        print(f"    API status: {data.get('query_status')}", file=sys.stderr)
        return hashes

    for sample in data.get("data", []):
        if sha256 := sample.get("sha256_hash"):
            hashes["sha256"].append(sha256)
        if sha1 := sample.get("sha1_hash"):
            hashes["sha1"].append(sha1)
        if md5 := sample.get("md5_hash"):
            hashes["md5"].append(md5)

    print(f"    Found: {len(hashes['sha256'])} SHA256, {len(hashes['sha1'])} SHA1, {len(hashes['md5'])} MD5")
    return hashes


def fetch_loki_hashes(url: str) -> dict[str, list[str]]:
    """Fetch hashes from Loki format file (Neo23x0 hash-iocs.txt).

    Loki format: HASH;COMMENT
    Supports MD5 (32), SHA1 (40), SHA256 (64).
    """
    print(f"  Fetching from {url}...")

    hashes: dict[str, list[str]] = {"sha256": [], "sha1": [], "md5": []}

    try:
        req = urllib.request.Request(url)
        with urllib.request.urlopen(req, timeout=30) as response:
            content = response.read().decode("utf-8")
    except Exception as e:
        print(f"    Error: {e}", file=sys.stderr)
        return hashes

    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        # Parse Loki format: HASH;COMMENT
        parts = line.split(";", 1)
        if not parts:
            continue

        hash_value = parts[0].strip().lower()

        # Categorize by hash length
        if len(hash_value) == 32:
            hashes["md5"].append(hash_value)
        elif len(hash_value) == 40:
            hashes["sha1"].append(hash_value)
        elif len(hash_value) == 64:
            hashes["sha256"].append(hash_value)

    print(f"    Found: {len(hashes['sha256'])} SHA256, {len(hashes['sha1'])} SHA1, {len(hashes['md5'])} MD5")
    return hashes


def update_hash_file(path: Path, new_hashes: list[str]) -> int:
    """Update hash file with new hashes. Returns count of added hashes."""
    if not new_hashes:
        return 0

    # Read existing hashes
    existing: set[str] = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                existing.add(line.split()[0])

    # Add new hashes
    added = 0
    with path.open("a", encoding="utf-8") as f:
        for hash_value in new_hashes:
            if hash_value not in existing:
                f.write(f"{hash_value}\n")
                added += 1
                existing.add(hash_value)

    return added


def update_hashes(days: int = 7, dry_run: bool = False) -> int:
    """Update hash files from all sources."""
    print("\n=== Updating Hash Signatures ===")

    all_hashes: dict[str, list[str]] = {"sha256": [], "sha1": [], "md5": []}

    # Fetch from enabled sources
    for name, config in HASH_SOURCES.items():
        if not config["enabled"]:
            continue

        if config["type"] == "file" and config.get("format") == "loki":
            hashes = fetch_loki_hashes(config["url"])
            for hash_type in all_hashes:
                all_hashes[hash_type].extend(hashes[hash_type])
        elif config["type"] == "api":
            # Placeholder for API sources
            pass
            all_hashes[hash_type].extend(hashes[hash_type])

    # Deduplicate
    for hash_type in all_hashes:
        all_hashes[hash_type] = list(set(all_hashes[hash_type]))

    total_added = 0
    for hash_type, hash_list in all_hashes.items():
        if not hash_list:
            continue

        hash_file = HASH_DIR / f"{hash_type}.txt"
        if dry_run:
            print(f"  [DRY RUN] Would add {len(hash_list)} hashes to {hash_file}")
        else:
            added = update_hash_file(hash_file, hash_list)
            print(f"  {hash_type}: {added} new hashes added to {hash_file.name}")
            total_added += added

    return total_added


def update_yara_rules(dry_run: bool = False) -> int:
    """Update YARA rules from Git sources."""
    print("\n=== Updating YARA Rules ===")

    import subprocess
    import tempfile
    import shutil

    total_imported = 0

    for name, config in YARA_SOURCES.items():
        if not config["enabled"]:
            continue

        print(f"  Importing from {name}...")
        url = config["url"]
        dest = YARA_DIR / "imported" / name

        if dry_run:
            print(f"    [DRY RUN] Would import from {url} to {dest}")
            continue

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            try:
                result = subprocess.run(
                    ["git", "clone", "--depth", "1", url, str(tmp / "repo")],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                if result.returncode != 0:
                    print(f"    Error: git clone failed\n{result.stderr}", file=sys.stderr)
                    continue
            except Exception as e:
                print(f"    Error: {e}", file=sys.stderr)
                continue

            repo_dir = tmp / "repo"
            dest.mkdir(parents=True, exist_ok=True)

            count = 0
            for yar_file in sorted(repo_dir.rglob("*.yar")):
                # Flatten to destination
                target = dest / yar_file.name
                if target.exists():
                    parent_name = yar_file.parent.name
                    target = dest / f"{parent_name}_{yar_file.name}"
                shutil.copy2(yar_file, target)
                count += 1

            print(f"    Imported {count} rule files")
            total_imported += count

    return total_imported


def git_commit_and_push(dry_run: bool = False) -> bool:
    """Commit and push changes to Git."""
    import subprocess

    print("\n=== Committing Changes ===")

    # Check if there are changes
    result = subprocess.run(
        ["git", "status", "--porcelain"],
        capture_output=True,
        text=True,
        cwd=REPO_ROOT,
    )

    if not result.stdout.strip():
        print("  No changes to commit")
        return False

    if dry_run:
        print("  [DRY RUN] Would commit and push changes")
        return True

    try:
        # Add all changes
        subprocess.run(
            ["git", "add", "-A"],
            cwd=REPO_ROOT,
            check=True,
        )

        # Commit
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        subprocess.run(
            ["git", "commit", "-m", f"chore: update signatures ({timestamp})"],
            cwd=REPO_ROOT,
            check=True,
        )

        # Push
        subprocess.run(
            ["git", "push"],
            cwd=REPO_ROOT,
            check=True,
        )

        print("  Changes committed and pushed")
        return True

    except subprocess.CalledProcessError as e:
        print(f"  Error: {e}", file=sys.stderr)
        return False


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Update signatures from multiple sources"
    )
    parser.add_argument(
        "--hashes-only",
        action="store_true",
        help="Only update hash signatures",
    )
    parser.add_argument(
        "--yara-only",
        action="store_true",
        help="Only update YARA rules",
    )
    parser.add_argument(
        "--days",
        type=int,
        default=7,
        help="Fetch hashes from last N days (default: 7)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Show what would be updated without making changes",
    )
    parser.add_argument(
        "--no-git",
        action="store_true",
        help="Skip git commit and push",
    )
    args = parser.parse_args()

    print(f"ZephyrScan Signatures Update - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 50)

    total_changes = 0

    if not args.yara_only:
        total_changes += update_hashes(args.days, args.dry_run)

    if not args.hashes_only:
        total_changes += update_yara_rules(args.dry_run)

    if total_changes > 0 and not args.no_git:
        git_commit_and_push(args.dry_run)

    print(f"\nTotal changes: {total_changes}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
