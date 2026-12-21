#!/usr/bin/env python3
"""Validate ZephyrScan signature files.

Usage:
    python scripts/validate.py --dir yara/
    python scripts/validate.py --hashes hashes/
    python scripts/validate.py --all
"""

import argparse
import re
import sys
from pathlib import Path


def validate_yara_file(path: Path) -> list[str]:
    """Validate a YARA rule file. Returns list of errors."""
    errors = []
    try:
        content = path.read_text(encoding="utf-8")
    except Exception as e:
        return [f"Cannot read file: {e}"]

    # Check for required fields in each rule
    rule_pattern = re.compile(r"rule\s+(\w+)\s*\{", re.MULTILINE)
    rules = rule_pattern.findall(content)

    if not rules:
        errors.append("No rules found in file")

    # Check for meta.severity
    if "meta:" in content:
        if "severity" not in content:
            errors.append("Missing meta.severity field")
        else:
            severity_pattern = re.compile(r'severity\s*=\s*"(critical|warn|info)"')
            if not severity_pattern.search(content):
                errors.append("Invalid severity value (must be critical/warn/info)")

    # Check for meta.description
    if "meta:" in content and "description" not in content:
        errors.append("Missing meta.description field")

    return errors


def validate_hash_file(path: Path) -> list[str]:
    """Validate a hash signature file. Returns list of errors."""
    errors = []
    try:
        content = path.read_text(encoding="utf-8")
    except Exception as e:
        return [f"Cannot read file: {e}"]

    for line_num, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        # Extract hash (first token)
        parts = line.split()
        if not parts:
            continue

        hash_value = parts[0]

        # Validate hash format
        if len(hash_value) == 32:
            # MD5
            if not re.match(r"^[a-fA-F0-9]{32}$", hash_value):
                errors.append(f"Line {line_num}: Invalid MD5 hash format")
        elif len(hash_value) == 40:
            # SHA1
            if not re.match(r"^[a-fA-F0-9]{40}$", hash_value):
                errors.append(f"Line {line_num}: Invalid SHA1 hash format")
        elif len(hash_value) == 64:
            # SHA256
            if not re.match(r"^[a-fA-F0-9]{64}$", hash_value):
                errors.append(f"Line {line_num}: Invalid SHA256 hash format")
        else:
            errors.append(f"Line {line_num}: Unknown hash length ({len(hash_value)})")

    return errors


def validate_feature_file(path: Path) -> list[str]:
    """Validate a feature signature file. Returns list of errors."""
    errors = []
    try:
        content = path.read_text(encoding="utf-8")
    except Exception as e:
        return [f"Cannot read file: {e}"]

    for line_num, line in enumerate(content.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue

        # Features should be non-empty strings
        if len(line) < 3:
            errors.append(f"Line {line_num}: Feature pattern too short")

    return errors


def validate_directory(base_dir: Path, pattern: str, validator) -> tuple[int, int]:
    """Validate all files matching pattern in directory. Returns (valid, invalid) counts."""
    valid = 0
    invalid = 0

    for path in sorted(base_dir.rglob(pattern)):
        errors = validator(path)
        if errors:
            invalid += 1
            print(f"  FAIL: {path}")
            for error in errors:
                print(f"        {error}")
        else:
            valid += 1
            print(f"  OK:   {path}")

    return valid, invalid


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate ZephyrScan signature files")
    parser.add_argument("--dir", type=Path, help="Validate YARA rules in directory")
    parser.add_argument("--hashes", type=Path, help="Validate hash files in directory")
    parser.add_argument("--features", type=Path, help="Validate feature files in directory")
    parser.add_argument("--all", action="store_true", help="Validate all signature files")
    args = parser.parse_args()

    total_valid = 0
    total_invalid = 0

    if args.all or args.dir:
        yara_dir = args.dir or Path("yara")
        if yara_dir.exists():
            print(f"\nValidating YARA rules in {yara_dir}/")
            valid, invalid = validate_directory(yara_dir, "*.yar", validate_yara_file)
            total_valid += valid
            total_invalid += invalid

    if args.all or args.hashes:
        hash_dir = args.hashes or Path("hashes")
        if hash_dir.exists():
            print(f"\nValidating hash files in {hash_dir}/")
            for subdir in ["md5", "sha1", "sha256"]:
                subdir_path = hash_dir / subdir
                if subdir_path.exists():
                    valid, invalid = validate_directory(
                        subdir_path, "*.txt", validate_hash_file
                    )
                    total_valid += valid
                    total_invalid += invalid

    if args.all or args.features:
        feature_dir = args.features or Path("features")
        if feature_dir.exists():
            print(f"\nValidating feature files in {feature_dir}/")
            for subdir in ["pe_strings", "network", "behavioral"]:
                subdir_path = feature_dir / subdir
                if subdir_path.exists():
                    valid, invalid = validate_directory(
                        subdir_path, "*.txt", validate_feature_file
                    )
                    total_valid += valid
                    total_invalid += invalid

    print(f"\nTotal: {total_valid} valid, {total_invalid} invalid")
    return 1 if total_invalid > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
