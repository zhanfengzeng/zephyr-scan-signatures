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

# Rule files under a directory named `imported/` are third-party mirrors:
# they only get a structural check (readable, contains at least one rule).
# Everything else is curated ZephyrScan content and must follow the full
# meta contract from CONTRIBUTING.md — mirroring the engine's trust tiers
# (curated compiles strictly, imported fault-tolerantly).
IMPORTED_PART = re.compile(r"(^|/)imported(/|$)")


def is_imported(path: Path) -> bool:
    return bool(IMPORTED_PART.search(path.as_posix()))


def validate_yara_file(path: Path) -> list[str]:
    """Validate a YARA rule file. Returns list of errors."""
    errors = []
    try:
        content = path.read_text(encoding="utf-8")
    except Exception as e:
        return [f"Cannot read file: {e}"]

    # Check for required fields in each rule (handles optional tags:
    # `rule name : tag1 tag2 {` as well as `rule name {`)
    rule_pattern = re.compile(r"rule\s+(\w+)\s*(:\s*[\w\s]+)?\{", re.MULTILINE)
    rules = rule_pattern.findall(content)

    if not rules:
        errors.append("No rules found in file")

    if is_imported(path):
        # Third-party mirror: structural check only.
        return errors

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
    """Validate a hash signature file. Returns list of errors.

    The digest algorithm is fixed by the file name (md5.txt / sha1.txt /
    sha256.txt) — exactly like the engine's loader — so every line must be
    a hex string of that algorithm's length (32/40/64).
    """
    expected = {"md5": 32, "sha1": 40, "sha256": 64}.get(path.stem)
    if expected is None:
        return [f"Unrecognized hash file name (want md5.txt/sha1.txt/sha256.txt)"]

    pattern = re.compile(rf"^[a-fA-F0-9]{{{expected}}}$")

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
        if not pattern.match(hash_value):
            errors.append(
                f"Line {line_num}: expected {expected}-char "
                f"{path.stem} digest, got {hash_value!r}"
            )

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
            # Layout: hashes/{md5,sha1,sha256}.txt — the digest type comes
            # from the file name; each line must be a hex string of exactly
            # the right length (32/40/64).
            for algo in ["md5", "sha1", "sha256"]:
                hash_file = hash_dir / f"{algo}.txt"
                if hash_file.exists():
                    errors = validate_hash_file(hash_file)
                    if errors:
                        total_invalid += 1
                        print(f"  FAIL: {hash_file}")
                        for error in errors:
                            print(f"        {error}")
                    else:
                        total_valid += 1
                        print(f"  OK:   {hash_file}")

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
