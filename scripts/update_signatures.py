#!/usr/bin/env python3
"""Update signatures from multiple public sources.

Designed to be called by cron for automated signature updates. Fetches YARA
rules and malware hashes from public threat-intelligence repositories and
merges them into this signature repository.

Layout produced (mirrors upstream on every run):

    yara/imported/<source>/   one subdirectory per YARA source
    hashes/{md5,sha1,sha256}.txt   append-only, deduplicated

Sources are fetched as codeload tarballs (https://codeload.github.com) —
plain github.com clones are unreliable behind some networks, while codeload
and raw.githubusercontent.com stay reachable.

Usage:
    # Update everything (hashes + YARA)
    python3 scripts/update_signatures.py

    # Update only one half
    python3 scripts/update_signatures.py --hashes-only
    python3 scripts/update_signatures.py --yara-only

    # Dry run (show what would be updated)
    python3 scripts/update_signatures.py --dry-run

    # Cron example (every 6 hours):
    # 0 */6 * * * cd /opt/zephyr-scan-signatures && python3 scripts/update_signatures.py
"""

from __future__ import annotations

import argparse
import re
import shutil
import sys
import tarfile
import tempfile
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
HASH_DIR = REPO_ROOT / "hashes"
YARA_DIR = REPO_ROOT / "yara" / "imported"

DOWNLOAD_TIMEOUT_S = 300

# ── YARA rule sources ────────────────────────────────────────────────────
# Each source is mirrored into yara/imported/<name>/ on every run: files
# deleted upstream disappear here too. `include_subdirs` limits the walk
# (None = whole repository). Duplicate basenames within one source keep
# their parent directory as a prefix ("APT_Foo.yar").
YARA_SOURCES: dict[str, dict] = {
    "signature-base": {
        "repo": "Neo23x0/signature-base",
        "branch": "master",
        "include_subdirs": ["yara"],
        # Files excluded from the mirror: catch-all rules that fire on
        # virtually any input (pure noise in observe mode, poison for
        # verdict scoring) or otherwise unusable upstream stubs.
        "exclude_files": [],
    },
    "yara-rules": {
        "repo": "Yara-Rules/rules",
        "branch": "master",
        "include_subdirs": None,
        # Catch-all "meta" rules that fire on ordinary gateway traffic —
        # measured on 600 benign HL7/JSON/XML samples (2026-12-27 census):
        # contains_base64 529, url 118 (XML namespace URIs), IP 29,
        # Big_Numbers* 23 (long numeric IDs). A content gateway's own
        # decoder layer already owns these views; as YARA evidence they
        # are pure observe-tier noise.
        "exclude_files": [
            "domain.yar",
            "base64.yar",
            "url.yar",
            "ip.yar",
            "crypto_signatures.yar",
        ],
    },
    "strangereal-dailyioc": {
        "repo": "StrangerealIntel/DailyIOC",
        "branch": "master",
        "include_subdirs": None,
        "exclude_files": [],
    },
}

# ── Hash sources ─────────────────────────────────────────────────────────
# type "loki":   HASH;COMMENT text file (Neo23x0 hash-iocs)
# type "github": repository tarball; hex digests are extracted from all
#                text files (guarded regex, exact length 32/40/64 only)
HASH_SOURCES: dict[str, dict] = {
    "neo23x0-hash-iocs": {
        "type": "loki",
        "url": "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/hash-iocs.txt",
    },
    "eset-malware-ioc": {
        "type": "github",
        "repo": "eset/malware-ioc",
        "branch": "master",
    },
    "pan-unit42-iocs": {
        "type": "github",
        "repo": "pan-unit42/iocs",
        "branch": "master",
    },
    # Disabled: MalwareBazaar (and ThreatFox) require an Auth-Key since
    # 2026 — no anonymous bulk hash feed is available from abuse.ch.
    "malwarebazaar": {
        "type": "api",
        "enabled": False,
    },
}

# Guarded hex token: exactly 32/40/64 hex chars, not embedded in a longer
# hex run (so a SHA-512 never yields a bogus "sha256"). The length is
# checked after matching the 32..64 hex span with lookarounds.
HEX_TOKEN = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32,64}(?![0-9a-fA-F])")

# Files whose digests we never harvest (rule sources embed hex byte
# patterns like { 6A 2E ... } or pe.characteristics constants).
SKIP_SUFFIXES = {
    ".yar", ".yara", ".py", ".js", ".json", ".yaml", ".yml", ".gitignore",
    ".png", ".jpg", ".gif", ".pdf", ".zip", ".gz", ".pcap", ".exe", ".dll",
    ".bin", ".woff", ".svg", ".stix", ".xml",
}


# ── fetching ─────────────────────────────────────────────────────────────

def http_get(url: str, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "zephyr-scan-signatures-updater"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return resp.read()


def fetch_repo(repo: str, branch: str, cache: Path) -> Path:
    """Download a GitHub repository tarball and extract it.

    Returns the extracted repository root (the directory that held README
    etc., i.e. `<cache>/<repo>-<branch>`).
    """
    slug = repo.split("/")[-1]
    url = f"https://codeload.github.com/{repo}/tar.gz/refs/heads/{branch}"
    dest = cache / f"{slug}-{branch}"

    if dest.exists():
        return dest

    print(f"  downloading {url} ...")
    data = http_get(url, timeout=DOWNLOAD_TIMEOUT_S)
    tar_path = cache / f"{slug}.tar.gz"
    tar_path.write_bytes(data)

    with tarfile.open(tar_path, "r:gz") as tf:
        try:
            tf.extractall(cache, filter="data")  # Python ≥ 3.12
        except TypeError:  # noqa: SIM108 — older Pythons lack `filter`
            tf.extractall(cache)

    if not dest.exists():
        raise FileNotFoundError(f"archive extracted but {dest} missing")
    return dest


# ── YARA mirroring ───────────────────────────────────────────────────────

def mirror_yara_source(name: str, cfg: dict, cache: Path, dry_run: bool) -> tuple[int, int]:
    """Mirror one YARA source into yara/imported/<name>/.

    Returns (files_written, files_removed_from_previous_mirror).
    """
    dest = YARA_DIR / name
    print(f"  mirroring {cfg['repo']} -> yara/imported/{name}/ ...")

    root = fetch_repo(cfg["repo"], cfg["branch"], cache)

    # Candidate files: everything below the include roots. `.yara` sources
    # are mirrored under their `.yar` name — the engine's loader and this
    # repository's convention both use the three-letter suffix.
    include = cfg.get("include_subdirs")
    roots = [root] if not include else [root / s for s in include if (root / s).exists()]

    candidates: list[Path] = []
    excluded = set(cfg.get("exclude_files", []))
    for r in roots:
        candidates.extend(sorted(p for p in r.rglob("*.yar") if p.is_file()))
        candidates.extend(sorted(p for p in r.rglob("*.yara") if p.is_file()))
    if excluded:
        before = len(candidates)
        candidates = [p for p in candidates if p.name not in excluded]
        print(f"    excluded {before - len(candidates)} blocklisted file(s)")

    # Drop upstream files that define no compilable rule: comment-only
    # placeholders ("moved to ..."), `include "..."` indexes whose paths do
    # not survive the flatten anyway, and malformed headers (rule names must
    # be valid YARA identifiers — hyphenated names fail compilation).
    rule_def = re.compile(r"\brule\s+[A-Za-z_][A-Za-z0-9_]*\s*(:[\w\s]+)?\{")
    kept: list[Path] = []
    for p in candidates:
        try:
            if rule_def.search(p.read_text(encoding="utf-8", errors="replace")):
                kept.append(p)
        except OSError:
            pass
    candidates = kept

    # Flatten; on basename collision prefix the parent directory.
    taken: set[str] = set()
    plan: list[tuple[Path, str]] = []
    for p in candidates:
        target_name = p.with_suffix(".yar").name
        if target_name in taken:
            target_name = f"{p.parent.name}_{p.with_suffix('.yar').name}"
            if target_name in taken:
                print(f"    WARNING: duplicate {target_name}, skipping", file=sys.stderr)
                continue
        taken.add(target_name)
        plan.append((p, target_name))

    previous = {p.name for p in dest.glob("*.yar")} if dest.exists() else set()
    now = set(t for _, t in plan)

    if dry_run:
        print(f"    [DRY RUN] {len(plan)} files (was {len(previous)})")
        return 0, 0

    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    for src, target_name in plan:
        shutil.copyfile(src, dest / target_name)

    removed = len(previous - now)
    print(f"    {len(plan)} rule files (was {len(previous)}, {removed} removed upstream)")
    return len(plan), removed


# ── hash harvesting ──────────────────────────────────────────────────────

def hashes_from_loki(url: str) -> dict[str, list[str]]:
    """Neo23x0 hash-iocs format: `HASH;COMMENT` per line."""
    print(f"  fetching {url} ...")
    out: dict[str, list[str]] = {"md5": [], "sha1": [], "sha256": []}
    try:
        content = http_get(url).decode("utf-8", errors="replace")
    except Exception as e:
        print(f"    Error: {e}", file=sys.stderr)
        return out

    for line in content.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        value = line.split(";", 1)[0].strip().lower()
        if len(value) == 32:
            out["md5"].append(value)
        elif len(value) == 40:
            out["sha1"].append(value)
        elif len(value) == 64:
            out["sha256"].append(value)

    print(f"    found {len(out['sha256'])} sha256, {len(out['sha1'])} sha1, {len(out['md5'])} md5")
    return out


def hashes_from_text(path: Path) -> dict[str, list[str]]:
    """Extract exact-length hex digests from one text file."""
    out: dict[str, list[str]] = {"md5": [], "sha1": [], "sha256": []}
    try:
        raw = path.read_bytes()
        if b"\x00" in raw[:4096] or len(raw) > 8 * 1024 * 1024:
            return out
        text = raw.decode("utf-8", errors="replace")
    except OSError:
        return out

    for match in HEX_TOKEN.finditer(text):
        token = match.group(0).lower()
        n = len(token)
        if n == 32:
            out["md5"].append(token)
        elif n == 40:
            out["sha1"].append(token)
        elif n == 64:
            out["sha256"].append(token)
    return out


def hashes_from_repo(repo: str, branch: str, cache: Path) -> dict[str, list[str]]:
    """Harvest digests from every text file of a repository tarball."""
    print(f"  harvesting {repo} ...")
    total: dict[str, list[str]] = {"md5": [], "sha1": [], "sha256": []}
    root = fetch_repo(repo, branch, cache)

    files = [
        p for p in sorted(root.rglob("*"))
        if p.is_file()
        and p.suffix.lower() not in SKIP_SUFFIXES
        and ".git" not in p.parts
    ]
    for p in files:
        for algo, values in hashes_from_text(p).items():
            total[algo].extend(values)

    for algo in total:
        total[algo] = sorted(set(total[algo]))
    print(
        f"    {len(files)} text files -> {len(total['sha256'])} sha256, "
        f"{len(total['sha1'])} sha1, {len(total['md5'])} md5"
    )
    return total


def update_hash_file(path: Path, new_hashes: list[str]) -> int:
    """Append unseen hashes. Returns the number added."""
    if not new_hashes:
        return 0

    existing: set[str] = set()
    if path.exists():
        for line in path.read_text(encoding="utf-8").splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                existing.add(line.split()[0].lower())

    added = 0
    with path.open("a", encoding="utf-8") as f:
        for value in new_hashes:
            if value not in existing:
                f.write(f"{value}\n")
                added += 1
                existing.add(value)
    return added


# ── orchestration ────────────────────────────────────────────────────────

def update_hashes(dry_run: bool) -> int:
    print("\n=== Updating Hash Signatures ===")
    merged: dict[str, set[str]] = {"md5": set(), "sha1": set(), "sha256": set()}

    with tempfile.TemporaryDirectory(prefix="zs-sig-") as tmp:
        cache = Path(tmp)
        for name, cfg in HASH_SOURCES.items():
            if not cfg.get("enabled", True):
                continue
            try:
                if cfg["type"] == "loki":
                    fetched = hashes_from_loki(cfg["url"])
                elif cfg["type"] == "github":
                    fetched = hashes_from_repo(cfg["repo"], cfg["branch"], cache)
                else:
                    continue
            except Exception as e:
                print(f"    source {name} failed: {e}", file=sys.stderr)
                continue
            for algo in merged:
                merged[algo].update(fetched[algo])

    total_added = 0
    for algo in ("md5", "sha1", "sha256"):
        path = HASH_DIR / f"{algo}.txt"
        values = sorted(merged[algo])
        if dry_run:
            print(f"  [DRY RUN] {algo}: up to {len(values)} candidates for {path.name}")
            continue
        added = update_hash_file(path, values)
        print(f"  {algo}: +{added} new (file now {sum(1 for _ in path.open())} lines)")
        total_added += added
    return total_added


def update_yara_rules(dry_run: bool) -> int:
    print("\n=== Updating YARA Rules ===")
    total = 0
    with tempfile.TemporaryDirectory(prefix="zs-sig-") as tmp:
        cache = Path(tmp)
        for name, cfg in YARA_SOURCES.items():
            try:
                written, _removed = mirror_yara_source(name, cfg, cache, dry_run)
                total += written
            except Exception as e:
                print(f"    source {name} failed: {e}", file=sys.stderr)
    return total


def git_commit_and_push(dry_run: bool) -> bool:
    import subprocess

    print("\n=== Committing Changes ===")
    status = subprocess.run(
        ["git", "status", "--porcelain"], capture_output=True, text=True, cwd=REPO_ROOT
    )
    if not status.stdout.strip():
        print("  No changes to commit")
        return False

    if dry_run:
        print("  [DRY RUN] Would commit and push changes")
        return True

    try:
        subprocess.run(["git", "add", "-A"], cwd=REPO_ROOT, check=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
        subprocess.run(
            ["git", "commit", "-m", f"chore: update signatures ({timestamp})"],
            cwd=REPO_ROOT,
            check=True,
        )
        subprocess.run(["git", "push"], cwd=REPO_ROOT, check=True)
        print("  Changes committed and pushed")
        return True
    except subprocess.CalledProcessError as e:
        print(f"  Error: {e}", file=sys.stderr)
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Update signatures from public sources")
    parser.add_argument("--hashes-only", action="store_true")
    parser.add_argument("--yara-only", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--no-git", action="store_true", help="Skip git commit and push")
    args = parser.parse_args()

    print(f"ZephyrScan Signatures Update - {datetime.now(timezone.utc).isoformat(timespec='seconds')}")
    print("=" * 60)

    total_changes = 0
    if not args.yara_only:
        total_changes += update_hashes(args.dry_run)
    if not args.hashes_only:
        total_changes += update_yara_rules(args.dry_run)

    if total_changes > 0 and not args.no_git:
        git_commit_and_push(args.dry_run)

    print(f"\nTotal changes: {total_changes}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
