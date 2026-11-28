#!/usr/bin/env python3
"""Verify DGSPAMGUARD snapshot release artifacts using Python 3 standard library only.

Checks:
1. Every present release file matches its SHA-256 digest in SHA256SUMS.txt
   (including bundle.tar.gz, manifest.json, and all 9 compressed dataset files).
2. manifest.json parses cleanly and every present dataset file matches both
   the SHA-256 digest and exact byte size recorded in manifest.json.
3. dgmail-rules.json.gz (when present) stays within the 440 KiB (450,560-byte)
   compressed ceiling and decompresses to valid JSON with HttpLookup == [].
4. bundle.tar.gz (when present) contains manifest.json, SHA256SUMS.txt, and all
   dataset members matching manifest.json digests and byte sizes without
   extracting files to disk.

Usage:
    python3 scripts/verify_snapshot.py --dir ./release-dir
    python3 scripts/verify_snapshot.py --dir ./release-dir --require-all
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import sys
import tarfile
from pathlib import Path

MAX_DGMAIL_RULES_COMPRESSED_BYTES = 450_560  # 440 KiB ceiling (< DGMail 500 KB cap)

EXPECTED_DATASET_FILES = (
    "dgspamguard-threat-domains.rpz.gz",
    "dgspamguard-threat-domains.csv.gz",
    "dgspamguard-threat-domains.txt.gz",
    "dgspamguard-threat-urls.csv.gz",
    "dgspamguard-smtp-ips.csv.gz",
    "dgspamguard-email-domains.csv.gz",
    "dgspamguard-malware-hashes.csv.gz",
    "dgspamguard-tld-risk.csv.gz",
    "dgmail-rules.json.gz",
)


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def parse_sha256sums(sums_path: Path) -> dict[str, str]:
    if not sums_path.is_file():
        raise FileNotFoundError(f"Missing checksum file: {sums_path}")

    entries: dict[str, str] = {}
    for line_no, raw in enumerate(sums_path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) != 2 or len(parts[0]) != 64:
            raise ValueError(f"Malformed SHA256SUMS.txt entry on line {line_no}: {raw!r}")
        sha_hex = parts[0].lower()
        int(sha_hex, 16)
        filename = parts[1].lstrip("*")
        entries[filename] = sha_hex

    if not entries:
        raise ValueError("SHA256SUMS.txt contains no entries.")
    return entries


def load_manifest_files(manifest: dict) -> dict[str, dict]:
    raw_files = manifest.get("files")
    if isinstance(raw_files, list) and raw_files:
        out: dict[str, dict] = {}
        for item in raw_files:
            if not isinstance(item, dict) or "filename" not in item:
                raise ValueError("Malformed entry in manifest.json 'files' array.")
            out[str(item["filename"])] = item
        return out
    if isinstance(raw_files, dict) and raw_files:
        return {str(k): v for k, v in raw_files.items()}
    raise ValueError("manifest.json is missing a non-empty 'files' list.")


def verify_release_directory(release_dir: Path, require_all: bool = False) -> None:
    sums_map = parse_sha256sums(release_dir / "SHA256SUMS.txt")
    manifest_path = release_dir / "manifest.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Missing manifest file: {manifest_path}")

    if require_all:
        required_in_sums = {"bundle.tar.gz", "manifest.json", *EXPECTED_DATASET_FILES}
        missing_in_sums = sorted(required_in_sums - set(sums_map.keys()))
        if missing_in_sums:
            raise ValueError(
                f"SHA256SUMS.txt is missing required entries: {', '.join(missing_in_sums)}"
            )

    checked_files = 0
    for filename, expected_sha in sorted(sums_map.items()):
        candidate = release_dir / filename
        if not candidate.is_file():
            if require_all:
                raise FileNotFoundError(f"Required artifact missing from {release_dir}: {filename}")
            continue
        actual_sha = sha256_file(candidate)
        if actual_sha != expected_sha:
            raise ValueError(
                f"SHA-256 mismatch for {filename}: expected {expected_sha}, got {actual_sha}"
            )
        checked_files += 1
        print(f"[OK] SHA256SUMS.txt verified: {filename} ({actual_sha[:16]}...)")

    if checked_files == 0:
        raise ValueError(f"No artifacts listed in SHA256SUMS.txt were found in {release_dir}.")

    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    version = manifest.get("version")
    if not isinstance(version, str) or not version:
        raise ValueError("manifest.json is missing required 'version' string.")
    files_meta = load_manifest_files(manifest)

    if require_all:
        missing_manifest = sorted(set(EXPECTED_DATASET_FILES) - set(files_meta.keys()))
        if missing_manifest:
            raise ValueError(
                f"manifest.json is missing expected dataset entries: {', '.join(missing_manifest)}"
            )

    for filename, meta in sorted(files_meta.items()):
        expected_sha = str(meta["sha256"]).lower()
        expected_size = int(meta["size_bytes"])
        if filename in sums_map and sums_map[filename] != expected_sha:
            raise ValueError(
                f"Digest conflict between manifest.json and SHA256SUMS.txt for {filename}"
            )
        candidate = release_dir / filename
        if candidate.is_file():
            actual_size = candidate.stat().st_size
            if actual_size != expected_size:
                raise ValueError(
                    f"Size mismatch for {filename}: manifest expects {expected_size} B, got {actual_size} B"
                )
        elif require_all:
            raise FileNotFoundError(f"Manifest artifact missing from {release_dir}: {filename}")

    dgmail_rules_path = release_dir / "dgmail-rules.json.gz"
    if dgmail_rules_path.is_file():
        rules_size = dgmail_rules_path.stat().st_size
        if rules_size > MAX_DGMAIL_RULES_COMPRESSED_BYTES:
            raise ValueError(
                f"dgmail-rules.json.gz ({rules_size} B) exceeds {MAX_DGMAIL_RULES_COMPRESSED_BYTES} B ceiling"
            )
        with gzip.open(dgmail_rules_path, "rt", encoding="utf-8") as gz_fh:
            rules_obj = json.load(gz_fh)
        if not isinstance(rules_obj, dict) or rules_obj.get("HttpLookup") != []:
            raise ValueError("dgmail-rules.json.gz must contain a JSON object with empty HttpLookup.")
        print(f"[OK] dgmail-rules.json.gz structure and size verified ({rules_size} B <= 440 KiB)")

    bundle_path = release_dir / "bundle.tar.gz"
    if bundle_path.is_file():
        with tarfile.open(bundle_path, mode="r:gz") as tf:
            members = {Path(m.name).name: m for m in tf.getmembers() if m.isfile()}
            for required_member in ("manifest.json", "SHA256SUMS.txt"):
                if required_member not in members:
                    raise ValueError(f"bundle.tar.gz is missing {required_member}")
            for filename, meta in sorted(files_meta.items()):
                if filename not in members:
                    raise ValueError(f"bundle.tar.gz is missing dataset member {filename}")
                extracted = tf.extractfile(members[filename])
                if extracted is None:
                    raise ValueError(f"Unable to read member {filename} from bundle.tar.gz")
                digest = hashlib.sha256()
                size = 0
                for chunk in iter(lambda: extracted.read(65536), b""):
                    digest.update(chunk)
                    size += len(chunk)
                if digest.hexdigest() != str(meta["sha256"]).lower():
                    raise ValueError(f"Corrupt tar member {filename} inside bundle.tar.gz")
                if size != int(meta["size_bytes"]):
                    raise ValueError(f"Size mismatch for tar member {filename} inside bundle.tar.gz")
        print(
            f"[OK] bundle.tar.gz archive members verified ({len(files_meta)} datasets + manifest.json + SHA256SUMS.txt)"
        )

    print(f"[OK] Snapshot {version} verified successfully ({checked_files} files checked).")


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Verify DGSPAMGUARD release checksums, manifest, and bundle archive."
    )
    parser.add_argument(
        "--dir",
        type=Path,
        default=Path("."),
        help="Directory containing downloaded DGSPAMGUARD release artifacts.",
    )
    parser.add_argument(
        "--require-all",
        action="store_true",
        help="Require bundle.tar.gz, manifest.json, SHA256SUMS.txt, and all 9 dataset files.",
    )
    args = parser.parse_args()

    try:
        verify_release_directory(args.dir, require_all=args.require_all)
    except Exception as exc:
        print(f"[ERROR] Verification failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
