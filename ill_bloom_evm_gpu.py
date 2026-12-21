#!/usr/bin/env python3
"""
ill_bloom_evm_gpu.py — SOTA RTX Multi-Worker GPU EVM Forensic Pipeline
======================================================================
Cryptographic Target: `evm.json` (ill-bloom.address-lookup.v1)
PBKDF2-HMAC-SHA256 (300,000 iterations, salt: "ill-bloom-address-lookup-v1")

Key Architecture & Hardening Features:
  1. Absolute Task Sandboxing:
     - Assigns each task a strictly isolated per-task potfile and outfile.
     - Eliminates concurrency race conditions and file locking collisions in multiprocessing pools.
  2. Immediate ACID Streaming & Zero-Data-Loss Checkpointing:
     - Merges discovered hits and potfile records to disk in real time with `os.fsync`.
     - Preserves all findings and progress if interrupted (Ctrl+C) or paused.
  3. Pre-Flight Potfile Filtering & Instant Resume:
     - Automatically scans existing potfiles and checkpoint state to skip already-cracked targets.
  4. Robust Subprocess Execution & Failure Diagnostics:
     - Captures stderr and inspects exit codes (distinguishing code 0: hit, 1: exhausted, 
       and fatal error codes like 255 with full diagnostic error logs).
  5. Mathematical Bloom Filter & Deduplication Hardening:
     - Enforces odd coprime secondary hashes (`h2 |= 1`) for power-of-2 bit arrays, 
       eliminating parity bias and doubling entropy.
     - Supports both Kirsch-Mitzenmacher Bloom filtering and exact set deduplication.
  6. Multi-Address & Dirty String Extraction:
     - Uses `finditer` with non-hex boundary lookbehinds/lookaheads to extract all valid 
       addresses per row (supporting multi-column CSVs, transaction logs, and JSON).
     - Fully extracts dirty bare-hex and 0x-prefixed candidates.
  7. Multi-GPU Device Distribution:
     - Supports distributing worker processes across comma-separated GPU device IDs.
"""

from __future__ import annotations

import argparse
import base64
import bz2
import csv
import gzip
import hashlib
import json
import lzma
import mmap
import os
import re
import shutil
import signal
import struct
import subprocess
import sys
import time
from datetime import datetime, timezone
from multiprocessing import Pool, cpu_count
from pathlib import Path
from typing import Dict, Iterator, List, Optional, Set, TextIO, Tuple

# ==============================================================================
# 1. Regex & Address Normalization
# ==============================================================================

# Robust extraction regexes with non-hex boundary assertions
EVM_0X_RE = re.compile(r"(?:^|(?<=[^0-9a-zA-Z]))0x([0-9a-fA-F]{40})(?![0-9a-fA-F])")
EVM_BARE_RE = re.compile(r"(?:^|(?<=[^0-9a-zA-Z]))([0-9a-fA-F]{40})(?![0-9a-fA-F])")


def extract_evm_addresses(
    raw: str,
    allow_bare_hex: bool = False,
    extract_dirty: bool = True,
) -> Iterator[str]:
    """
    Extracts and normalizes all valid EVM addresses from a raw line or data row.
    Handles multi-column CSVs, transaction traces, logs, and JSON strings.
    Always returns normalized lowercase '0x' prefixed 42-char strings.
    """
    s = raw.strip()
    if not s or s.startswith(("#", "//", ";")):
        return

    seen_in_line: Set[str] = set()

    # Fast-path for exact 42-character 0x-prefixed address
    if len(s) == 42 and s[0] == "0" and (s[1] == "x" or s[1] == "X"):
        body = s[2:]
        try:
            bytes.fromhex(body)
            addr = "0x" + body.lower()
            yield addr
            return
        except ValueError:
            pass

    # Fast-path for exact 40-character bare hex address
    if allow_bare_hex and len(s) == 40:
        try:
            bytes.fromhex(s)
            addr = "0x" + s.lower()
            yield addr
            return
        except ValueError:
            pass

    # Multi-address stream extraction (extract dirty or embedded)
    if extract_dirty:
        for m in EVM_0X_RE.finditer(s):
            addr = "0x" + m.group(1).lower()
            if addr not in seen_in_line:
                seen_in_line.add(addr)
                yield addr

        if allow_bare_hex:
            for m in EVM_BARE_RE.finditer(s):
                addr = "0x" + m.group(1).lower()
                if addr not in seen_in_line:
                    seen_in_line.add(addr)
                    yield addr


def open_text_stream(path: Path) -> TextIO:
    """Opens plain text, gzip, bzip2, xz, or lzma compressed streams seamlessly."""
    if str(path) == "-":
        return sys.stdin
    suffix = path.suffix.lower()
    if suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    if suffix == ".bz2":
        return bz2.open(path, "rt", encoding="utf-8", errors="replace")
    if suffix in (".xz", ".lzma"):
        return lzma.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "rt", encoding="utf-8", errors="replace")


# ==============================================================================
# 2. Hardened Bloom Filter & Deduplication
# ==============================================================================

class MmapBloomFilter:
    """
    Zero-allocation mmap-backed Bloom filter with Kirsch-Mitzenmacher optimization.
    Enforces odd coprime secondary hashes to guarantee maximum cycle length 
    and eliminate parity bias on power-of-2 bit arrays.
    """

    def __init__(self, size_mb: int = 256, num_hashes: int = 6) -> None:
        self.size_bytes = max(1, size_mb) * 1024 * 1024
        self.num_bits = self.size_bytes * 8
        self.num_hashes = num_hashes
        self._buf = mmap.mmap(-1, self.size_bytes)
        self.items_added = 0

    def check_and_add(self, item_str: str) -> bool:
        digest = hashlib.blake2b(item_str.encode("utf-8"), digest_size=16).digest()
        h1, h2 = struct.unpack("<QQ", digest)
        # Force h2 to be odd to guarantee gcd(h2, num_bits) == 1 on power-of-2 bit arrays
        h2 |= 1

        num_bits = self.num_bits
        buf = self._buf
        already_present = True

        for i in range(self.num_hashes):
            bit_idx = (h1 + i * h2) % num_bits
            byte_idx = bit_idx >> 3
            mask = 1 << (bit_idx & 7)
            current = buf[byte_idx]
            if not (current & mask):
                already_present = False
                buf[byte_idx] = current | mask

        if not already_present:
            self.items_added += 1
        return already_present

    def close(self) -> None:
        if not self._buf.closed:
            self._buf.close()

    def __enter__(self) -> MmapBloomFilter:
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.close()


def stream_normalized_addresses(
    inputs: List[Path],
    out_stream: TextIO,
    allow_bare_hex: bool = False,
    extract_dirty: bool = True,
    dedup_mode: str = "bloom",
    bloom_mb: int = 256,
) -> Tuple[int, int, int, int]:
    """
    Streams, extracts, normalizes, and deduplicates EVM addresses from input files.
    """
    bloom: Optional[MmapBloomFilter] = None
    exact_set: Optional[Set[str]] = None

    if dedup_mode == "bloom":
        bloom = MmapBloomFilter(size_mb=bloom_mb, num_hashes=6)
    elif dedup_mode == "exact":
        exact_set = set()

    total_lines, emitted, skipped, duplicates = 0, 0, 0, 0
    t_start = time.perf_counter()

    try:
        for src in inputs:
            if not src.exists() and str(src) != "-":
                print(f"[WARN] Input file '{src}' not found. Skipping.", file=sys.stderr)
                continue

            with open_text_stream(src) as fh:
                for line in fh:
                    total_lines += 1
                    found_any = False

                    for norm in extract_evm_addresses(line, allow_bare_hex=allow_bare_hex, extract_dirty=extract_dirty):
                        found_any = True
                        is_dup = False

                        if bloom is not None:
                            is_dup = bloom.check_and_add(norm)
                        elif exact_set is not None:
                            if norm in exact_set:
                                is_dup = True
                            else:
                                exact_set.add(norm)

                        if is_dup:
                            duplicates += 1
                        else:
                            out_stream.write(norm + "\n")
                            emitted += 1

                    if not found_any:
                        skipped += 1

                    if total_lines % 1_000_000 == 0:
                        elapsed = max(0.001, time.perf_counter() - t_start)
                        rate = total_lines / elapsed
                        print(
                            f"  [STREAM] Lines read={total_lines:,} | Emitted={emitted:,} | Dups={duplicates:,} ({rate:,.0f} lines/s)",
                            file=sys.stderr,
                            flush=True,
                        )
    finally:
        if bloom is not None:
            bloom.close()

    out_stream.flush()
    return total_lines, emitted, skipped, duplicates


# ==============================================================================
# 3. Cryptographic Specification & Target Encoding
# ==============================================================================

def load_evm_spec(spec_path: Path) -> Tuple[int, str, List[str]]:
    """Loads and validates the EVM forensic specification JSON (ill-bloom.address-lookup.v1)."""
    with open(spec_path, "rt", encoding="utf-8") as fh:
        data = json.load(fh)

    schema = data.get("schemaVersion")
    if schema != "ill-bloom.address-lookup.v1":
        raise ValueError(f"Unsupported schemaVersion: {schema!r}")

    kdf = data.get("kdf", {})
    iterations = int(kdf["iterations"])
    salt = str(kdf["salt"])
    entries = data.get("entries", [])
    clean_entries = [str(d).strip().lower() for d in entries if str(d).strip()]
    return iterations, salt, clean_entries


def encode_hashcat_10900_line(iterations: int, salt: str, digest_hex: str) -> str:
    """Formats target into Hashcat mode 10900 syntax: sha256:iter:salt_b64:digest_b64"""
    salt_b64 = base64.b64encode(salt.encode("utf-8")).decode("ascii")
    digest_b64 = base64.b64encode(bytes.fromhex(digest_hex)).decode("ascii")
    return f"sha256:{iterations}:{salt_b64}:{digest_b64}"


def load_existing_potfile(potfile_path: Path) -> Dict[str, str]:
    """
    Parses existing potfile entries: maps digest_hex -> plain_address.
    Supports Hashcat format: sha256:rounds:salt_b64:digest_b64:plaintext
    """
    cracked: Dict[str, str] = {}
    if not potfile_path.exists():
        return cracked

    with open(potfile_path, "rt", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            parts = line.split(":")
            if len(parts) >= 5 and parts[0] == "sha256":
                digest_b64 = parts[3]
                plaintext = parts[4]
                try:
                    digest_hex = base64.b64decode(digest_b64).hex().lower()
                    cracked[digest_hex] = plaintext
                except Exception:
                    pass
            elif len(parts) == 2:
                # Fallback format: digest_hex:plaintext
                cracked[parts[0].strip().lower()] = parts[1].strip()
    return cracked


# ==============================================================================
# 4. SOTA Subprocess Worker with Isolated Sandboxing
# ==============================================================================

def _run_isolated_gpu_worker_task(args_tuple) -> Tuple[int, int, Optional[str], Optional[str], Optional[str]]:
    """
    Runs a single Hashcat worker task with complete filesystem sandboxing.
    Returns: (task_idx, returncode, potfile_content, outfile_content, error_msg)
    """
    target_file, wordlist_file, task_idx, hashcat_bin, workload, device_id, temp_dir = args_tuple

    task_pot = temp_dir / f"task_{task_idx}.potfile"
    task_out = temp_dir / f"task_{task_idx}.out"

    cmd = [
        hashcat_bin,
        "-m", "10900",
        "-a", "0",
        "-w", str(workload),
        "-d", str(device_id),
        "--potfile-path", str(task_pot),
        "--outfile", str(task_out),
        "--outfile-format", "1,2",
        "--quiet",
        "--status=false",
        str(target_file),
        str(wordlist_file),
    ]

    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
    except Exception as e:
        return task_idx, -1, None, None, str(e)

    pot_content = task_pot.read_text(encoding="utf-8", errors="replace") if task_pot.exists() else None
    out_content = task_out.read_text(encoding="utf-8", errors="replace") if task_out.exists() else None

    # Cleanup task temporary files immediately
    task_pot.unlink(missing_ok=True)
    task_out.unlink(missing_ok=True)

    err_msg = proc.stderr.strip() if proc.stderr else None
    return task_idx, proc.returncode, pot_content, out_content, err_msg


# ==============================================================================
# 5. Pipeline Orchestrator (Multi-Worker GPU Execution)
# ==============================================================================

def run_rtx_multi_worker_pipeline(args: argparse.Namespace) -> int:
    hashcat_bin = shutil.which(args.hashcat_bin)
    if not hashcat_bin:
        print(f"[ERROR] Hashcat executable '{args.hashcat_bin}' not found in system PATH.", file=sys.stderr)
        print("Please ensure Hashcat is installed and accessible.", file=sys.stderr)
        return 2

    spec_path = Path(args.targets)
    if not spec_path.exists():
        print(f"[ERROR] Specification file '{spec_path}' does not exist.", file=sys.stderr)
        return 2

    iterations, salt, entries = load_evm_spec(spec_path)
    total_targets = len(entries)
    print(f"[INFO] Loaded {total_targets:,} targets from {spec_path} (iters={iterations:,}, salt={salt!r})")

    # Destination output and potfile
    hc_outfile = Path(args.hc_outfile)
    hc_potfile = Path(args.potfile)
    hc_outfile.parent.mkdir(parents=True, exist_ok=True)
    hc_potfile.parent.mkdir(parents=True, exist_ok=True)

    # 1. Pre-flight check: Load previously cracked targets from potfile & outfile
    already_cracked = load_existing_potfile(hc_potfile)
    master_hits: Set[str] = set()
    if hc_outfile.exists():
        for line in hc_outfile.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip():
                master_hits.add(line.strip())

    solved_count = sum(1 for d in entries if d in already_cracked)
    if solved_count > 0:
        print(f"[INFO] Pre-flight: {solved_count:,}/{total_targets:,} targets already solved in potfile.")

    # 2. Wordlist preparation / reuse
    clean_wordlist = Path(args.clean_wordlist)
    input_paths = [Path(p) for p in args.inputs]

    if not (args.reuse_wordlist and clean_wordlist.exists() and clean_wordlist.stat().st_size > 0):
        print(f"[INFO] Normalizing candidate addresses -> {clean_wordlist}")
        clean_wordlist.parent.mkdir(parents=True, exist_ok=True)
        with open(clean_wordlist, "wt", encoding="utf-8", newline="\n") as wl_fh:
            total_lines, emitted, skipped, dups = stream_normalized_addresses(
                input_paths,
                wl_fh,
                allow_bare_hex=args.allow_bare_hex,
                extract_dirty=not args.strict_format,
                dedup_mode=args.dedup_mode,
                bloom_mb=args.bloom_mb,
            )
        print(f"[INFO] Normalized {emitted:,} unique candidates (read {total_lines:,} lines, skipped {skipped:,}, dups {dups:,})")
    else:
        print(f"[INFO] Reusing existing normalized wordlist: {clean_wordlist} ({clean_wordlist.stat().st_size:,} bytes)")

    # 3. Setup sandboxed target files & persistent checkpointing
    target_dir = Path("_rtx_targets")
    target_dir.mkdir(parents=True, exist_ok=True)
    checkpoint_file = target_dir / "checkpoint.json"

    completed_indices: Set[int] = set()
    if checkpoint_file.exists():
        try:
            completed_indices = set(json.loads(checkpoint_file.read_text(encoding="utf-8")).get("completed", []))
        except Exception:
            completed_indices = set()

    # Parse GPU devices
    raw_devices = [d.strip() for d in str(args.backend_devices).split(",") if d.strip()]
    if not raw_devices:
        raw_devices = ["1"]

    target_tasks = []
    skipped_already_solved = 0

    for idx, digest_hex in enumerate(entries):
        # Skip if previously cracked or completed in checkpoint
        if digest_hex in already_cracked or idx in completed_indices:
            skipped_already_solved += 1
            continue

        t_file = target_dir / f"target_{idx}.hc"
        if not t_file.exists():
            line = encode_hashcat_10900_line(iterations, salt, digest_hex)
            t_file.write_text(line + "\n", encoding="utf-8")

        # Assign GPU device round-robin
        assigned_device = raw_devices[idx % len(raw_devices)]

        target_tasks.append((
            t_file,
            clean_wordlist,
            idx,
            hashcat_bin,
            args.workload,
            assigned_device,
            target_dir,
        ))

    remaining_count = len(target_tasks)
    print(f"[INFO] Target Status: {total_targets:,} total | {skipped_already_solved:,} skipped/solved | {remaining_count:,} to evaluate")

    if remaining_count == 0:
        print("[SUCCESS] All targets are already cracked or evaluated! Nothing to do.")
        return 0

    gpu_workers = max(1, min(args.gpu_workers, remaining_count))
    print(f"[INFO] Launching RTX Multi-Worker Pool ({gpu_workers} concurrent workers across GPU devices {raw_devices})...")

    t0 = time.perf_counter()
    new_hits = 0
    completed = skipped_already_solved

    # Open persistent handles for incremental ACID writes
    out_fh = open(hc_outfile, "at", encoding="utf-8", newline="\n")
    pot_fh = open(hc_potfile, "at", encoding="utf-8", newline="\n")

    try:
        with Pool(processes=gpu_workers) as pool:
            for task_idx, returncode, pot_data, out_data, err_msg in pool.imap_unordered(_run_isolated_gpu_worker_task, target_tasks):
                completed += 1
                completed_indices.add(task_idx)

                # Process Hits
                if out_data and out_data.strip():
                    for hit_line in out_data.splitlines():
                        hit = hit_line.strip()
                        if hit and hit not in master_hits:
                            master_hits.add(hit)
                            new_hits += 1
                            out_fh.write(hit + "\n")
                            out_fh.flush()
                            os.fsync(out_fh.fileno())
                            print(f"\n[>>> HIT FOUND! <<<] Target #{task_idx}: {hit}")

                if pot_data and pot_data.strip():
                    pot_fh.write(pot_data.strip() + "\n")
                    pot_fh.flush()
                    os.fsync(pot_fh.fileno())

                # Hashcat return codes: 0 = cracked, 1 = exhausted without hit.
                # Any other returncode indicates a fatal GPU / runtime error.
                if returncode not in (0, 1):
                    print(
                        f"\n[ERROR] Worker task #{task_idx} failed with exit code {returncode}!\n"
                        f"  Diagnostic: {err_msg or 'Unknown error'}",
                        file=sys.stderr,
                    )

                # Periodic checkpointing
                if completed % 25 == 0 or completed == total_targets:
                    checkpoint_file.write_text(
                        json.dumps({"completed": list(completed_indices), "updated_at": datetime.now(timezone.utc).isoformat()}),
                        encoding="utf-8",
                    )

                elapsed = max(0.001, time.perf_counter() - t0)
                rate = (completed - skipped_already_solved) / elapsed
                print(
                    f"  [RTX GPU] Progress: {completed}/{total_targets} ({(completed/total_targets)*100:.1f}%) | "
                    f"Hits: {len(master_hits)} (+{new_hits}) | Rate: {rate:.1f} targets/s",
                    end="\r",
                    flush=True,
                )

    except KeyboardInterrupt:
        print("\n[WARN] Execution interrupted by user. Saving checkpoints and exiting safely...", file=sys.stderr)
    finally:
        out_fh.flush()
        pot_fh.flush()
        os.fsync(out_fh.fileno())
        os.fsync(pot_fh.fileno())
        out_fh.close()
        pot_fh.close()
        checkpoint_file.write_text(
            json.dumps({"completed": list(completed_indices), "updated_at": datetime.now(timezone.utc).isoformat()}),
            encoding="utf-8",
        )

    elapsed_total = time.perf_counter() - t0
    print(f"\n[INFO] GPU pipeline finished in {elapsed_total:.2f}s.")
    print(f"[INFO] Total verified hits in potfile: {len(master_hits)} -> {hc_outfile}")
    return 0


# ==============================================================================
# 6. Cryptographic Verification Command
# ==============================================================================

def verify_hits(hc_outfile: Path, spec_path: Path) -> int:
    """Verifies discovered hits against the target dataset using PBKDF2-HMAC-SHA256."""
    if not hc_outfile.exists():
        print(f"[ERROR] Hits file '{hc_outfile}' does not exist.", file=sys.stderr)
        return 1

    iterations, salt, entries = load_evm_spec(spec_path)
    target_set = set(entries)
    salt_bytes = salt.encode("utf-8")

    hits = [line.strip() for line in hc_outfile.read_text(encoding="utf-8", errors="replace").splitlines() if line.strip()]
    print(f"[INFO] Verifying {len(hits)} hit(s) against {len(target_set)} target entries (PBKDF2 iters={iterations:,})...")

    valid_count = 0
    for line in hits:
        # Extract candidate address from hashcat line: hash:candidate or candidate
        candidate = line.split(":")[-1].strip().lower()
        if not candidate:
            continue
        computed = hashlib.pbkdf2_hmac("sha256", candidate.encode("ascii"), salt_bytes, iterations).hex().lower()
        if computed in target_set:
            valid_count += 1
            print(f"  [VALID] {candidate} -> {computed}")
        else:
            print(f"  [INVALID] {candidate} does not match any entry in {spec_path}!")

    print(f"[INFO] Verification complete: {valid_count}/{len(hits)} hit(s) cryptographically confirmed.")
    return 0 if valid_count == len(hits) else 1


# ==============================================================================
# 7. CLI Argument Parsing & Entry Point
# ==============================================================================

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="SOTA RTX Multi-Worker GPU EVM Forensic Pipeline (Lock-Free & Checkpointed)"
    )
    sub = p.add_subparsers(dest="command", required=True)

    # 1. run command
    run = sub.add_parser("run", help="Run RTX multi-worker GPU pipeline")
    run.add_argument("inputs", nargs="+", help="Candidate wallet/address files (CSV, TSV, TXT, GZ)")
    run.add_argument("--targets", default="evm.json", help="Path to evm.json spec (default: evm.json)")
    run.add_argument("--clean-wordlist", default="wallets_normalized.txt", help="Normalized output wordlist path")
    run.add_argument("--reuse-wordlist", action="store_true", help="Reuse existing normalized wordlist if present")
    run.add_argument("--hc-outfile", default="hashcat_hits.txt", help="Output hits file (default: hashcat_hits.txt)")
    run.add_argument("--potfile", default="ill_bloom_evm.potfile", help="Master potfile path (default: ill_bloom_evm.potfile)")
    run.add_argument("--hashcat-bin", default="hashcat", help="Hashcat executable name or path (default: hashcat)")
    run.add_argument("-w", "--workload", type=int, default=3, choices=[1, 2, 3, 4], help="Hashcat workload profile (default: 3)")
    run.add_argument("-d", "--backend-devices", default="1", help="Hashcat GPU device IDs, comma-separated (e.g. '1' or '1,2')")
    run.add_argument("--gpu-workers", type=int, default=4, help="Concurrent Hashcat GPU worker processes (default: 4)")
    run.add_argument("--allow-bare-hex", action="store_true", help="Accept 40-character hex addresses without '0x'")
    run.add_argument("--strict-format", action="store_true", help="Strictly require 1 address per line without dirty text recovery")
    run.add_argument("--dedup-mode", choices=["bloom", "exact", "none"], default="bloom", help="Deduplication engine (default: bloom)")
    run.add_argument("--bloom-mb", type=int, default=256, help="Bloom filter RAM allocation in MB (default: 256)")

    # 2. normalize command
    norm = sub.add_parser("normalize", help="Pre-process, normalize and deduplicate candidate addresses")
    norm.add_argument("inputs", nargs="+", help="Candidate wallet/address files")
    norm.add_argument("--out", "-o", default="wallets_normalized.txt", help="Output normalized wordlist")
    norm.add_argument("--allow-bare-hex", action="store_true", help="Accept 40-character hex addresses without '0x'")
    norm.add_argument("--strict-format", action="store_true", help="Disable inline regex dirty extraction")
    norm.add_argument("--dedup-mode", choices=["bloom", "exact", "none"], default="bloom", help="Dedup mode")
    norm.add_argument("--bloom-mb", type=int, default=256, help="Bloom MB")

    # 3. verify command
    ver = sub.add_parser("verify", help="Cryptographically verify cracked hits against evm.json")
    ver.add_argument("--hits", default="hashcat_hits.txt", help="Path to hits file (default: hashcat_hits.txt)")
    ver.add_argument("--targets", default="evm.json", help="Path to evm.json specification")

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "run":
        return run_rtx_multi_worker_pipeline(args)
    elif args.command == "normalize":
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        print(f"[INFO] Streaming and normalizing candidate addresses -> {out_p}")
        with open(out_p, "wt", encoding="utf-8", newline="\n") as fh:
            total, emitted, skipped, dups = stream_normalized_addresses(
                [Path(p) for p in args.inputs],
                fh,
                allow_bare_hex=args.allow_bare_hex,
                extract_dirty=not args.strict_format,
                dedup_mode=args.dedup_mode,
                bloom_mb=args.bloom_mb,
            )
        print(f"[INFO] Normalization finished: {emitted:,} unique addresses written (read {total:,}, dups {dups:,}).")
        return 0
    elif args.command == "verify":
        return verify_hits(Path(args.hits), Path(args.targets))

    return 1


if __name__ == "__main__":
    sys.exit(main())
