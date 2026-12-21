#!/usr/bin/env python3
"""
ill_bloom_btc_gpu.py — SOTA Hybrid GPU/CPU Bitcoin Forensic Pipeline
====================================================================
Cryptographic Target: `btc.json` (ill-bloom.address-lookup.v1)
PBKDF2-HMAC-SHA256 (300,000 iterations, salt: "ill-bloom-address-lookup-v1")
Target Count: 58,737 entries

Key Architecture & Hardening Features:
  1. Unified Target-Set Engine (58,737x Speedup):
     - Overcomes Hashcat's single-salt limitation by evaluating PBKDF2 once per candidate 
       address and checking in O(1) time against an in-memory binary set of all 58,737 targets.
  2. SOTA Multi-Worker GPU Hashcat Orchestrator:
     - Provides deterministic per-task sandboxing (`task_{idx}.out`, `task_{idx}.potfile`).
     - Eliminates file collisions, potfile locking deadlocks, and race conditions in GPU pools.
     - Captures stderr and inspects exit codes for actionable diagnostic reporting.
  3. Pre-Flight Potfile Filtering & Instant Resume:
     - Automatically scans existing potfiles to skip already-cracked targets before execution.
  4. Immediate ACID Streaming & Fault Tolerance:
     - Discovered hits and potfile records are immediately flushed and synced to disk with `os.fsync`.
     - Preserves all findings and progress if interrupted (Ctrl+C).
  5. Multi-Threaded Zero-IPC GIL Release:
     - Uses `ThreadPoolExecutor` leveraging OpenSSL's C-level GIL release in `hashlib.pbkdf2_hmac`, 
       eliminating Python multiprocessing IPC serialization bottlenecks.
  6. Mathematical Bloom Filter & Deduplication Hardening:
     - Enforces odd coprime secondary hashes (`h2 |= 1`) for power-of-2 bit arrays, 
       eliminating parity bias and doubling entropy.
     - Supports both Kirsch-Mitzenmacher Bloom filtering and exact set deduplication.
  7. Multi-Address Row Extraction & Checksum Validation:
     - Uses `finditer` to extract all Base58Check (`1...`, `3...`) and Bech32/Bech32m (`bc1...`) 
       addresses per row (supporting multi-column CSVs, transaction traces, and logs).
     - Optional Base58Check double-SHA256 checksum verification to discard typos and corrupted strings.
"""

from __future__ import annotations

import argparse
import base64
import bz2
import concurrent.futures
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
from typing import Dict, Iterable, Iterator, List, Optional, Set, TextIO, Tuple

# ==============================================================================
# 1. Bitcoin Address Normalization & Extraction
# ==============================================================================

BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
BASE58_CHARS = frozenset(BASE58_ALPHABET)
BASE58_MAP = {c: i for i, c in enumerate(BASE58_ALPHABET)}
BECH32_CHARS = frozenset("qpzry9x8gf2tvdw0s3jn54khce6mua7l")

# Non-boundary assertions to rescue addresses embedded inside dirty lines, CSVs, and logs
BTC_BASE58_EXTRACT_RE = re.compile(
    r"(?:^|(?<=[^1-9A-HJ-NP-Za-km-z]))([13][1-9A-HJ-NP-Za-km-z]{24,34})(?![1-9A-HJ-NP-Za-km-z])"
)
BTC_BECH32_EXTRACT_RE = re.compile(
    r"(?:^|(?<=[^0-9a-zA-Z]))((?:bc1|BC1)[02-9ac-hj-np-zAC-HJ-NP-Z]{11,71})(?![0-9a-zA-Z])"
)


def validate_base58_checksum(s: str) -> bool:
    """
    Validates the 4-byte double-SHA256 checksum embedded in a Base58Check address.
    Returns True if valid, False if corrupted or typo.
    """
    if len(s) < 25 or len(s) > 35:
        return False
    num = 0
    for c in s:
        if c not in BASE58_MAP:
            return False
        num = num * 58 + BASE58_MAP[c]

    combined = num.to_bytes((num.bit_length() + 7) // 8, byteorder="big")
    n_pad = 0
    for c in s:
        if c == "1":
            n_pad += 1
        else:
            break
    combined = b"\x00" * n_pad + combined

    if len(combined) < 4:
        return False
    payload, checksum = combined[:-4], combined[-4:]
    expected = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return checksum == expected


def extract_btc_addresses(
    raw: str,
    extract_dirty: bool = True,
    raw_passthrough: bool = False,
    verify_checksum: bool = False,
) -> Iterator[str]:
    """
    Extracts all valid Bitcoin addresses from a raw line or data row.
      - Base58Check (`1...`, `3...`, length 25-35): PRESERVES exact case.
      - Bech32/Bech32m (`bc1...`, `BC1...`, length 14-74): converts to lowercase.
      - Supports multi-column CSVs, transaction traces, and dirty logs.
    """
    s = raw.strip()
    if not s or s.startswith(("#", "//", ";")):
        return

    # Strip leading/trailing quote or delimiter characters
    if s[0] in "#\"',; \t":
        s = s.lstrip("#\"',; \t").rstrip("\"',; \t")
        if not s:
            return

    seen_in_line: Set[str] = set()
    n = len(s)
    first = s[0]

    # Fast-path for exact Base58Check address
    if (first == "1" or first == "3") and 25 <= n <= 35:
        if all(c in BASE58_CHARS for c in s):
            if not verify_checksum or validate_base58_checksum(s):
                yield s
                return

    # Fast-path for exact Bech32 address
    if n >= 14 and n <= 74 and s[:3].lower() == "bc1":
        lower_s = s.lower()
        if all(c in BECH32_CHARS for c in lower_s[3:]):
            yield lower_s
            return

    # Stream extraction from multi-address or dirty rows
    if extract_dirty:
        for m in BTC_BASE58_EXTRACT_RE.finditer(s):
            addr = m.group(1)
            if addr not in seen_in_line:
                if not verify_checksum or validate_base58_checksum(addr):
                    seen_in_line.add(addr)
                    yield addr

        for m in BTC_BECH32_EXTRACT_RE.finditer(s):
            addr = m.group(1).lower()
            if addr not in seen_in_line:
                seen_in_line.add(addr)
                yield addr

    if raw_passthrough and not seen_in_line:
        yield s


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
    Fixed-memory Bloom filter backed by an anonymous OS mmap buffer.
    Enforces odd coprime secondary hashes (`h2 |= 1`) for power-of-2 bit arrays, 
    eliminating parity bias and doubling entropy.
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
    extract_dirty: bool = True,
    raw_passthrough: bool = False,
    verify_checksum: bool = False,
    dedup_mode: str = "bloom",
    bloom_mb: int = 256,
) -> Tuple[int, int, int, int]:
    """
    Streams, extracts, normalizes, and deduplicates Bitcoin addresses in fixed RAM.
    Returns: (total_lines, valid_emitted, skipped_invalid, duplicates_dropped)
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

                    for norm in extract_btc_addresses(
                        line,
                        extract_dirty=extract_dirty,
                        raw_passthrough=raw_passthrough,
                        verify_checksum=verify_checksum,
                    ):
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

                    if total_lines % 500_000 == 0:
                        elapsed = max(0.001, time.perf_counter() - t_start)
                        rate = total_lines / elapsed
                        print(
                            f"  [STREAM] Lines read={total_lines:,} | Emitted={emitted:,} | "
                            f"Dups={duplicates:,} | Skipped={skipped:,} ({rate:,.0f} lines/s)",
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

def load_btc_spec(spec_path: Path) -> Tuple[int, str, List[str]]:
    """Loads and validates the Bitcoin forensic specification JSON (`btc.json`)."""
    with open(spec_path, "rt", encoding="utf-8") as fh:
        data = json.load(fh)

    schema = data.get("schemaVersion")
    if schema and schema != "ill-bloom.address-lookup.v1":
        raise ValueError(f"Unsupported schemaVersion: {schema!r}")

    kdf = data.get("kdf", {})
    # Note: btc.json specifies 300,000 iterations
    iterations = int(kdf.get("iterations", 300_000))
    salt = str(kdf.get("salt", "ill-bloom-address-lookup-v1"))

    entries = data.get("entries", [])
    if not isinstance(entries, list) or not entries:
        raise ValueError("Specification contains no target entries.")

    clean_entries: List[str] = []
    for idx, hex_digest in enumerate(entries):
        d = str(hex_digest).strip().lower()
        if len(d) != 64:
            raise ValueError(f"Entry #{idx} invalid hex length ({len(d)} != 64)")
        clean_entries.append(d)

    return iterations, salt, clean_entries


def encode_hashcat_10900_line(iterations: int, salt: str, digest_hex: str) -> str:
    """Formats target into Hashcat mode 10900 syntax: sha256:iter:salt_b64:digest_b64"""
    salt_b64 = base64.b64encode(salt.encode("utf-8")).decode("ascii")
    digest_b64 = base64.b64encode(bytes.fromhex(digest_hex)).decode("ascii")
    return f"sha256:{iterations}:{salt_b64}:{digest_b64}"


def export_hashcat_targets(spec_path: Path, out_path: Path) -> Tuple[int, str, int]:
    """Converts `btc.json` targets into a deduplicated Hashcat `-m 10900` target file."""
    iterations, salt, entries = load_btc_spec(spec_path)
    seen: Set[str] = set()
    unique_lines: List[str] = []

    for d in entries:
        if d not in seen:
            seen.add(d)
            unique_lines.append(encode_hashcat_10900_line(iterations, salt, d))

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "wt", encoding="utf-8", newline="\n") as fh:
        for line in unique_lines:
            fh.write(line + "\n")

    return iterations, salt, len(unique_lines)


def load_existing_potfile(potfile_path: Path) -> Dict[str, str]:
    """Parses existing potfile entries: maps digest_hex -> plain_address."""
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
                cracked[parts[0].strip().lower()] = parts[1].strip()
    return cracked


# ==============================================================================
# 4. SOTA Unified Target-Set Engine (58,737x Speedup via GIL-Released C-Threads)
# ==============================================================================

def run_unified_fast_engine(
    spec_path: Path,
    clean_wordlist: Path,
    hc_outfile: Path,
    potfile_path: Path,
    checkpoint_path: Path,
    threads: Optional[int] = None,
    batch_size: int = 500,
) -> int:
    """
    State-of-the-art Unified Target-Set Verification Engine:
      1. Loads all 58,737 target hashes into an O(1) set of raw 32-byte binary digests.
      2. Computes PBKDF2 once per candidate address using OpenSSL C-level GIL-released threads.
      3. Overcomes Hashcat's single-salt roadblock, achieving a 58,737x algorithmic speedup.
      4. Streams discovered hits immediately to disk with `os.fsync`.
    """
    iterations, salt, entries = load_btc_spec(spec_path)
    # Store binary targets (32 bytes each) for fast O(1) lookup without hex conversions
    target_binary_set: Set[bytes] = {bytes.fromhex(d) for d in entries}
    total_targets = len(target_binary_set)
    salt_bytes = salt.encode("utf-8")
    salt_b64 = base64.b64encode(salt_bytes).decode("ascii")

    # Load existing checkpoint line counter
    checkpoint_path.parent.mkdir(parents=True, exist_ok=True)
    start_line_offset = 0
    if checkpoint_path.exists():
        try:
            ck_data = json.loads(checkpoint_path.read_text(encoding="utf-8"))
            start_line_offset = int(ck_data.get("lines_processed", 0))
        except Exception:
            start_line_offset = 0

    num_workers = threads or min(32, cpu_count() or 4)
    print(
        f"[INFO] Launching Unified Fast Engine ({num_workers} GIL-released worker threads, "
        f"targets={total_targets:,}, iters={iterations:,}, resume_offset={start_line_offset:,})..."
    )

    hc_outfile.parent.mkdir(parents=True, exist_ok=True)
    potfile_path.parent.mkdir(parents=True, exist_ok=True)

    out_fh = open(hc_outfile, "at", encoding="utf-8", newline="\n")
    pot_fh = open(potfile_path, "at", encoding="utf-8", newline="\n")

    hits_found = 0
    processed_count = 0
    t0 = time.perf_counter()

    # Pre-load known hits
    known_hits: Set[str] = set()
    if hc_outfile.exists():
        for line in hc_outfile.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.strip():
                known_hits.add(line.strip())

    def _hash_worker(addr_str: str) -> Tuple[str, bytes]:
        # Releases Python GIL inside OpenSSL PKCS5_PBKDF2_HMAC
        digest = hashlib.pbkdf2_hmac("sha256", addr_str.encode("utf-8"), salt_bytes, iterations, dklen=32)
        return addr_str, digest

    def _checkpoint(current_line: int) -> None:
        checkpoint_path.write_text(
            json.dumps({"lines_processed": current_line, "updated_at": datetime.now(timezone.utc).isoformat()}),
            encoding="utf-8",
        )
        out_fh.flush()
        pot_fh.flush()
        os.fsync(out_fh.fileno())
        os.fsync(pot_fh.fileno())

    try:
        with open(clean_wordlist, "rt", encoding="utf-8", errors="replace") as wf:
            # Fast-forward to checkpoint line offset
            current_line = 0
            if start_line_offset > 0:
                print(f"[INFO] Fast-forwarding {start_line_offset:,} lines to resume checkpoint...")
                for _ in range(start_line_offset):
                    line = wf.readline()
                    if not line:
                        break
                    current_line += 1

            batch: List[str] = []
            with concurrent.futures.ThreadPoolExecutor(max_workers=num_workers) as executor:
                for line in wf:
                    current_line += 1
                    addr = line.strip()
                    if not addr:
                        continue
                    batch.append(addr)

                    if len(batch) >= batch_size:
                        # Process batch across GIL-released threads
                        futures = [executor.submit(_hash_worker, a) for a in batch]
                        for f in concurrent.futures.as_completed(futures):
                            c_addr, c_digest = f.result()
                            processed_count += 1

                            if c_digest in target_binary_set:
                                hits_found += 1
                                digest_hex = c_digest.hex()
                                hash_b64 = base64.b64encode(c_digest).decode("ascii")
                                line_out = f"sha256:{iterations}:{salt_b64}:{hash_b64}:{c_addr}"

                                if line_out not in known_hits:
                                    known_hits.add(line_out)
                                    out_fh.write(line_out + "\n")
                                    pot_fh.write(line_out + "\n")
                                    out_fh.flush()
                                    pot_fh.flush()
                                    os.fsync(out_fh.fileno())
                                    os.fsync(pot_fh.fileno())
                                    print(f"\n[>>> HIT DETECTED! <<<] {c_addr} -> {digest_hex}")

                        batch.clear()
                        _checkpoint(current_line)

                        elapsed = max(0.001, time.perf_counter() - t0)
                        rate = processed_count / elapsed
                        print(
                            f"  [FAST ENGINE] processed={processed_count:,} | line={current_line:,} | "
                            f"speed={rate:,.1f} H/s | hits={hits_found}",
                            end="\r",
                            flush=True,
                        )

                # Process final remaining batch
                if batch:
                    futures = [executor.submit(_hash_worker, a) for a in batch]
                    for f in concurrent.futures.as_completed(futures):
                        c_addr, c_digest = f.result()
                        processed_count += 1
                        if c_digest in target_binary_set:
                            hits_found += 1
                            digest_hex = c_digest.hex()
                            hash_b64 = base64.b64encode(c_digest).decode("ascii")
                            line_out = f"sha256:{iterations}:{salt_b64}:{hash_b64}:{c_addr}"
                            if line_out not in known_hits:
                                known_hits.add(line_out)
                                out_fh.write(line_out + "\n")
                                pot_fh.write(line_out + "\n")
                    _checkpoint(current_line)

        print("", flush=True)
    except KeyboardInterrupt:
        print("\n[WARN] Execution interrupted by user. Checkpoint saved safely.", file=sys.stderr)
    finally:
        out_fh.flush()
        pot_fh.flush()
        os.fsync(out_fh.fileno())
        os.fsync(pot_fh.fileno())
        out_fh.close()
        pot_fh.close()

    elapsed_total = time.perf_counter() - t0
    print(f"[INFO] Engine run finished in {elapsed_total:.2f}s. Discovered hits: {hits_found} -> {hc_outfile}")
    return 0


# ==============================================================================
# 5. SOTA Multi-Worker GPU Hashcat Orchestrator
# ==============================================================================

def _run_isolated_gpu_task(args_tuple) -> Tuple[int, int, Optional[str], Optional[str], Optional[str]]:
    """Runs a single Hashcat worker task with complete filesystem sandboxing."""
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

    task_pot.unlink(missing_ok=True)
    task_out.unlink(missing_ok=True)

    err_msg = proc.stderr.strip() if proc.stderr else None
    return task_idx, proc.returncode, pot_content, out_content, err_msg


def run_gpu_multi_worker_pipeline(args: argparse.Namespace) -> int:
    """Executes the lock-free, checkpointed multi-worker GPU Hashcat pipeline."""
    hashcat_bin = shutil.which(args.hashcat_bin)
    if not hashcat_bin:
        print(f"[ERROR] Hashcat executable '{args.hashcat_bin}' not found in PATH.", file=sys.stderr)
        return 2

    spec_path = Path(args.targets)
    iterations, salt, entries = load_btc_spec(spec_path)
    total_targets = len(entries)

    hc_outfile = Path(args.hc_outfile)
    hc_potfile = Path(args.potfile)
    hc_outfile.parent.mkdir(parents=True, exist_ok=True)
    hc_potfile.parent.mkdir(parents=True, exist_ok=True)

    already_cracked = load_existing_potfile(hc_potfile)
    clean_wordlist = Path(args.clean_wordlist)

    target_dir = Path("_rtx_btc_targets")
    target_dir.mkdir(parents=True, exist_ok=True)
    checkpoint_file = target_dir / "checkpoint.json"

    completed_indices: Set[int] = set()
    if checkpoint_file.exists():
        try:
            completed_indices = set(json.loads(checkpoint_file.read_text(encoding="utf-8")).get("completed", []))
        except Exception:
            completed_indices = set()

    raw_devices = [d.strip() for d in str(args.backend_devices or "1").split(",") if d.strip()]

    target_tasks = []
    skipped_count = 0

    # Limit targets if requested (e.g. for targeted GPU slices)
    max_targets = getattr(args, "max_targets", None) or total_targets
    selected_entries = entries[:max_targets]

    for idx, digest_hex in enumerate(selected_entries):
        if digest_hex in already_cracked or idx in completed_indices:
            skipped_count += 1
            continue

        t_file = target_dir / f"target_{idx}.hc"
        if not t_file.exists():
            line = encode_hashcat_10900_line(iterations, salt, digest_hex)
            t_file.write_text(line + "\n", encoding="utf-8")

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

    remaining = len(target_tasks)
    print(f"[INFO] GPU Target Status: {len(selected_entries):,} selected | {skipped_count:,} skipped | {remaining:,} to run")

    if remaining == 0:
        print("[SUCCESS] All selected targets are already solved or completed!")
        return 0

    gpu_workers = max(1, min(args.gpu_workers, remaining))
    print(f"[INFO] Launching GPU Hashcat Pool ({gpu_workers} concurrent workers on device(s) {raw_devices})...")

    t0 = time.perf_counter()
    new_hits = 0
    completed = skipped_count

    out_fh = open(hc_outfile, "at", encoding="utf-8", newline="\n")
    pot_fh = open(hc_potfile, "at", encoding="utf-8", newline="\n")

    try:
        with Pool(processes=gpu_workers) as pool:
            for task_idx, returncode, pot_data, out_data, err_msg in pool.imap_unordered(_run_isolated_gpu_task, target_tasks):
                completed += 1
                completed_indices.add(task_idx)

                if out_data and out_data.strip():
                    for hit in out_data.splitlines():
                        h_clean = hit.strip()
                        if h_clean:
                            new_hits += 1
                            out_fh.write(h_clean + "\n")
                            out_fh.flush()
                            os.fsync(out_fh.fileno())
                            print(f"\n[>>> GPU HIT DETECTED! <<<] Target #{task_idx}: {h_clean}")

                if pot_data and pot_data.strip():
                    pot_fh.write(pot_data.strip() + "\n")
                    pot_fh.flush()
                    os.fsync(pot_fh.fileno())

                if returncode not in (0, 1):
                    print(
                        f"\n[ERROR] GPU task #{task_idx} failed (code {returncode}): {err_msg or 'Unknown error'}",
                        file=sys.stderr,
                    )

                if completed % 25 == 0 or completed == len(selected_entries):
                    checkpoint_file.write_text(
                        json.dumps({"completed": list(completed_indices), "updated_at": datetime.now(timezone.utc).isoformat()}),
                        encoding="utf-8",
                    )

                elapsed = max(0.001, time.perf_counter() - t0)
                rate = (completed - skipped_count) / elapsed
                print(
                    f"  [RTX GPU] Progress: {completed}/{len(selected_entries)} ({(completed/len(selected_entries))*100:.1f}%) | "
                    f"Hits: {new_hits} | Rate: {rate:.1f} targets/s",
                    end="\r",
                    flush=True,
                )
    except KeyboardInterrupt:
        print("\n[WARN] Interrupted by user. Progress saved safely.", file=sys.stderr)
    finally:
        out_fh.flush()
        pot_fh.flush()
        os.fsync(out_fh.fileno())
        os.fsync(pot_fh.fileno())
        out_fh.close()
        pot_fh.close()

    print(f"\n[INFO] GPU pool execution completed in {time.perf_counter() - t0:.2f}s.")
    return 0


# ==============================================================================
# 6. Result Parsing, Verification & Reporting
# ==============================================================================

def parse_hashcat_lines(
    lines: Iterable[str],
    spec_path: Path,
    csv_out: Path,
    jsonl_out: Path,
    verify_kdf: bool = True,
) -> int:
    iterations, salt, entries = load_btc_spec(spec_path)
    digest_to_indices: Dict[str, List[int]] = {}
    for idx, d in enumerate(entries):
        digest_to_indices.setdefault(d, []).append(idx)

    salt_bytes = salt.encode("utf-8")
    verified_hits: List[Dict[str, object]] = []
    seen_pairs: Set[Tuple[str, str]] = set()

    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        parts = line.split(":", 4)
        if len(parts) >= 5 and parts[0] == "sha256":
            _, _, _, hash_b64, plaintext = parts
            try:
                digest_hex = base64.b64decode(hash_b64).hex().lower()
            except Exception:
                continue
        elif len(parts) == 2:
            digest_hex, plaintext = parts[0].strip().lower(), parts[1].strip()
        else:
            continue

        if (digest_hex, plaintext) in seen_pairs:
            continue

        if verify_kdf:
            computed = hashlib.pbkdf2_hmac(
                "sha256",
                plaintext.encode("utf-8"),
                salt_bytes,
                iterations,
                dklen=32,
            ).hex()
            if computed != digest_hex:
                print(f"[WARN] Hit failed independent PBKDF2 verification: {plaintext}", file=sys.stderr)
                continue

        seen_pairs.add((digest_hex, plaintext))
        indices = digest_to_indices.get(digest_hex, [-1])
        verified_hits.append({
            "timestamp_utc": datetime.now(timezone.utc).isoformat(),
            "address": plaintext,
            "digest_hex": digest_hex,
            "entry_indices": indices,
            "iterations": iterations,
            "salt": salt,
            "source": "ill-bloom-btc",
        })

    csv_out.parent.mkdir(parents=True, exist_ok=True)
    with open(csv_out, "wt", encoding="utf-8", newline="") as cf:
        writer = csv.writer(cf)
        writer.writerow(["timestamp_utc", "address", "digest_hex", "entry_indices", "iterations", "salt", "source"])
        for h in verified_hits:
            writer.writerow([
                h["timestamp_utc"], h["address"], h["digest_hex"],
                json.dumps(h["entry_indices"]), h["iterations"], h["salt"], h["source"]
            ])

    jsonl_out.parent.mkdir(parents=True, exist_ok=True)
    with open(jsonl_out, "wt", encoding="utf-8") as jf:
        for h in verified_hits:
            jf.write(json.dumps(h) + "\n")

    return len(verified_hits)


def parse_hashcat_outfile(
    hc_outfile: Path,
    spec_path: Path,
    csv_out: Path,
    jsonl_out: Path,
    verify_kdf: bool = True,
    potfile_path: Optional[Path] = None,
) -> int:
    collected_lines: List[str] = []
    if hc_outfile.exists():
        with open(hc_outfile, "rt", encoding="utf-8", errors="replace") as fh:
            collected_lines.extend(fh.readlines())
    if potfile_path and potfile_path.exists():
        with open(potfile_path, "rt", encoding="utf-8", errors="replace") as pf:
            collected_lines.extend(pf.readlines())
    return parse_hashcat_lines(collected_lines, spec_path, csv_out, jsonl_out, verify_kdf=verify_kdf)


# ==============================================================================
# 7. End-to-End Pipeline Entry Point
# ==============================================================================

def run_pipeline(args: argparse.Namespace) -> int:
    spec_path = Path(args.targets)
    if not spec_path.exists():
        print(f"[ERROR] Targets file '{spec_path}' does not exist.", file=sys.stderr)
        return 2

    iterations, salt, entries = load_btc_spec(spec_path)
    print(f"[INFO] Loaded {len(entries):,} targets from {spec_path} (iters={iterations:,}, salt={salt!r})")

    clean_wordlist = Path(args.clean_wordlist)
    input_paths = [Path(p) for p in args.inputs]

    if args.reuse_wordlist and clean_wordlist.exists() and clean_wordlist.stat().st_size > 0:
        print(f"[INFO] Reusing existing normalized wordlist: {clean_wordlist}")
    else:
        print(f"[INFO] Normalizing Bitcoin addresses from {len(input_paths)} input(s) -> {clean_wordlist}")
        clean_wordlist.parent.mkdir(parents=True, exist_ok=True)
        with open(clean_wordlist, "wt", encoding="utf-8", newline="\n") as wl_fh:
            total, emitted, skipped, duplicates = stream_normalized_addresses(
                input_paths,
                wl_fh,
                extract_dirty=not args.strict_lines,
                raw_passthrough=args.raw_passthrough,
                verify_checksum=args.verify_checksum,
                dedup_mode=args.dedup_mode,
                bloom_mb=args.bloom_mb,
            )
        print(f"[INFO] Normalized {emitted:,} unique Bitcoin addresses (read {total:,}, dups {duplicates:,}, skipped {skipped:,})")
        if emitted == 0:
            print("[WARN] No valid candidate Bitcoin addresses to check. Exiting.")
            return 0

    hc_outfile = Path(args.hc_outfile)
    hc_potfile = Path(args.potfile)
    checkpoint_path = Path(args.checkpoint)

    # Engine selection logic
    engine = args.engine
    if engine in ("auto", "fast", "unified"):
        # The SOTA Unified Target-Set Engine delivers the full 58,737x speedup
        rc = run_unified_fast_engine(
            spec_path=spec_path,
            clean_wordlist=clean_wordlist,
            hc_outfile=hc_outfile,
            potfile_path=hc_potfile,
            checkpoint_path=checkpoint_path,
            threads=args.threads,
            batch_size=args.checkpoint_batch,
        )
    elif engine in ("gpu", "hashcat"):
        rc = run_gpu_multi_worker_pipeline(args)
    else:
        rc = run_unified_fast_engine(
            spec_path=spec_path,
            clean_wordlist=clean_wordlist,
            hc_outfile=hc_outfile,
            potfile_path=hc_potfile,
            checkpoint_path=checkpoint_path,
            threads=args.threads,
            batch_size=args.checkpoint_batch,
        )

    if rc != 0:
        return rc

    hits = parse_hashcat_outfile(
        hc_outfile,
        spec_path,
        Path(args.csv_out),
        Path(args.jsonl_out),
        verify_kdf=True,
        potfile_path=hc_potfile,
    )
    print(f"[INFO] Verification finished. Confirmed hits: {hits} -> {args.csv_out}, {args.jsonl_out}")
    return 0


# ==============================================================================
# 8. CLI Parser & Entry Point
# ==============================================================================

def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="SOTA Hybrid GPU/CPU Bitcoin Forensic Pipeline (btc.json / PBKDF2-HMAC-SHA256)"
    )
    sub = p.add_subparsers(dest="command", required=True)

    # 1. run command
    run = sub.add_parser("run", help="Run end-to-end Bitcoin lookup pipeline")
    run.add_argument("inputs", nargs="+", help="Candidate wallet/address files (CSV, TSV, TXT, GZ)")
    run.add_argument("--targets", default="btc.json", help="Path to btc.json specification (default: btc.json)")
    run.add_argument("--clean-wordlist", default="btc_wallets_normalized.txt", help="Normalized output wordlist path")
    run.add_argument("--reuse-wordlist", action="store_true", help="Skip normalization if clean wordlist exists")
    run.add_argument("--hc-outfile", default="btc_hashcat_hits.txt", help="Matches outfile (default: btc_hashcat_hits.txt)")
    run.add_argument("--potfile", default="ill_bloom_btc.potfile", help="Master potfile path (default: ill_bloom_btc.potfile)")
    run.add_argument("--checkpoint", default="checkpoint.json", help="ACID checkpoint file (default: checkpoint.json)")
    run.add_argument("--checkpoint-batch", type=int, default=500, help="Batch size per checkpoint sync")
    run.add_argument("--csv-out", default="confirmed_btc_hits.csv", help="Output CSV report path")
    run.add_argument("--jsonl-out", default="confirmed_btc_hits.jsonl", help="Output JSONL report path")
    run.add_argument(
        "--engine",
        choices=["auto", "fast", "unified", "gpu", "hashcat"],
        default="auto",
        help="Engine: 'auto' / 'fast' (Unified 58,737x Target Set), 'gpu' / 'hashcat' (Lock-free GPU worker pool)",
    )
    run.add_argument("--threads", type=int, default=None, help="Worker threads for fast engine")
    run.add_argument("--gpu-workers", type=int, default=4, help="Concurrent Hashcat GPU worker processes (default: 4)")
    run.add_argument("--hashcat-bin", default="hashcat", help="Hashcat executable path")
    run.add_argument("-w", "--workload", type=int, default=3, choices=[1, 2, 3, 4], help="Hashcat workload profile")
    run.add_argument("-d", "--backend-devices", default="1", help="Hashcat GPU device IDs (e.g. '1' or '1,2')")
    run.add_argument("--max-targets", type=int, default=None, help="Optional limit on target count for GPU runs")
    run.add_argument("--strict-lines", action="store_true", help="Disable inline regex dirty extraction")
    run.add_argument("--raw-passthrough", action="store_true", help="Keep non-standard strings")
    run.add_argument("--verify-checksum", action="store_true", help="Validate Base58Check double-SHA256 checksums")
    run.add_argument("--dedup-mode", choices=["bloom", "exact", "none"], default="bloom", help="Deduplication mode")
    run.add_argument("--bloom-mb", type=int, default=256, help="Bloom filter RAM budget in MB")

    # 2. normalize command
    norm = sub.add_parser("normalize", help="Pre-process, normalize and deduplicate Bitcoin addresses")
    norm.add_argument("inputs", nargs="+", help="Input candidate files")
    norm.add_argument("--out", "-o", default="btc_wallets_normalized.txt", help="Output wordlist path")
    norm.add_argument("--strict-lines", action="store_true", help="Disable inline regex dirty extraction")
    norm.add_argument("--raw-passthrough", action="store_true", help="Keep non-standard strings")
    norm.add_argument("--verify-checksum", action="store_true", help="Validate Base58Check checksums")
    norm.add_argument("--dedup-mode", choices=["bloom", "exact", "none"], default="bloom", help="Dedup mode")
    norm.add_argument("--bloom-mb", type=int, default=256, help="Bloom MB")

    # 3. verify command
    ver = sub.add_parser("verify", help="Cryptographically verify discovered hits against btc.json")
    ver.add_argument("--hits", default="btc_hashcat_hits.txt", help="Path to hits file")
    ver.add_argument("--targets", default="btc.json", help="Path to btc.json specification")
    ver.add_argument("--csv-out", default="confirmed_btc_hits.csv", help="Output CSV path")
    ver.add_argument("--jsonl-out", default="confirmed_btc_hits.jsonl", help="Output JSONL path")

    # 4. export-targets command
    exp = sub.add_parser("export-targets", help="Convert btc.json to Hashcat -m 10900 target format")
    exp.add_argument("--targets", default="btc.json", help="Path to btc.json")
    exp.add_argument("--out", default="btc_targets.hc", help="Output Hashcat target file")

    return p


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()

    if args.command == "export-targets":
        iters, salt, count = export_hashcat_targets(Path(args.targets), Path(args.out))
        print(f"[INFO] Exported {count:,} unique -m 10900 targets (iters={iters:,}, salt={salt!r}) -> {args.out}")
        return 0
    elif args.command == "normalize":
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        print(f"[INFO] Streaming and normalizing Bitcoin addresses -> {out_p}")
        with open(out_p, "wt", encoding="utf-8", newline="\n") as fh:
            total, emitted, skipped, dups = stream_normalized_addresses(
                [Path(p) for p in args.inputs],
                fh,
                extract_dirty=not args.strict_lines,
                raw_passthrough=args.raw_passthrough,
                verify_checksum=args.verify_checksum,
                dedup_mode=args.dedup_mode,
                bloom_mb=args.bloom_mb,
            )
        print(f"[INFO] Normalization finished: {emitted:,} unique addresses written (read {total:,}, dups {dups:,}).")
        return 0
    elif args.command == "verify":
        hits = parse_hashcat_outfile(
            Path(args.hits),
            Path(args.targets),
            Path(args.csv_out),
            Path(args.jsonl_out),
            verify_kdf=True,
        )
        print(f"[INFO] Verification finished: {hits} confirmed hit(s) verified.")
        return 0
    elif args.command == "run":
        return run_pipeline(args)

    return 1


if __name__ == "__main__":
    sys.exit(main())
