#!/usr/bin/env python3
"""
Ill Bloom High-Performance Cryptographic Forensic Auditor (CVE-2026-71851)
========================================================================
State-of-the-Art, Multi-Threaded PBKDF2-HMAC-SHA256 Address Verification Engine.

Target: Ill Bloom exposed cryptocurrency address datasets (Coinspect / CVE-2026-71851)
Cryptographic Spec:
    Algorithm:  PBKDF2-HMAC-SHA256
    Salt:       b"ill-bloom-address-lookup-v1"
    Iterations: 600,000
    Output:     32-byte raw digest (64-char hex string in btc.json)
"""

import os
import sys
import json
import csv
import time
import signal
import hashlib
import argparse
import threading
from queue import Queue, Empty
from typing import Set, Optional, List

# Cryptographic Constants
DEFAULT_SALT: bytes = b"ill-bloom-address-lookup-v1"
DEFAULT_ITERATIONS: int = 600_000
CHECKPOINT_INTERVAL_ITEMS: int = 50
STATUS_REFRESH_INTERVAL_SEC: float = 0.5


def normalize_to_bytes(val) -> bytes:
    """
    Bulletproof normalization of inputs to raw bytes.
    Prevents TypeError: '<' not supported between instances of 'bytes' and 'memoryview'.
    """
    if isinstance(val, memoryview):
        return val.tobytes()
    elif isinstance(val, (bytes, bytearray)):
        return bytes(val)
    elif isinstance(val, str):
        return val.encode('utf-8')
    raise TypeError(f"Cannot normalize object of type {type(val).__name__} to bytes")


def normalize_to_str(val) -> str:
    """Bulletproof normalization of inputs to UTF-8 string."""
    if isinstance(val, memoryview):
        return val.tobytes().decode('utf-8', errors='ignore')
    elif isinstance(val, (bytes, bytearray)):
        return bytes(val).decode('utf-8', errors='ignore')
    elif isinstance(val, str):
        return val
    return str(val)


def extract_clean_address(line: str) -> Optional[str]:
    """
    Extracts and validates candidate Bitcoin/crypto address from diverse file formats:
    - Raw address per line
    - CSV/TSV format (comma, semicolon, tab separated)
    - Lines with comments (# or //)
    """
    line = line.strip()
    if not line or line.startswith(('#', '//', ';')):
        return None

    # Handle comma/tab delimited files (e.g. address, balance)
    for delim in [',', '\t', ';', ' ']:
        if delim in line:
            parts = line.split(delim)
            for part in parts:
                clean_part = part.strip().strip('"\'')
                # Bitcoin addresses: Base58 (1, 3), Bech32 (bc1), Testnet (tb1, m, n, 2)
                if (clean_part.startswith(('1', '3', 'bc1', 'tb1', 'm', 'n', '2'))
                        and 26 <= len(clean_part) <= 90):
                    return clean_part

    token = line.strip().strip('"\'')
    if len(token) >= 20 and not token.startswith(('http', '{', '[')):
        return token

    return None


def hash_candidate_bytes(address_bytes: bytes, salt: bytes, iterations: int) -> bytes:
    """
    Computes PBKDF2-HMAC-SHA256. Releases GIL in CPython / OpenSSL.
    Returns raw 32-byte digest directly (zero intermediate hex string overhead).
    """
    return hashlib.pbkdf2_hmac('sha256', address_bytes, salt, iterations)


def find_default_file(candidates: List[str]) -> Optional[str]:
    """Finds the first existing file among given candidate names."""
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


class IllBloomAuditor:
    def __init__(
        self,
        targets_file: str,
        wallets_file: str,
        checkpoint_file: str = "checkpoint.log",
        hits_file: str = "confirmed_hits.csv",
        workers: Optional[int] = None,
        iterations: int = DEFAULT_ITERATIONS,
        salt: bytes = DEFAULT_SALT
    ):
        self.targets_file = targets_file
        self.wallets_file = wallets_file
        self.checkpoint_file = checkpoint_file
        self.hits_file = hits_file
        self.workers_count = workers if workers and workers > 0 else (os.cpu_count() or 4)
        self.iterations = iterations
        self.salt = normalize_to_bytes(salt)

        self.target_hashes: Set[bytes] = set()
        self.processed_addresses: Set[str] = set()

        self.work_queue: Queue = Queue(maxsize=self.workers_count * 16)
        self.result_queue: Queue = Queue()
        self.shutdown_event = threading.Event()

        # Telemetry
        self.total_candidates_estimated: Optional[int] = None
        self.processed_this_session = 0
        self.hits_found_this_session = 0
        self.start_time: float = 0.0

        # File handles
        self.hits_handle = None
        self.hits_writer = None
        self.checkpoint_handle = None

        self._setup_files()

    def _setup_files(self):
        """Prepares output file handles and writes headers safely."""
        hits_existed = os.path.exists(self.hits_file) and os.path.getsize(self.hits_file) > 0
        self.hits_handle = open(self.hits_file, "a", newline="", encoding="utf-8")
        self.hits_writer = csv.writer(self.hits_handle)
        if not hits_existed:
            self.hits_writer.writerow(["Address", "Derived_Hash_SHA256", "Timestamp_UTC"])
            self.hits_handle.flush()
            os.fsync(self.hits_handle.fileno())

        if not os.path.exists(self.checkpoint_file):
            open(self.checkpoint_file, "w", encoding="utf-8").close()
        self.checkpoint_handle = open(self.checkpoint_file, "a", encoding="utf-8")

    def load_targets(self):
        """
        Loads target hashes from JSON.
        Normalizes all entries into 32-byte raw binary representations.
        Cuts memory footprint by >60% and provides O(1) byte-level matching.
        """
        print(f"[*] Loading target hashes from '{self.targets_file}'...")
        if not os.path.isfile(self.targets_file):
            raise FileNotFoundError(f"Target hash file '{self.targets_file}' not found.")

        with open(self.targets_file, "r", encoding="utf-8") as f:
            data = json.load(f)

        entries = data.get("entries", [])
        if not entries and isinstance(data, list):
            entries = data

        binary_targets = set()
        for item in entries:
            norm_str = normalize_to_str(item).strip().lower()
            try:
                if len(norm_str) == 64:
                    binary_targets.add(bytes.fromhex(norm_str))
                else:
                    binary_targets.add(normalize_to_bytes(item))
            except ValueError:
                binary_targets.add(norm_str.encode("utf-8"))

        self.target_hashes = binary_targets
        print(f"[+] Successfully loaded {len(self.target_hashes):,} target hashes into RAM.")

    def load_checkpoints(self):
        """Loads completed addresses to support seamless crash/resumption."""
        print(f"[*] Checking checkpoint ledger '{self.checkpoint_file}'...")
        with open(self.checkpoint_file, "r", encoding="utf-8") as f:
            for line in f:
                addr = line.strip()
                if addr:
                    self.processed_addresses.add(addr)

        if self.processed_addresses:
            print(f"[+] Loaded {len(self.processed_addresses):,} previously audited addresses. Resuming run...")
        else:
            print("[+] Checkpoint ledger empty. Starting fresh audit run.")

    def _worker_loop(self):
        """Worker thread executing GIL-released PBKDF2-HMAC-SHA256 computations."""
        salt = self.salt
        iters = self.iterations

        while not self.shutdown_event.is_set():
            try:
                item = self.work_queue.get(timeout=0.1)
            except Empty:
                continue

            if item is None:
                self.work_queue.task_done()
                break

            addr_str, addr_bytes = item
            try:
                digest = hash_candidate_bytes(addr_bytes, salt, iters)
                is_hit = digest in self.target_hashes
                self.result_queue.put((addr_str, digest, is_hit, None))
            except Exception as e:
                self.result_queue.put((addr_str, None, False, e))
            finally:
                self.work_queue.task_done()

    def _feed_candidates(self):
        """Streams candidate wallet addresses directly from disk into the worker queue."""
        with open(self.wallets_file, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if self.shutdown_event.is_set():
                    break
                addr = extract_clean_address(line)
                if addr and addr not in self.processed_addresses:
                    addr_bytes = addr.encode("utf-8")
                    while not self.shutdown_event.is_set():
                        try:
                            self.work_queue.put((addr, addr_bytes), timeout=0.2)
                            break
                        except Exception:
                            continue

        for _ in range(self.workers_count):
            self.work_queue.put(None)

    def _drain_and_save(self, uncommitted_buffer: List[str]):
        """Atomically commits checkpoint ledger and syncs to physical disk."""
        if uncommitted_buffer:
            self.checkpoint_handle.write("\n".join(uncommitted_buffer) + "\n")
            self.checkpoint_handle.flush()
            os.fsync(self.checkpoint_handle.fileno())
            uncommitted_buffer.clear()

    def run(self):
        """Executes the high-concurrency audit pipeline with live telemetry."""
        if not os.path.isfile(self.wallets_file):
            raise FileNotFoundError(f"Candidate wallet file '{self.wallets_file}' not found.")

        self.load_targets()
        self.load_checkpoints()

        try:
            file_size_mb = os.path.getsize(self.wallets_file) / (1024 * 1024)
            if file_size_mb < 200:
                with open(self.wallets_file, "r", encoding="utf-8", errors="ignore") as f:
                    self.total_candidates_estimated = sum(1 for line in f if line.strip())
        except Exception:
            self.total_candidates_estimated = None

        print(f"[*] Starting audit engine utilizing {self.workers_count} concurrent compute threads...")
        print("    [Info] Press Ctrl+C at any time for clean buffer flush and safe shutdown.\n")

        self.start_time = time.time()
        workers: List[threading.Thread] = []
        for i in range(self.workers_count):
            t = threading.Thread(target=self._worker_loop, name=f"Worker-{i+1}", daemon=True)
            t.start()
            workers.append(t)

        feeder_thread = threading.Thread(target=self._feed_candidates, name="CandidateFeeder", daemon=True)
        feeder_thread.start()

        uncommitted_checkpoint_buffer: List[str] = []
        last_status_time = time.time()

        try:
            while True:
                workers_alive = any(t.is_alive() for t in workers)
                if not workers_alive and self.result_queue.empty():
                    break

                try:
                    addr_str, digest, is_hit, err = self.result_queue.get(timeout=0.2)
                except Empty:
                    continue

                if err is not None:
                    print(f"\n[!] Error auditing candidate '{addr_str}': {err}")
                    self.result_queue.task_done()
                    continue

                self.processed_this_session += 1
                self.processed_addresses.add(addr_str)
                uncommitted_checkpoint_buffer.append(addr_str)

                if is_hit:
                    self.hits_found_this_session += 1
                    digest_hex = digest.hex()
                    timestamp_utc = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                    print(f"\n{'='*70}\n[!!! CONFIRMED HIT !!!] Address: {addr_str}\n"
                          f"Derived Hash: {digest_hex}\n{'='*70}\n")
                    self.hits_writer.writerow([addr_str, digest_hex, timestamp_utc])
                    self.hits_handle.flush()
                    os.fsync(self.hits_handle.fileno())

                if len(uncommitted_checkpoint_buffer) >= CHECKPOINT_INTERVAL_ITEMS:
                    self._drain_and_save(uncommitted_checkpoint_buffer)

                # Real-time telemetry display
                now = time.time()
                if now - last_status_time >= STATUS_REFRESH_INTERVAL_SEC:
                    elapsed = max(now - self.start_time, 0.001)
                    rate = self.processed_this_session / elapsed
                    hits_str = f"Hits: {self.hits_found_this_session}" if self.hits_found_this_session > 0 else "Hits: 0"

                    if self.total_candidates_estimated and self.total_candidates_estimated > 0:
                        total_done = len(self.processed_addresses)
                        pct = min(100.0, (total_done / self.total_candidates_estimated) * 100.0)
                        remaining = max(0, self.total_candidates_estimated - total_done)
                        eta_sec = remaining / rate if rate > 0 else 0
                        eta_str = time.strftime("%H:%M:%S", time.gmtime(eta_sec))
                        status = (f"\r[*] Progress: {total_done:,}/{self.total_candidates_estimated:,} "
                                  f"({pct:5.1f}%) | Speed: {rate:6.1f} addr/s | {hits_str} | ETA: {eta_str}")
                    else:
                        status = (f"\r[*] Hashed: {self.processed_this_session:,} in session | "
                                  f"Speed: {rate:6.1f} addr/s | {hits_str} | Elapsed: {int(elapsed)}s")

                    sys.stdout.write(status)
                    sys.stdout.flush()
                    last_status_time = now

                self.result_queue.task_done()

        except KeyboardInterrupt:
            print("\n\n[!] Interrupt caught! Initiating graceful shutdown sequence...")
            self.shutdown_event.set()

        finally:
            self.shutdown_event.set()
            while not self.result_queue.empty():
                try:
                    addr_str, digest, is_hit, _ = self.result_queue.get_nowait()
                    if is_hit:
                        digest_hex = digest.hex()
                        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                        self.hits_writer.writerow([addr_str, digest_hex, ts])
                    uncommitted_checkpoint_buffer.append(addr_str)
                    self.result_queue.task_done()
                except Empty:
                    break

            self._drain_and_save(uncommitted_checkpoint_buffer)
            self._close_handles()

            elapsed_total = time.time() - self.start_time
            print(f"\n\n[+] Audit run completed in {elapsed_total:.2f} seconds.")
            print(f"    Total audited in session: {self.processed_this_session:,}")
            print(f"    Confirmed Hits logged:   {self.hits_found_this_session:,}")
            print(f"    Hits file:               {os.path.abspath(self.hits_file)}")
            print(f"    Checkpoint ledger:       {os.path.abspath(self.checkpoint_file)}")

    def _close_handles(self):
        """Flushes and closes all active file descriptors safely."""
        if self.hits_handle and not self.hits_handle.closed:
            self.hits_handle.flush()
            os.fsync(self.hits_handle.fileno())
            self.hits_handle.close()
        if self.checkpoint_handle and not self.checkpoint_handle.closed:
            self.checkpoint_handle.flush()
            os.fsync(self.checkpoint_handle.fileno())
            self.checkpoint_handle.close()


def main():
    parser = argparse.ArgumentParser(
        description="Ill Bloom State-of-the-Art PBKDF2 Address Audit Engine (CVE-2026-71851)"
    )
    parser.add_argument(
        "-w", "--wallets",
        dest="wallets_file",
        help="Path to candidate wallets file (defaults: wallets.txt, candidate_addresses.txt, candidates.txt)"
    )
    parser.add_argument(
        "-t", "--targets",
        dest="targets_file",
        help="Path to btc.json containing target PBKDF2 hashes (defaults: btc.json, target_hashes.json)"
    )
    parser.add_argument(
        "-c", "--checkpoint",
        default="checkpoint.log",
        help="Checkpoint ledger file for auto-resumption (default: checkpoint.log)"
    )
    parser.add_argument(
        "-o", "--output",
        default="confirmed_hits.csv",
        help="CSV file where confirmed hits will be secured (default: confirmed_hits.csv)"
    )
    parser.add_argument(
        "-j", "--threads",
        type=int,
        default=os.cpu_count() or 4,
        help=f"Number of parallel worker threads to utilize (default: {os.cpu_count() or 4})"
    )
    parser.add_argument(
        "--iterations",
        type=int,
        default=DEFAULT_ITERATIONS,
        help=f"PBKDF2 iteration count (Ill Bloom specification default: {DEFAULT_ITERATIONS:,})"
    )

    args = parser.parse_args()

    # Automatic file discovery if not specified via CLI
    wallets_path = args.wallets_file or find_default_file([
        "wallets.txt",
        "candidate_addresses.txt",
        "candidates.txt",
        "addresses.txt"
    ])
    if not wallets_path:
        print("[!] Error: No candidate wallet file found. Provide via -w or place 'wallets.txt' in folder.")
        sys.exit(1)

    targets_path = args.targets_file or find_default_file([
        "btc.json",
        "target_hashes.json",
        "targets.json"
    ])
    if not targets_path:
        print("[!] Error: Target hash file not found. Provide via -t or place 'btc.json' in folder.")
        sys.exit(1)

    print("=" * 70)
    print("  Ill Bloom Address Auditor - State-of-the-Art Forensic Matcher")
    print(f"  Target Ledger:     {targets_path}")
    print(f"  Candidate Wallets: {wallets_path}")
    print(f"  Worker Threads:    {args.threads}")
    print(f"  Iterations:        {args.iterations:,}")
    print("=" * 70)

    auditor = IllBloomAuditor(
        targets_file=targets_path,
        wallets_file=wallets_path,
        checkpoint_file=args.checkpoint,
        hits_file=args.output,
        workers=args.threads,
        iterations=args.iterations
    )

    def handle_signal(sig, frame):
        auditor.shutdown_event.set()

    signal.signal(signal.SIGINT, handle_signal)
    signal.signal(signal.SIGTERM, handle_signal)

    auditor.run()


if __name__ == "__main__":
    main()