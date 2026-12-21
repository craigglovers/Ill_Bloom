#!/usr/bin/env python3
"""
filter_wallets.py - State-of-the-Art Ethereum (& Bitcoin) Address Filter & Validator

High-performance, multi-process streaming pipeline designed to process 200M+ row TSV/CSV datasets.
Supports both 42-char ('0x' prefixed) and 40-char (raw unprefixed) Ethereum addresses,
with full EIP-55 Keccak-256 mixed-case checksum verification and auto '0x' normalization.
"""

import sys
import os
import time
import argparse
import hashlib
import subprocess
from typing import Iterator, List, Optional, Tuple

# ==============================================================================
# KECCAK-256 ENGINE (C-EXTENSION WITH PURE-PYTHON FALLBACK)
# ==============================================================================

_KECCAK_BACKEND = "pure-python"

try:
    from Crypto.Hash import keccak as _c_keccak
    def keccak256(data: bytes) -> bytes:
        return _c_keccak.new(data=data, digest_bits=256).digest()
    _KECCAK_BACKEND = "pycryptodome (C-extension)"
except ImportError:
    try:
        from eth_hash.auto import keccak as keccak256
        _KECCAK_BACKEND = "eth-hash"
    except ImportError:
        _RC = (
            0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
            0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
            0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
            0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
            0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
            0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
        )
        _ROT = (
            0,  1,  62, 28, 27, 36, 44, 6,  55, 20, 3,  10, 43, 25, 39, 41,
            45, 15, 21, 8,  18, 2,  61, 56, 14
        )
        _PI = (
            0,  6,  12, 18, 24, 3,  9,  10, 16, 22, 1,  7,  13, 19, 20, 4,
            5,  11, 17, 23, 2,  8,  14, 15, 21
        )
        _MASK64 = 0xFFFFFFFFFFFFFFFF

        def keccak256(data: bytes) -> bytes:
            padded = bytearray(data)
            padded.append(0x01)
            while len(padded) < 136:
                padded.append(0x00)
            padded[135] ^= 0x80

            S = [int.from_bytes(padded[i * 8:(i + 1) * 8], "little") for i in range(17)] + [0] * 8
            B = [0] * 25

            for rc in _RC:
                C0 = S[0] ^ S[5] ^ S[10] ^ S[15] ^ S[20]
                C1 = S[1] ^ S[6] ^ S[11] ^ S[16] ^ S[21]
                C2 = S[2] ^ S[7] ^ S[12] ^ S[17] ^ S[22]
                C3 = S[3] ^ S[8] ^ S[13] ^ S[18] ^ S[23]
                C4 = S[4] ^ S[9] ^ S[14] ^ S[19] ^ S[24]

                D0 = C4 ^ (((C1 << 1) | (C1 >> 63)) & _MASK64)
                D1 = C0 ^ (((C2 << 1) | (C2 >> 63)) & _MASK64)
                D2 = C1 ^ (((C3 << 1) | (C3 >> 63)) & _MASK64)
                D3 = C2 ^ (((C4 << 1) | (C4 >> 63)) & _MASK64)
                D4 = C3 ^ (((C0 << 1) | (C0 >> 63)) & _MASK64)

                for i in range(0, 25, 5):
                    S[i] ^= D0
                    S[i + 1] ^= D1
                    S[i + 2] ^= D2
                    S[i + 3] ^= D3
                    S[i + 4] ^= D4

                for i in range(25):
                    r = _ROT[i]
                    v = S[i]
                    B[_PI[i]] = ((v << r) | (v >> (64 - r))) & _MASK64 if r else v

                for i in range(0, 25, 5):
                    b0, b1, b2, b3, b4 = B[i], B[i + 1], B[i + 2], B[i + 3], B[i + 4]
                    S[i]     = b0 ^ ((~b1) & b2)
                    S[i + 1] = b1 ^ ((~b2) & b3)
                    S[i + 2] = b2 ^ ((~b3) & b4)
                    S[i + 3] = b3 ^ ((~b4) & b0)
                    S[i + 4] = b4 ^ ((~b0) & b1)

                S[0] ^= rc

            return b"".join(S[i].to_bytes(8, "little") for i in range(4))


# ==============================================================================
# CRYPTOGRAPHIC & CHARSET CONSTANTS
# ==============================================================================

# Ethereum Hex Lookup Table:
#  -1 = Invalid char, 0 = Digit ('0'-'9'), 1 = Lower ('a'-'f'), 2 = Upper ('A'-'F')
ETH_CHAR_TYPE = [-1] * 256
for _c in b"0123456789":
    ETH_CHAR_TYPE[_c] = 0
for _c in b"abcdef":
    ETH_CHAR_TYPE[_c] = 1
for _c in b"ABCDEF":
    ETH_CHAR_TYPE[_c] = 2

# Base58 lookup table (Bitcoin)
B58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_MAP = [-1] * 256
for _i, _c in enumerate(B58_ALPHABET):
    B58_MAP[_c] = _i

# Bech32 lookup table (Bitcoin)
BECH32_CHARSET = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BECH32_MAP = [-1] * 256
for _i, _c in enumerate(BECH32_CHARSET):
    BECH32_MAP[_c] = _i

BECH32_CONST = 1
BECH32M_CONST = 0x2BC830A3


# ==============================================================================
# ETHEREUM & BITCOIN VALIDATION ROUTINES
# ==============================================================================

def validate_eth_address(addr: bytes, strict_eip55: bool = False) -> bool:
    """
    Validates both 42-byte ('0x' + 40 hex) AND 40-byte (raw 40 hex) Ethereum addresses.
    - All-lowercase or all-uppercase: Valid unless strict_eip55 is True.
    - Mixed-case: Enforces full EIP-55 Keccak-256 checksum verification.
    """
    length = len(addr)
    if length == 42:
        if addr[0] != 0x30 or addr[1] not in (0x78, 0x58):  # Must start with '0x' or '0X'
            return False
        body = addr[2:]
    elif length == 40:
        body = addr
    else:
        return False

    has_lower = False
    has_upper = False

    for b in body:
        t = ETH_CHAR_TYPE[b]
        if t < 0:
            return False
        elif t == 1:
            has_lower = True
        elif t == 2:
            has_upper = True

    # Uniform case (all-lowercase, all-uppercase, or all-digits) -> Fast-path valid!
    if not (has_lower and has_upper):
        if strict_eip55 and (has_lower or has_upper):
            pass
        else:
            return True

    # Mixed-case (or strict EIP-55): Verify EIP-55 Checksum via Keccak-256
    digest = keccak256(body.lower())

    for i in range(40):
        t = ETH_CHAR_TYPE[body[i]]
        if t > 0:
            byte_val = digest[i >> 1]
            nibble = (byte_val >> 4) if (i & 1) == 0 else (byte_val & 0x0F)
            if (nibble >= 8 and t != 2) or (nibble < 8 and t != 1):
                return False

    return True


def validate_base58check(addr: bytes, allow_testnet: bool = False) -> bool:
    length = len(addr)
    if length < 26 or length > 35:
        return False

    first = addr[0]
    if first == 0x31:
        expected_ver = 0x00
    elif first == 0x33:
        expected_ver = 0x05
    elif allow_testnet and first in (0x6D, 0x6E):
        expected_ver = 0x6F
    elif allow_testnet and first == 0x32:
        expected_ver = 0xC4
    else:
        return False

    num = 0
    pad = 0
    counting_pad = True
    for b in addr:
        v = B58_MAP[b]
        if v < 0:
            return False
        num = num * 58 + v
        if counting_pad:
            if b == 0x31:
                pad += 1
            else:
                counting_pad = False

    try:
        raw = num.to_bytes(25 - pad, byteorder="big")
    except (OverflowError, ValueError):
        return False

    if pad:
        raw = b"\x00" * pad + raw

    if len(raw) != 25 or raw[0] != expected_ver:
        return False

    payload = raw[:21]
    checksum = raw[21:]
    computed_chk = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]
    return checksum == computed_chk


def validate_bech32_bc(addr: bytes, allow_testnet: bool = False) -> bool:
    length = len(addr)
    if length < 14 or length > 90:
        return False

    if addr.startswith(b"bc1"):
        hrp_prefix_len = 3
        chk = 1
        chk = ((chk & 0x1FFFFFF) << 5) ^ 3
        chk = ((chk & 0x1FFFFFF) << 5) ^ 3
        chk = ((chk & 0x1FFFFFF) << 5)
        chk = ((chk & 0x1FFFFFF) << 5) ^ 2
        chk = ((chk & 0x1FFFFFF) << 5) ^ 3
    elif allow_testnet and addr.startswith(b"tb1"):
        hrp_prefix_len = 3
        chk = 1
        chk = ((chk & 0x1FFFFFF) << 5) ^ 3
        chk = ((chk & 0x1FFFFFF) << 5) ^ 3
        chk = ((chk & 0x1FFFFFF) << 5)
        chk = ((chk & 0x1FFFFFF) << 5) ^ 20
        chk = ((chk & 0x1FFFFFF) << 5) ^ 2
    else:
        return False

    first_val = -1
    for c in addr[hrp_prefix_len:]:
        v = BECH32_MAP[c]
        if v < 0:
            return False
        if first_val < 0:
            first_val = v
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        if b & 1:  chk ^= 0x3B6A57B2
        if b & 2:  chk ^= 0x26508E6D
        if b & 4:  chk ^= 0x1EA119FA
        if b & 8:  chk ^= 0x3D4233DD
        if b & 16: chk ^= 0x2A1462B3

    if first_val == 0:
        if length not in (42, 62):
            return False
        return chk == BECH32_CONST
    elif 1 <= first_val <= 16:
        if first_val == 1 and length != 62:
            return False
        return chk == BECH32M_CONST

    return False


def validate_btc_address(addr: bytes, allow_testnet: bool = False) -> bool:
    first = addr[0] if addr else 0
    if first in (0x31, 0x33) or (allow_testnet and first in (0x32, 0x6D, 0x6E)):
        return validate_base58check(addr, allow_testnet)
    elif addr.startswith(b"bc1") or (allow_testnet and addr.startswith(b"tb1")):
        return validate_bech32_bc(addr, allow_testnet)
    return False


def validate_any_address(addr: bytes, allow_testnet: bool = False, strict_eip55: bool = False) -> bool:
    if not addr:
        return False
    if len(addr) in (40, 42) and validate_eth_address(addr, strict_eip55):
        return True
    return validate_btc_address(addr, allow_testnet)


# ==============================================================================
# WORKER PROCESS FUNCTION
# ==============================================================================

_WORKER_VALIDATOR = None
_WORKER_DELIM: Optional[bytes] = None
_WORKER_PREPEND_0X: bool = True

def _init_worker(delim: Optional[bytes], chain: str, allow_testnet: bool, strict_eip55: bool, prepend_0x: bool):
    global _WORKER_VALIDATOR, _WORKER_DELIM, _WORKER_PREPEND_0X
    _WORKER_DELIM = delim
    _WORKER_PREPEND_0X = prepend_0x
    if chain == "eth":
        _WORKER_VALIDATOR = lambda a: validate_eth_address(a, strict_eip55)
    elif chain == "btc":
        _WORKER_VALIDATOR = lambda a: validate_btc_address(a, allow_testnet)
    else:
        _WORKER_VALIDATOR = lambda a: validate_any_address(a, allow_testnet, strict_eip55)


def _process_chunk(lines: List[bytes]) -> Tuple[bytes, bytes, int, int]:
    delim = _WORKER_DELIM
    val_fn = _WORKER_VALIDATOR
    prepend_0x = _WORKER_PREPEND_0X
    valid_addrs = []
    invalid_addrs = []
    valid_count = 0
    invalid_count = 0

    if delim is None:
        # Auto-whitespace mode: handles both TABs (\t) and multiple spaces seamlessly
        for line in lines:
            parts = line.split(None, 1)
            if not parts:
                continue
            addr = parts[0]
            if val_fn(addr):
                if prepend_0x and len(addr) == 40:
                    addr = b"0x" + addr
                valid_addrs.append(addr)
                valid_count += 1
            else:
                invalid_addrs.append(addr)
                invalid_count += 1
    else:
        # Explicit delimiter mode (e.g. ',' for CSV)
        for line in lines:
            if not line:
                continue
            idx = line.find(delim)
            addr = line[:idx].strip() if idx != -1 else line.strip()

            if addr and val_fn(addr):
                if prepend_0x and len(addr) == 40:
                    addr = b"0x" + addr
                valid_addrs.append(addr)
                valid_count += 1
            else:
                invalid_addrs.append(addr if addr else line.strip())
                invalid_count += 1

    valid_payload = b"\n".join(valid_addrs) + b"\n" if valid_addrs else b""
    invalid_payload = b"\n".join(invalid_addrs) + b"\n" if invalid_addrs else b""
    return valid_payload, invalid_payload, valid_count, invalid_count


# ==============================================================================
# STREAMING & DECOMPRESSION
# ==============================================================================

def open_stream_reader(filepath: str):
    if filepath == "-" or filepath is None:
        return sys.stdin.buffer

    if filepath.endswith(".gz"):
        for cmd in (["pigz", "-dc", filepath], ["gzip", "-dc", filepath]):
            try:
                proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, bufsize=8 * 1024 * 1024)
                return proc.stdout
            except FileNotFoundError:
                continue
        import gzip
        return gzip.open(filepath, "rb")

    return open(filepath, "rb", buffering=8 * 1024 * 1024)


def chunk_generator(stream, lines_per_chunk: int = 50000) -> Iterator[List[bytes]]:
    first_line = stream.readline()
    if not first_line:
        return

    fl_lower = first_line.lower()
    is_header = (
        fl_lower.startswith(b"address") or
        fl_lower.startswith(b"#") or
        b"balance" in fl_lower or
        b"wallet" in fl_lower
    )

    current_chunk = []
    if not is_header:
        current_chunk.append(first_line)

    for line in stream:
        current_chunk.append(line)
        if len(current_chunk) >= lines_per_chunk:
            yield current_chunk
            current_chunk = []

    if current_chunk:
        yield current_chunk


# ==============================================================================
# PIPELINE CONTROLLER
# ==============================================================================

def main():
    parser = argparse.ArgumentParser(description="Filter 200M+ TSV/CSV addresses into valid and invalid outputs.")
    parser.add_argument("input", nargs="?", default="-", help="Input TSV/CSV file (supports .gz or '-' for stdin).")
    parser.add_argument("-o", "--output", default="wallets.txt", help="Output file for valid addresses (default: wallets.txt).")
    parser.add_argument("-i", "--invalids", default="invalids.txt", help="Output file for invalid addresses (default: invalids.txt).")
    parser.add_argument("--chain", default="eth", choices=["eth", "btc", "auto"], help="Blockchain address type to validate (default: eth).")
    parser.add_argument("--no-prepend-0x", action="store_true", help="Do NOT prepend '0x' to 40-char raw ETH addresses in output.")
    parser.add_argument("--strict-eip55", action="store_true", help="Reject all-lowercase/uppercase ETH addresses unless they match EIP-55.")
    parser.add_argument("-d", "--delimiter", default="whitespace", help="Column delimiter (default: 'whitespace' which handles both TAB and spaces; or pass ',' for CSV).")
    parser.add_argument("-u", "--unique", action="store_true", help="Deduplicate valid addresses (case-insensitive for ETH).")
    parser.add_argument("-w", "--workers", type=int, default=os.cpu_count() or 4, help="Worker processes.")
    parser.add_argument("-c", "--chunk-size", type=int, default=50000, help="Lines per chunk (default: 50,000).")
    parser.add_argument("--allow-testnet", action="store_true", help="Allow Bitcoin testnet addresses.")
    parser.add_argument("-q", "--quiet", action="store_true", help="Suppress progress updates.")

    args = parser.parse_args()
    delim_bytes = None if args.delimiter == "whitespace" else args.delimiter.encode("utf-8")
    prepend_0x = not args.no_prepend_0x

    t_start = time.time()
    last_report_time = t_start

    total_processed = 0
    total_valid = 0
    total_invalid = 0
    total_duplicates = 0
    seen_set = set() if args.unique else None

    reader = open_stream_reader(args.input)
    val_writer = sys.stdout.buffer if args.output == "-" else open(args.output, "wb", buffering=8 * 1024 * 1024)
    inv_writer = open(args.invalids, "wb", buffering=8 * 1024 * 1024) if args.invalids else None

    if not args.quiet:
        sys.stderr.write(
            f"[INIT] Chain: {args.chain.upper()} (40 & 42-char support) | Prepend '0x': {prepend_0x} | Workers: {args.workers}\n"
            f"[INIT] Input: {args.input}\n"
            f"[INIT] Valid Output: {args.output}\n"
            f"[INIT] Invalid Output: {args.invalids}\n"
        )
        sys.stderr.flush()

    import multiprocessing as mp

    try:
        with mp.Pool(
            processes=args.workers,
            initializer=_init_worker,
            initargs=(delim_bytes, args.chain, args.allow_testnet, args.strict_eip55, prepend_0x),
        ) as pool:
            chunk_iter = chunk_generator(reader, lines_per_chunk=args.chunk_size)

            for val_payload, inv_payload, v_cnt, inv_cnt in pool.imap(_process_chunk, chunk_iter, chunksize=1):
                total_processed += (v_cnt + inv_cnt)
                total_invalid += inv_cnt

                if inv_writer and inv_payload:
                    inv_writer.write(inv_payload)

                if not args.unique:
                    if val_payload:
                        val_writer.write(val_payload)
                    total_valid += v_cnt
                else:
                    if val_payload:
                        addrs = val_payload.rstrip(b"\n").split(b"\n")
                        batch_out = []
                        for addr in addrs:
                            if not addr:
                                continue
                            dedup_key = addr.lower() if len(addr) in (40, 42) else addr
                            if dedup_key not in seen_set:
                                seen_set.add(dedup_key)
                                batch_out.append(addr)
                                total_valid += 1
                            else:
                                total_duplicates += 1
                        if batch_out:
                            val_writer.write(b"\n".join(batch_out) + b"\n")

                now = time.time()
                if not args.quiet and (now - last_report_time >= 1.5):
                    elapsed = now - t_start
                    rate = total_processed / elapsed if elapsed > 0 else 0
                    sys.stderr.write(
                        f"\r[STATUS] Processed: {total_processed:>11,} lines | "
                        f"Valid: {total_valid:>11,} | "
                        f"Invalid: {total_invalid:>7,} | "
                        f"{rate:>9.0f} rows/s"
                    )
                    sys.stderr.flush()
                    last_report_time = now

    except KeyboardInterrupt:
        sys.stderr.write("\n[ABORT] Interrupted by user.\n")
        sys.exit(130)
    finally:
        if args.output != "-":
            val_writer.close()
        if inv_writer:
            inv_writer.close()
        if args.input != "-":
            try:
                reader.close()
            except Exception:
                pass

    t_end = time.time()
    total_time = max(t_end - t_start, 0.001)
    avg_rate = total_processed / total_time

    if not args.quiet:
        sys.stderr.write(
            f"\r[STATUS] Processed: {total_processed:>11,} lines | "
            f"Valid: {total_valid:>11,} | "
            f"Invalid: {total_invalid:>7,} | "
            f"{avg_rate:>9.0f} rows/s\n\n"
            f"========================= SUMMARY REPORT =========================\n"
            f"  Total Lines Processed : {total_processed:,}\n"
            f"  Valid Wallet Addresses: {total_valid:,}  -> saved to '{args.output}'\n"
            f"  Invalid / Corrupt Addrs: {total_invalid:,}  -> saved to '{args.invalids}'\n"
        )
        if args.unique:
            sys.stderr.write(f"  Duplicate Addrs Dropped: {total_duplicates:,}\n")
        sys.stderr.write(
            f"  Total Time Elapsed    : {total_time:.2f} seconds (~{total_time/60:.1f} minutes)\n"
            f"  Average Throughput    : {avg_rate:,.0f} rows/second\n"
            f"==================================================================\n"
        )
        sys.stderr.flush()

if __name__ == "__main__":
    main()