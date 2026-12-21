#!/usr/bin/env python3
"""
TRON State Harvester — SOTA Pipeline for Extracting All Funded TRON Addresses.

Modes:
  1. snapshot-stream   Cross-platform (Windows/macOS/Linux) selective stream-extractor for
                       TRON Lite Fullnode snapshots. Downloads via a single HTTP connection
                       (per TRON mirror rules) and extracts ONLY `database/account` (+ `properties`),
                       skipping blocks and transactions on the fly.
  2. extract-db        Auto-discovers `account/CURRENT`, opens local RocksDB or LevelDB in
                       read-only mode, decodes `Protocol.Account` Protobuf wire format
                       (Liquid + Stake 1.0/2.0 + Unstaking + Rewards + optional TRC-10),
                       and writes Zstd Parquet, CSV(.gz), or JSONL(.gz).
  3. bq-discover       Discovers candidate TRX or TRC-20 holder addresses from Google BigQuery
                       (`bigquery-public-data.goog_blockchain_tron_mainnet_us`) with dry-run cost guard.
  4. multicall-verify  Verifies live TRX + TRC-20 balances via TRON Multicall3 (`aggregate3`) with
                       async pooling, multi-RPC rotation, binary-split fallback, and SQLite resume.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import gzip
import hashlib
import json
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import tarfile
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s | %(levelname)-7s | %(message)s",
    datefmt="%Y-%m-%d %H:%M:%S",
)
log = logging.getLogger("tron_harvester")

SUN_PER_TRX = 1_000_000
B58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
B58_MAP = {ch: i for i, ch in enumerate(B58_ALPHABET)}

# Official TRON Multicall3 contract: TEazPvZwDjDtFeJupyo7QunvnrnUjPH8ED
TRON_MULTICALL3_B58 = "TEazPvZwDjDtFeJupyo7QunvnrnUjPH8ED"
TRON_MULTICALL3_EVM = "0x32a4f47a74a6810bd0bf861cabab99656a75de9e"

# Official TRON USDT TRC-20 contract: TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t
TRON_USDT_EVM = "0xa614f803b6fd780986a42c78ec9c7f77e6ded13c"

# Official TRON Snapshot Mirrors (US RocksDB preferred for Tier 1 sequential scan speed)
OFFICIAL_MIRRORS = {
    "us-rocksdb": "http://35.197.17.205/",
    "us-leveldb": "http://34.86.86.229/",
    "sg-leveldb": "http://34.143.247.77/",
    "sg-leveldb-internal": "http://35.247.128.170/",
}

ACCOUNT_TYPE_MAP = {0: "Normal", 1: "AssetIssue", 2: "Contract"}

# ---------------------------------------------------------------------------
# TRON Address Conversion (Base58Check <-> 21-byte 0x41 <-> 20-byte 0x EVM)
# ---------------------------------------------------------------------------
def base58_encode(data: bytes) -> str:
    num = int.from_bytes(data, "big")
    chars: List[str] = []
    while num > 0:
        num, rem = divmod(num, 58)
        chars.append(B58_ALPHABET[rem])
    for b in data:
        if b == 0:
            chars.append("1")
        else:
            break
    return "".join(reversed(chars))


def tron_raw_to_base58(raw_addr: bytes) -> str:
    if len(raw_addr) == 20:
        raw_addr = b"\x41" + raw_addr
    chk = hashlib.sha256(hashlib.sha256(raw_addr).digest()).digest()[:4]
    return base58_encode(raw_addr + chk)


def tron_base58_to_evm_hex(addr: str) -> str:
    num = 0
    for ch in addr:
        num = num * 58 + B58_MAP[ch]
    raw = num.to_bytes(25, "big")
    payload, chk = raw[:-4], raw[-4:]
    if hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4] != chk:
        raise ValueError(f"Invalid Base58Check checksum: {addr}")
    if len(payload) != 21 or payload[0] != 0x41:
        raise ValueError(f"Not a TRON mainnet address: {addr}")
    return "0x" + payload[1:].hex()


def normalize_to_evm_hex(addr: str) -> str:
    a = addr.strip()
    if a.startswith("T") and len(a) == 34:
        return tron_base58_to_evm_hex(a)
    low = a.lower()
    if low.startswith("0x"):
        low = low[2:]
    if len(low) == 42 and low.startswith("41"):
        low = low[2:]
    if len(low) != 40:
        raise ValueError(f"Unrecognized TRON/EVM address format: {addr}")
    return "0x" + low


# ---------------------------------------------------------------------------
# Zero-Dependency Fast Protobuf Wire Decoder for TRON `Protocol.Account`
# Matches tronprotocol/protocol/core/Tron.proto
# ---------------------------------------------------------------------------
def _read_varint(buf: memoryview, pos: int) -> Tuple[int, int]:
    result = 0
    shift = 0
    while True:
        b = buf[pos]
        pos += 1
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7


def _to_int64(u: int) -> int:
    return u - (1 << 64) if (u & (1 << 63)) else u


def _skip_field(buf: memoryview, pos: int, wire_type: int) -> int:
    if wire_type == 0:
        _, pos = _read_varint(buf, pos)
        return pos
    if wire_type == 1:
        return pos + 8
    if wire_type == 2:
        ln, pos = _read_varint(buf, pos)
        return pos + ln
    if wire_type == 5:
        return pos + 4
    raise ValueError(f"Unsupported protobuf wire type: {wire_type}")


def _parse_frozen(buf: memoryview) -> int:
    pos, end = 0, len(buf)
    bal = 0
    while pos < end:
        tag, pos = _read_varint(buf, pos)
        fn, wt = tag >> 3, tag & 7
        if fn == 1 and wt == 0:
            v, pos = _read_varint(buf, pos)
            bal = _to_int64(v)
        else:
            pos = _skip_field(buf, pos, wt)
    return bal


def _parse_freeze_v2(buf: memoryview) -> int:
    pos, end = 0, len(buf)
    amt = 0
    while pos < end:
        tag, pos = _read_varint(buf, pos)
        fn, wt = tag >> 3, tag & 7
        if fn == 2 and wt == 0:
            v, pos = _read_varint(buf, pos)
            amt = _to_int64(v)
        else:
            pos = _skip_field(buf, pos, wt)
    return amt


def _parse_unfreeze_v2(buf: memoryview) -> int:
    pos, end = 0, len(buf)
    amt = 0
    while pos < end:
        tag, pos = _read_varint(buf, pos)
        fn, wt = tag >> 3, tag & 7
        if fn == 3 and wt == 0:
            v, pos = _read_varint(buf, pos)
            amt = _to_int64(v)
        else:
            pos = _skip_field(buf, pos, wt)
    return amt


def _parse_account_resource(buf: memoryview) -> Tuple[int, int, int]:
    pos, end = 0, len(buf)
    frozen_energy = 0
    delegated_v1_energy = 0
    delegated_v2_energy = 0
    while pos < end:
        tag, pos = _read_varint(buf, pos)
        fn, wt = tag >> 3, tag & 7
        if fn == 2 and wt == 2:
            ln, pos = _read_varint(buf, pos)
            frozen_energy += _parse_frozen(buf[pos : pos + ln])
            pos += ln
        elif fn == 5 and wt == 0:
            v, pos = _read_varint(buf, pos)
            delegated_v1_energy = _to_int64(v)
        elif fn == 10 and wt == 0:
            v, pos = _read_varint(buf, pos)
            delegated_v2_energy = _to_int64(v)
        else:
            pos = _skip_field(buf, pos, wt)
    return frozen_energy, delegated_v1_energy, delegated_v2_energy


def _parse_map_str_int64(buf: memoryview) -> Tuple[str, int]:
    pos, end = 0, len(buf)
    k, v = "", 0
    while pos < end:
        tag, pos = _read_varint(buf, pos)
        fn, wt = tag >> 3, tag & 7
        if fn == 1 and wt == 2:
            ln, pos = _read_varint(buf, pos)
            k = bytes(buf[pos : pos + ln]).decode("utf-8", errors="replace")
            pos += ln
        elif fn == 2 and wt == 0:
            raw_v, pos = _read_varint(buf, pos)
            v = _to_int64(raw_v)
        else:
            pos = _skip_field(buf, pos, wt)
    return k, v


@dataclass(slots=True)
class DecodedAccount:
    address_raw: bytes
    account_type: int
    liquid_sun: int
    staked_v1_sun: int
    staked_v2_sun: int
    unstaking_v2_sun: int
    allowance_sun: int
    trc10_assets: Dict[str, int]

    @property
    def total_sun(self) -> int:
        return (
            self.liquid_sun
            + self.staked_v1_sun
            + self.staked_v2_sun
            + self.unstaking_v2_sun
            + self.allowance_sun
        )


def decode_protocol_account(raw_val: bytes, parse_trc10: bool = False) -> DecodedAccount:
    mv = memoryview(raw_val)
    pos, end = 0, len(mv)

    acct_type = 0
    addr = b""
    balance = 0
    allowance = 0
    frozen_bw = 0
    delegated_v1_bw = 0
    tron_power_v1 = 0
    frozen_energy = 0
    delegated_v1_energy = 0
    delegated_v2_energy = 0
    frozen_v2 = 0
    unfrozen_v2 = 0
    delegated_v2_bw = 0
    trc10: Dict[str, int] = {}

    while pos < end:
        tag, pos = _read_varint(mv, pos)
        fn, wt = tag >> 3, tag & 7

        if fn == 2 and wt == 0:  # type
            acct_type, pos = _read_varint(mv, pos)
        elif fn == 3 and wt == 2:  # address (21 bytes 0x41...)
            ln, pos = _read_varint(mv, pos)
            addr = bytes(mv[pos : pos + ln])
            pos += ln
        elif fn == 4 and wt == 0:  # balance (liquid TRX in SUN)
            v, pos = _read_varint(mv, pos)
            balance = _to_int64(v)
        elif fn == 7 and wt == 2:  # repeated Frozen frozen (Stake 1.0 BW)
            ln, pos = _read_varint(mv, pos)
            frozen_bw += _parse_frozen(mv[pos : pos + ln])
            pos += ln
        elif fn == 11 and wt == 0:  # allowance (unclaimed SR/voter rewards)
            v, pos = _read_varint(mv, pos)
            allowance = _to_int64(v)
        elif fn == 26 and wt == 2:  # account_resource
            ln, pos = _read_varint(mv, pos)
            fe, d1e, d2e = _parse_account_resource(mv[pos : pos + ln])
            frozen_energy += fe
            delegated_v1_energy = d1e
            delegated_v2_energy = d2e
            pos += ln
        elif fn == 34 and wt == 2:  # repeated FreezeV2 frozenV2
            ln, pos = _read_varint(mv, pos)
            frozen_v2 += _parse_freeze_v2(mv[pos : pos + ln])
            pos += ln
        elif fn == 35 and wt == 2:  # repeated UnFreezeV2 unfrozenV2
            ln, pos = _read_varint(mv, pos)
            unfrozen_v2 += _parse_unfreeze_v2(mv[pos : pos + ln])
            pos += ln
        elif fn == 36 and wt == 0:  # delegated_frozenV2_balance_for_bandwidth
            v, pos = _read_varint(mv, pos)
            delegated_v2_bw = _to_int64(v)
        elif fn == 42 and wt == 0:  # delegated_frozen_balance_for_bandwidth
            v, pos = _read_varint(mv, pos)
            delegated_v1_bw = _to_int64(v)
        elif fn == 47 and wt == 2:  # tron_power (Stake 1.0)
            ln, pos = _read_varint(mv, pos)
            tron_power_v1 += _parse_frozen(mv[pos : pos + ln])
            pos += ln
        elif parse_trc10 and fn in (6, 56) and wt == 2:  # asset / assetV2
            ln, pos = _read_varint(mv, pos)
            ak, av = _parse_map_str_int64(mv[pos : pos + ln])
            if av > 0:
                trc10[ak] = trc10.get(ak, 0) + av
            pos += ln
        else:
            pos = _skip_field(mv, pos, wt)

    return DecodedAccount(
        address_raw=addr,
        account_type=acct_type,
        liquid_sun=max(0, balance),
        staked_v1_sun=max(0, frozen_bw + frozen_energy + tron_power_v1 + delegated_v1_bw + delegated_v1_energy),
        staked_v2_sun=max(0, frozen_v2 + delegated_v2_bw + delegated_v2_energy),
        unstaking_v2_sun=max(0, unfrozen_v2),
        allowance_sun=max(0, allowance),
        trc10_assets=trc10,
    )


# ---------------------------------------------------------------------------
# Subcommand 1: snapshot-stream (Cross-Platform Selective Stream Extractor)
# ---------------------------------------------------------------------------
class _CountingStream:
    """Wraps an HTTP/file binary stream to track compressed bytes read."""

    def __init__(self, raw_stream: Any) -> None:
        self.raw = raw_stream
        self.bytes_read = 0

    def read(self, n: int = -1) -> bytes:
        chunk = self.raw.read(n)
        if chunk:
            self.bytes_read += len(chunk)
        return chunk


def _is_gnu_tar(tar_bin: Optional[str]) -> bool:
    if not tar_bin or os.name == "nt":
        return False
    try:
        out = subprocess.check_output([tar_bin, "--version"], stderr=subprocess.STDOUT, text=True, timeout=5)
        return "GNU tar" in out
    except Exception:
        return False


def _normalize_tar_member(name: str) -> str:
    n = name.replace("\\", "/")
    while n.startswith("./"):
        n = n[2:]
    return n.lstrip("/")


def _should_extract_member(norm_name: str, include_trc10_store: bool) -> bool:
    targets = ("database/account/", "database/properties/")
    if include_trc10_store:
        targets = targets + ("database/account-asset/",)
    return any(norm_name.startswith(t) or f"/{t}" in norm_name for t in targets)


def resolve_account_db_dir(raw_path: str) -> Path:
    """Locate a valid RocksDB/LevelDB `account` directory containing `CURRENT`."""
    base = Path(raw_path).resolve()
    candidates = [
        base,
        base / "account",
        base / "database" / "account",
        base / "output-directory" / "database" / "account",
    ]
    for c in candidates:
        if (c / "CURRENT").is_file():
            return c

    if base.exists():
        for cur in base.rglob("CURRENT"):
            if cur.parent.name == "account" and cur.is_file():
                return cur.parent

    existing = [p.name for p in base.iterdir()] if base.exists() and base.is_dir() else []
    raise FileNotFoundError(
        f"No valid RocksDB/LevelDB 'account/CURRENT' found under: {base}\n"
        f"Contents found at {base}: {existing[:20]}\n"
        f"Fix: Re-run `snapshot-stream --engine python` so `database/account/CURRENT` and `*.sst` files are extracted."
    )


def _discover_latest_lite_snapshot_url(mirror_base: str) -> str:
    """Crawl mirror directory listing to find the latest LiteFullNode_output-directory.tgz."""
    log.info("Inspecting mirror index: %s", mirror_base)
    req = urllib.request.Request(mirror_base, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        html = resp.read().decode("utf-8", errors="replace")

    dirs = sorted(set(re.findall(r'href="(backup\d+/?)"', html)), reverse=True)
    if not dirs:
        if "LiteFullNode_output-directory.tgz" in html:
            return mirror_base.rstrip("/") + "/LiteFullNode_output-directory.tgz"
        raise RuntimeError(f"No backup directories found at {mirror_base}")

    for d in dirs[:5]:
        sub_url = mirror_base.rstrip("/") + "/" + d.lstrip("/")
        if not sub_url.endswith("/"):
            sub_url += "/"
        try:
            with urllib.request.urlopen(
                urllib.request.Request(sub_url, headers={"User-Agent": "Mozilla/5.0"}),
                timeout=15,
            ) as r2:
                sub_html = r2.read().decode("utf-8", errors="replace")
            if "LiteFullNode_output-directory.tgz" in sub_html:
                return sub_url + "LiteFullNode_output-directory.tgz"
        except Exception:
            continue

    raise RuntimeError(f"Could not find LiteFullNode_output-directory.tgz on {mirror_base}")


def _stream_extract_python(
    src_stream: Any,
    out_dir: Path,
    total_bytes: Optional[int],
    include_trc10_store: bool,
) -> Path:
    cs = _CountingStream(src_stream)
    extracted_files = 0
    extracted_bytes = 0
    skipped_entries = 0
    t0 = time.monotonic()
    last_log = t0

    with tarfile.open(fileobj=cs, mode="r|gz", bufsize=1024 * 1024) as tf:
        for member in tf:
            norm = _normalize_tar_member(member.name)
            # Path traversal guard (CVE-2025-4517 safe containment)
            if not norm or ".." in Path(norm).parts or norm.startswith("/"):
                tf.members.clear()
                continue

            if member.isfile() and _should_extract_member(norm, include_trc10_store):
                dest = (out_dir / norm).resolve()
                if os.path.commonpath([str(out_dir), str(dest)]) != str(out_dir):
                    tf.members.clear()
                    continue
                dest.parent.mkdir(parents=True, exist_ok=True)
                f_in = tf.extractfile(member)
                if f_in is not None:
                    with f_in, open(dest, "wb") as f_out:
                        while True:
                            buf = f_in.read(1024 * 1024)
                            if not buf:
                                break
                            f_out.write(buf)
                            extracted_bytes += len(buf)
                    extracted_files += 1
                    if dest.name in ("CURRENT", "IDENTITY") or extracted_files % 250 == 0:
                        log.info(
                            "Extracted [%d files | %.1f MB kept]: %s",
                            extracted_files,
                            extracted_bytes / (1024**2),
                            norm,
                        )
            else:
                skipped_entries += 1

            tf.members.clear()  # Prevent TarInfo memory accumulation on large archives

            now = time.monotonic()
            if now - last_log >= 5.0:
                dt = max(now - t0, 1e-6)
                mb_dl = cs.bytes_read / (1024**2)
                speed = mb_dl / dt
                if total_bytes and total_bytes > 0:
                    pct = (cs.bytes_read / total_bytes) * 100.0
                    eta_min = ((total_bytes - cs.bytes_read) / (1024**2) / max(speed, 0.01)) / 60.0
                    log.info(
                        "Stream progress: %.1f%% (%.1f / %.1f MB) | %.2f MB/s | ETA: %.1f min | Kept: %d | Skipped: %d",
                        pct,
                        mb_dl,
                        total_bytes / (1024**2),
                        speed,
                        eta_min,
                        extracted_files,
                        skipped_entries,
                    )
                else:
                    log.info(
                        "Stream progress: %.1f MB downloaded | %.2f MB/s | Kept: %d | Skipped: %d",
                        mb_dl,
                        speed,
                        extracted_files,
                        skipped_entries,
                    )
                last_log = now

    account_dir = resolve_account_db_dir(str(out_dir))
    sst_count = len(list(account_dir.glob("*.sst"))) + len(list(account_dir.glob("*.ldb")))
    log.info(
        "Verified extracted RocksDB/LevelDB account store at %s (%d SST/LDB table files).",
        account_dir,
        sst_count,
    )
    return account_dir


def cmd_snapshot_stream(args: argparse.Namespace) -> None:
    out_dir = Path(args.out_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    if os.name == "nt" and len(str(out_dir)) > 120:
        log.warning(
            "Windows path is long (%d chars); consider using a shorter --out-dir like C:\\tron_snap.",
            len(str(out_dir)),
        )

    if args.local_tgz:
        local_path = Path(args.local_tgz).resolve()
        if not local_path.is_file():
            raise FileNotFoundError(f"Local snapshot archive not found: {local_path}")
        total_bytes = local_path.stat().st_size
        log.info("Extracting ONLY account + properties from local archive: %s", local_path)
        if args.dry_run:
            return
        with open(local_path, "rb") as f:
            _stream_extract_python(f, out_dir, total_bytes, args.include_trc10_store)
        log.info("Selective account-state extraction complete!")
        return

    tgz_url = args.url if args.url else _discover_latest_lite_snapshot_url(OFFICIAL_MIRRORS[args.mirror])
    log.info("Resolved snapshot URL:\n  %s", tgz_url)
    log.info("Destination directory: %s", out_dir)

    tar_bin = shutil.which("tar")
    curl_bin = shutil.which("curl")
    use_gnu_tar = args.engine == "gnu-tar" or (args.engine == "auto" and _is_gnu_tar(tar_bin) and curl_bin is not None)

    if args.dry_run:
        log.info("[DRY-RUN] Mode: %s", "gnu-tar+curl" if use_gnu_tar else "python-streaming-tarfile")
        return

    if use_gnu_tar:
        assert curl_bin and tar_bin
        tar_patterns = [
            "*/database/account",
            "*/database/account/*",
            "*/database/properties",
            "*/database/properties/*",
        ]
        if args.include_trc10_store:
            tar_patterns.extend(["*/database/account-asset", "*/database/account-asset/*"])

        dl_cmd = [curl_bin, "-L", "--fail", "--retry", "5", "--retry-delay", "5", tgz_url]
        pigz_bin = shutil.which("pigz")
        tar_cmd = [tar_bin, "--use-compress-program", pigz_bin] if pigz_bin else [tar_bin, "-z"]
        tar_cmd.extend(["-xvf", "-", "-C", str(out_dir), "--wildcards", *tar_patterns])

        p_dl = subprocess.Popen(dl_cmd, stdout=subprocess.PIPE)
        p_tar = subprocess.Popen(tar_cmd, stdin=p_dl.stdout)
        assert p_dl.stdout is not None
        p_dl.stdout.close()
        tar_rc = p_tar.wait()
        dl_rc = p_dl.wait()
        if tar_rc != 0 or dl_rc != 0:
            raise RuntimeError(f"Stream extraction failed (curl rc={dl_rc}, tar rc={tar_rc}).")
        account_dir = resolve_account_db_dir(str(out_dir))
        sst_count = len(list(account_dir.glob("*.sst"))) + len(list(account_dir.glob("*.ldb")))
        log.info("Verified extracted account store at %s (%d SST/LDB table files).", account_dir, sst_count)
    else:
        log.info("Using Pure-Python cross-platform streaming extractor (single HTTP connection).")
        req = urllib.request.Request(tgz_url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=60) as resp:
            cl_hdr = resp.headers.get("Content-Length")
            total_bytes = int(cl_hdr) if cl_hdr and cl_hdr.isdigit() else None
            _stream_extract_python(resp, out_dir, total_bytes, args.include_trc10_store)

    log.info("Selective account-state extraction complete!")


# ---------------------------------------------------------------------------
# Subcommand 2: extract-db
# ---------------------------------------------------------------------------
def _detect_db_engine(db_path: Path) -> str:
    if any(db_path.glob("OPTIONS-*")) or (db_path / "IDENTITY").exists():
        return "rocksdb"
    if any(db_path.glob("*.ldb")):
        return "leveldb"
    if any(db_path.glob("*.sst")):
        return "rocksdb"
    return "leveldb"


def _iter_kv_store(db_path: Path, engine: str) -> Iterator[Tuple[bytes, bytes]]:
    if engine == "rocksdb":
        try:
            from rocksdict import AccessType, Options, Rdict, ReadOptions
        except ImportError as exc:
            raise RuntimeError("Install `rocksdict` to read RocksDB snapshots: pip install rocksdict") from exc

        opt = Options(raw_mode=True)
        db = Rdict(str(db_path), options=opt, access_type=AccessType.read_only())
        try:
            try:
                ro = ReadOptions()
                ro.fill_cache(False)
                it = db.items(read_opt=ro)
            except TypeError:
                it = db.items()
            for k, v in it:
                yield bytes(k), bytes(v)
        finally:
            db.close()
    elif engine == "leveldb":
        try:
            import plyvel
        except ImportError as exc:
            raise RuntimeError("Install `plyvel` to read LevelDB snapshots: pip install plyvel") from exc

        db = plyvel.DB(str(db_path), create_if_missing=False)
        try:
            for k, v in db.iterator():
                yield bytes(k), bytes(v)
        finally:
            db.close()
    else:
        raise ValueError(f"Unknown DB engine: {engine}")


def _read_snapshot_height(db_root: Path) -> Optional[int]:
    """Read latest_block_header_number from `database/properties` if present."""
    props_dir = db_root / "properties"
    if not (props_dir / "CURRENT").is_file():
        return None
    try:
        props_engine = _detect_db_engine(props_dir)
        for k, v in _iter_kv_store(props_dir, props_engine):
            if k == b"latest_block_header_number" and len(v) == 8:
                return int.from_bytes(v, "big", signed=False)
            if k == b"latest_block_header_number":
                try:
                    return int(v.decode("utf-8"))
                except Exception:
                    pass
    except Exception as exc:
        log.warning("Could not read block height from properties DB: %s", exc)
    return None


class PartitionedOutputWriter:
    """Streams records to Zstd Parquet parts, CSV(.gz), or JSONL(.gz)."""

    def __init__(
        self,
        out_path: Path,
        fmt: str,
        chunk_rows: int = 500_000,
        include_trc10: bool = False,
    ) -> None:
        self.out_path = out_path
        self.fmt = fmt
        self.chunk_rows = chunk_rows
        self.include_trc10 = include_trc10
        self.part_idx = 0
        self.total_written = 0
        self.buf: List[Dict[str, Any]] = []
        self._text_file = None
        self._csv_writer = None

        if self.fmt == "parquet":
            try:
                import pyarrow as pa  # noqa: F401
                import pyarrow.parquet as pq  # noqa: F401
            except ImportError as exc:
                raise RuntimeError("Install `pyarrow` for Parquet output: pip install pyarrow") from exc
            self.out_path.mkdir(parents=True, exist_ok=True)
        elif self.fmt in ("csv", "jsonl"):
            self.out_path.parent.mkdir(parents=True, exist_ok=True)
            if self.out_path.suffix.lower() == ".gz":
                self._text_file = gzip.open(self.out_path, "wt", encoding="utf-8", newline="")
            else:
                self._text_file = open(self.out_path, "wt", encoding="utf-8", newline="")
            if self.fmt == "csv":
                cols = [
                    "address_b58",
                    "address_evm",
                    "account_type",
                    "liquid_sun",
                    "staked_v1_sun",
                    "staked_v2_sun",
                    "unstaking_v2_sun",
                    "allowance_sun",
                    "total_sun",
                    "total_trx",
                ]
                if self.include_trc10:
                    cols.append("trc10_json")
                self._csv_writer = csv.DictWriter(self._text_file, fieldnames=cols)
                self._csv_writer.writeheader()
        else:
            raise ValueError(f"Unsupported output format: {self.fmt}")

    def add(self, row: Dict[str, Any]) -> None:
        self.buf.append(row)
        if len(self.buf) >= self.chunk_rows:
            self.flush()

    def flush(self) -> None:
        if not self.buf:
            return
        if self.fmt == "parquet":
            import pyarrow as pa
            import pyarrow.parquet as pq

            fields = [
                ("address_b58", pa.string()),
                ("address_evm", pa.string()),
                ("account_type", pa.string()),
                ("liquid_sun", pa.int64()),
                ("staked_v1_sun", pa.int64()),
                ("staked_v2_sun", pa.int64()),
                ("unstaking_v2_sun", pa.int64()),
                ("allowance_sun", pa.int64()),
                ("total_sun", pa.int64()),
                ("total_trx", pa.float64()),
            ]
            if self.include_trc10:
                fields.append(("trc10_json", pa.string()))
            schema = pa.schema(fields)
            table = pa.Table.from_pylist(self.buf, schema=schema)
            part_file = self.out_path / f"part-{self.part_idx:05d}.parquet"
            pq.write_table(table, part_file, compression="zstd", compression_level=6)
            self.part_idx += 1
        elif self.fmt == "csv":
            assert self._csv_writer is not None
            self._csv_writer.writerows(self.buf)
        elif self.fmt == "jsonl":
            assert self._text_file is not None
            for r in self.buf:
                self._text_file.write(json.dumps(r, separators=(",", ":")) + "\n")

        self.total_written += len(self.buf)
        self.buf.clear()

    def close(self) -> None:
        self.flush()
        if self._text_file is not None:
            self._text_file.close()


def cmd_extract_db(args: argparse.Namespace) -> None:
    account_dir = resolve_account_db_dir(args.db_dir)
    engine = args.engine if args.engine != "auto" else _detect_db_engine(account_dir)
    log.info("Opening account DB (%s) at: %s", engine.upper(), account_dir)

    snap_height = _read_snapshot_height(account_dir.parent)
    if snap_height is not None:
        log.info("Snapshot Block Height: %d", snap_height)

    min_sun = int(round(args.min_trx * SUN_PER_TRX))
    out_path = Path(args.out).resolve()
    writer = PartitionedOutputWriter(
        out_path=out_path,
        fmt=args.format,
        chunk_rows=args.chunk_rows,
        include_trc10=args.include_trc10,
    )

    scanned = 0
    kept = 0
    total_liquid_sun = 0
    total_all_sun = 0
    t0 = time.monotonic()

    try:
        for key, val in _iter_kv_store(account_dir, engine):
            scanned += 1
            acct = decode_protocol_account(val, parse_trc10=args.include_trc10)
            addr_raw = acct.address_raw if len(acct.address_raw) == 21 else key
            if len(addr_raw) != 21:
                continue

            acct_total = acct.total_sun
            has_trc10 = args.include_trc10 and bool(acct.trc10_assets)

            if acct_total >= min_sun or (args.keep_trc10_only and has_trc10):
                if args.exclude_contracts and acct.account_type == 2:
                    continue
                b58 = tron_raw_to_base58(addr_raw)
                evm = "0x" + addr_raw[1:].hex()
                row: Dict[str, Any] = {
                    "address_b58": b58,
                    "address_evm": evm,
                    "account_type": ACCOUNT_TYPE_MAP.get(acct.account_type, str(acct.account_type)),
                    "liquid_sun": acct.liquid_sun,
                    "staked_v1_sun": acct.staked_v1_sun,
                    "staked_v2_sun": acct.staked_v2_sun,
                    "unstaking_v2_sun": acct.unstaking_v2_sun,
                    "allowance_sun": acct.allowance_sun,
                    "total_sun": acct_total,
                    "total_trx": acct_total / SUN_PER_TRX,
                }
                if args.include_trc10:
                    row["trc10_json"] = json.dumps(acct.trc10_assets, separators=(",", ":")) if has_trc10 else ""
                writer.add(row)
                kept += 1
                total_liquid_sun += acct.liquid_sun
                total_all_sun += acct_total

            if scanned % 1_000_000 == 0:
                dt = max(time.monotonic() - t0, 1e-6)
                log.info(
                    "Scanned: %s | Kept: %s | Speed: %s accts/s | Sum TRX: %.2fM",
                    f"{scanned:,}",
                    f"{kept:,}",
                    f"{int(scanned / dt):,}",
                    total_all_sun / SUN_PER_TRX / 1e6,
                )
    finally:
        writer.close()

    dt = max(time.monotonic() - t0, 1e-6)
    summary = {
        "snapshot_block_height": snap_height,
        "account_db_dir": str(account_dir),
        "engine": engine,
        "scanned_accounts": scanned,
        "funded_accounts_kept": kept,
        "min_trx_threshold": args.min_trx,
        "total_liquid_trx": total_liquid_sun / SUN_PER_TRX,
        "total_all_trx_incl_staked": total_all_sun / SUN_PER_TRX,
        "elapsed_seconds": round(dt, 2),
        "output_path": str(out_path),
    }

    summary_file = (out_path / "_summary.json") if args.format == "parquet" else Path(f"{out_path}.summary.json")
    summary_file.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    log.info("Extraction complete:\n%s", json.dumps(summary, indent=2))


# ---------------------------------------------------------------------------
# Subcommand 3: bq-discover (Google BigQuery Public TRON Dataset)
# ---------------------------------------------------------------------------
TRANSFER_TOPIC0 = "0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4a11628f55a4df523b3ef"


def _build_bq_sql(args: argparse.Namespace) -> str:
    if args.mode == "trc20":
        token_evm = normalize_to_evm_hex(args.token).lower()
        return f"""
        WITH transfers AS (
          SELECT
            CONCAT('0x', SUBSTR(topics[SAFE_OFFSET(2)], 27, 40)) AS receiver
          FROM `bigquery-public-data.goog_blockchain_tron_mainnet_us.logs`
          WHERE LOWER(address) = '{token_evm}'
            AND ARRAY_LENGTH(topics) >= 3
            AND LOWER(topics[SAFE_OFFSET(0)]) = '{TRANSFER_TOPIC0}'
            AND block_timestamp >= TIMESTAMP('{args.since}')
        )
        SELECT DISTINCT receiver AS address_evm
        FROM transfers
        WHERE receiver != '0x0000000000000000000000000000000000000000'
        """
    if args.mode == "trx-active":
        return f"""
        SELECT address_evm FROM (
          SELECT LOWER(to_address) AS address_evm
          FROM `bigquery-public-data.goog_blockchain_tron_mainnet_us.transactions`
          WHERE block_timestamp >= TIMESTAMP('{args.since}')
            AND to_address IS NOT NULL
          UNION DISTINCT
          SELECT LOWER(from_address) AS address_evm
          FROM `bigquery-public-data.goog_blockchain_tron_mainnet_us.transactions`
          WHERE block_timestamp >= TIMESTAMP('{args.since}')
            AND from_address IS NOT NULL
        )
        """
    raise ValueError(f"Unsupported bq-discover mode: {args.mode}")


def cmd_bq_discover(args: argparse.Namespace) -> None:
    try:
        from google.cloud import bigquery
    except ImportError as exc:
        raise RuntimeError("Install `google-cloud-bigquery`: pip install google-cloud-bigquery") from exc

    sql = _build_bq_sql(args)
    client = bigquery.Client(project=args.project)

    dry_cfg = bigquery.QueryJobConfig(dry_run=True, use_query_cache=False)
    dry_job = client.query(sql, job_config=dry_cfg)
    gb_scanned = dry_job.total_bytes_processed / (1024**3)
    log.info("BigQuery Dry-Run Estimate: %.2f GB to scan (~$%.4f at $6.25/TB).", gb_scanned, (gb_scanned / 1024) * 6.25)

    if args.dry_run or gb_scanned > args.max_gb:
        if gb_scanned > args.max_gb and not args.dry_run:
            raise RuntimeError(f"Aborted: {gb_scanned:.2f} GB exceeds --max-gb {args.max_gb}.")
        return

    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    log.info("Running BigQuery discovery job...")
    job = client.query(sql)
    rows = job.result(page_size=50_000)

    count = 0
    opener = gzip.open if out_path.suffix.lower() == ".gz" else open
    with opener(out_path, "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["address_evm", "address_b58"])
        for row in rows:
            evm = row["address_evm"]
            try:
                b58 = tron_raw_to_base58(bytes.fromhex(evm.removeprefix("0x")))
            except Exception:
                b58 = ""
            w.writerow([evm, b58])
            count += 1
            if count % 1_000_000 == 0:
                log.info("Exported %s candidate addresses...", f"{count:,}")

    log.info("BigQuery discovery exported %s unique candidate addresses -> %s", f"{count:,}", out_path)


# ---------------------------------------------------------------------------
# Subcommand 4: multicall-verify (TRON Multicall3 Async Batch Verifier)
# ---------------------------------------------------------------------------
SEL_AGGREGATE3 = bytes.fromhex("82ad56cb")
SEL_GET_ETH_BALANCE = bytes.fromhex("4d2301cc")
SEL_BALANCE_OF = bytes.fromhex("70a08231")


def encode_aggregate3(calls: Sequence[Tuple[str, bool, bytes]]) -> str:
    n = len(calls)
    offsets: List[bytes] = []
    bodies: List[bytes] = []
    cur = 32 * n
    for target_hex, allow_failure, data in calls:
        offsets.append(cur.to_bytes(32, "big"))
        t_bytes = bytes.fromhex(target_hex.lower().removeprefix("0x"))
        padded_len = ((len(data) + 31) // 32) * 32
        body = (
            t_bytes.rjust(32, b"\x00")
            + (1 if allow_failure else 0).to_bytes(32, "big")
            + (96).to_bytes(32, "big")
            + len(data).to_bytes(32, "big")
            + data.ljust(padded_len, b"\x00")
        )
        bodies.append(body)
        cur += len(body)

    payload = (
        SEL_AGGREGATE3
        + (32).to_bytes(32, "big")
        + n.to_bytes(32, "big")
        + b"".join(offsets)
        + b"".join(bodies)
    )
    return "0x" + payload.hex()


def decode_aggregate3_result(hex_data: str) -> List[Tuple[bool, bytes]]:
    raw = bytes.fromhex(hex_data.removeprefix("0x"))
    if not raw:
        return []
    arr_off = int.from_bytes(raw[0:32], "big")
    n = int.from_bytes(raw[arr_off : arr_off + 32], "big")
    base = arr_off + 32
    out: List[Tuple[bool, bytes]] = []
    for i in range(n):
        elem_rel = int.from_bytes(raw[base + i * 32 : base + (i + 1) * 32], "big")
        elem_pos = base + elem_rel
        success = int.from_bytes(raw[elem_pos : elem_pos + 32], "big") != 0
        bytes_rel = int.from_bytes(raw[elem_pos + 32 : elem_pos + 64], "big")
        bytes_pos = elem_pos + bytes_rel
        blen = int.from_bytes(raw[bytes_pos : bytes_pos + 32], "big")
        bdata = raw[bytes_pos + 32 : bytes_pos + 32 + blen]
        out.append((success, bdata))
    return out


class AsyncTokenBucket:
    def __init__(self, rps: float) -> None:
        self.rps = max(rps, 0.1)
        self.tokens = self.rps
        self.updated = time.monotonic()
        self.lock = asyncio.Lock()

    async def acquire(self) -> None:
        while True:
            async with self.lock:
                now = time.monotonic()
                elapsed = now - self.updated
                self.tokens = min(self.rps, self.tokens + elapsed * self.rps)
                self.updated = now
                if self.tokens >= 1.0:
                    self.tokens -= 1.0
                    return
                wait_for = (1.0 - self.tokens) / self.rps
            await asyncio.sleep(wait_for)


def _load_candidate_addresses(path: Path) -> List[str]:
    addrs: List[str] = []
    opener = gzip.open if path.suffix.lower() == ".gz" else open
    with opener(path, "rt", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("address_"):
                continue
            token = line.split(",")[0].strip()
            try:
                addrs.append(normalize_to_evm_hex(token))
            except ValueError:
                continue
    return list(dict.fromkeys(addrs))


async def _rpc_eth_call(
    session: Any,
    rpcs: Sequence[str],
    rpc_idx_ref: List[int],
    bucket: AsyncTokenBucket,
    to_addr: str,
    data_hex: str,
    block_tag: str,
    retries: int = 5,
) -> str:
    payload = {
        "jsonrpc": "2.0",
        "id": 1,
        "method": "eth_call",
        "params": [{"to": to_addr, "data": data_hex}, block_tag],
    }
    last_err: Optional[Exception] = None
    for attempt in range(retries):
        await bucket.acquire()
        rpc = rpcs[rpc_idx_ref[0] % len(rpcs)]
        rpc_idx_ref[0] += 1
        try:
            async with session.post(rpc, json=payload, timeout=25) as resp:
                if resp.status in (429, 502, 503, 504):
                    raise RuntimeError(f"HTTP {resp.status} from {rpc}")
                body = await resp.json(content_type=None)
                if "error" in body and body["error"]:
                    raise RuntimeError(f"RPC error: {body['error']}")
                return body["result"]
        except Exception as exc:
            last_err = exc
            await asyncio.sleep(min(15.0, (0.4 * (2**attempt))))
    raise RuntimeError(f"All RPC retries failed: {last_err}")


async def _query_batch_with_split(
    session: Any,
    rpcs: Sequence[str],
    rpc_idx_ref: List[int],
    bucket: AsyncTokenBucket,
    batch: List[str],
    token_evm: Optional[str],
    block_tag: str,
) -> List[Tuple[str, int, int]]:
    calls: List[Tuple[str, bool, bytes]] = []
    for addr in batch:
        addr_word = bytes.fromhex(addr.removeprefix("0x")).rjust(32, b"\x00")
        calls.append((TRON_MULTICALL3_EVM, True, SEL_GET_ETH_BALANCE + addr_word))
        if token_evm:
            calls.append((token_evm, True, SEL_BALANCE_OF + addr_word))

    try:
        res_hex = await _rpc_eth_call(
            session, rpcs, rpc_idx_ref, bucket, TRON_MULTICALL3_EVM, encode_aggregate3(calls), block_tag
        )
        decoded = decode_aggregate3_result(res_hex)
    except Exception as exc:
        if len(batch) <= 10:
            raise RuntimeError(f"Batch failed even at size {len(batch)}: {exc}") from exc
        mid = len(batch) // 2
        left = await _query_batch_with_split(session, rpcs, rpc_idx_ref, bucket, batch[:mid], token_evm, block_tag)
        right = await _query_batch_with_split(session, rpcs, rpc_idx_ref, bucket, batch[mid:], token_evm, block_tag)
        return left + right

    stride = 2 if token_evm else 1
    out: List[Tuple[str, int, int]] = []
    for i, addr in enumerate(batch):
        ok_trx, b_trx = decoded[i * stride]
        trx_sun = int.from_bytes(b_trx[-32:], "big") if (ok_trx and len(b_trx) >= 32) else 0
        tok_bal = 0
        if token_evm:
            ok_tok, b_tok = decoded[i * stride + 1]
            tok_bal = int.from_bytes(b_tok[-32:], "big") if (ok_tok and len(b_tok) >= 32) else 0
        out.append((addr, trx_sun, tok_bal))
    return out


async def _run_multicall_verify(args: argparse.Namespace) -> None:
    try:
        import aiohttp
    except ImportError as exc:
        raise RuntimeError("Install `aiohttp`: pip install aiohttp") from exc

    addrs = _load_candidate_addresses(Path(args.input).resolve())
    log.info("Loaded %s unique candidate addresses.", f"{len(addrs):,}")

    token_evm = normalize_to_evm_hex(args.token) if args.token else None
    ckpt_path = Path(args.checkpoint).resolve()
    ckpt_path.parent.mkdir(parents=True, exist_ok=True)

    conn = sqlite3.connect(str(ckpt_path))
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS balances (
            address_evm TEXT PRIMARY KEY,
            address_b58 TEXT,
            liquid_sun INTEGER,
            token_raw TEXT
        )
        """
    )
    conn.commit()

    done_set = {r[0] for r in conn.execute("SELECT address_evm FROM balances")}
    pending = [a for a in addrs if a not in done_set]
    log.info("Already checkpointed: %s | Remaining to verify: %s", f"{len(done_set):,}", f"{len(pending):,}")

    if pending:
        batches = [pending[i : i + args.batch_size] for i in range(0, len(pending), args.batch_size)]
        bucket = AsyncTokenBucket(args.rps)
        rpcs = [u.strip() for u in args.rpc.split(",") if u.strip()]
        rpc_idx_ref = [0]
        sem = asyncio.Semaphore(args.concurrency)
        completed = 0
        t0 = time.monotonic()

        connector = aiohttp.TCPConnector(limit=args.concurrency * 2)
        async with aiohttp.ClientSession(connector=connector) as session:
            async def worker(batch: List[str]) -> None:
                nonlocal completed
                async with sem:
                    rows = await _query_batch_with_split(
                        session, rpcs, rpc_idx_ref, bucket, batch, token_evm, args.block_tag
                    )
                    db_rows = [
                        (a, tron_raw_to_base58(bytes.fromhex(a[2:])), trx_s, str(tok_b))
                        for a, trx_s, tok_b in rows
                    ]
                    conn.executemany(
                        "INSERT OR REPLACE INTO balances(address_evm, address_b58, liquid_sun, token_raw) VALUES (?,?,?,?)",
                        db_rows,
                    )
                    conn.commit()
                    completed += len(batch)
                    if completed % (args.batch_size * 20) == 0 or completed == len(pending):
                        dt = max(time.monotonic() - t0, 1e-6)
                        log.info("Verified %s / %s (%.0f addr/s)", f"{completed:,}", f"{len(pending):,}", completed / dt)

            await asyncio.gather(*(worker(b) for b in batches))

    out_path = Path(args.out).resolve()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    min_sun = int(round(args.min_trx * SUN_PER_TRX))
    exported = 0
    opener = gzip.open if out_path.suffix.lower() == ".gz" else open
    with opener(out_path, "wt", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["address_b58", "address_evm", "liquid_sun", "liquid_trx", "token_raw"])
        for evm, b58, lsun, traw in conn.execute("SELECT address_evm, address_b58, liquid_sun, token_raw FROM balances"):
            if lsun >= min_sun or (token_evm and int(traw) > 0):
                w.writerow([b58, evm, lsun, lsun / SUN_PER_TRX, traw])
                exported += 1
    conn.close()
    log.info("Exported %s funded addresses -> %s", f"{exported:,}", out_path)


def cmd_multicall_verify(args: argparse.Namespace) -> None:
    asyncio.run(_run_multicall_verify(args))


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------
def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="TRON State Harvester — SOTA Funded Address Extractor")
    sub = p.add_subparsers(dest="command", required=True)

    # 1. snapshot-stream
    s1 = sub.add_parser("snapshot-stream", help="Stream-extract only database/account from TRON Lite snapshot")
    s1.add_argument("--mirror", choices=list(OFFICIAL_MIRRORS.keys()), default="us-rocksdb")
    s1.add_argument("--url", help="Explicit snapshot .tgz URL (overrides --mirror)")
    s1.add_argument("--local-tgz", help="Extract from an already-downloaded .tgz file on disk")
    s1.add_argument("--out-dir", default="./tron_snap", help="Target output directory")
    s1.add_argument("--engine", choices=["auto", "python", "gnu-tar"], default="auto")
    s1.add_argument("--include-trc10-store", action="store_true", help="Also extract database/account-asset")
    s1.add_argument("--dry-run", action="store_true", help="Preview resolved URL/mode without downloading")
    s1.set_defaults(func=cmd_snapshot_stream)

    # 2. extract-db
    s2 = sub.add_parser("extract-db", help="Decode local RocksDB/LevelDB account DB into Parquet/CSV/JSONL")
    s2.add_argument("--db-dir", required=True, help="Path to snapshot root, database/, or database/account/")
    s2.add_argument("--engine", choices=["auto", "rocksdb", "leveldb"], default="auto")
    s2.add_argument("--out", default="./tron_funded_parquet", help="Output directory (parquet) or file (.csv/.csv.gz/.jsonl/.jsonl.gz)")
    s2.add_argument("--format", choices=["parquet", "csv", "jsonl"], default="parquet")
    s2.add_argument("--min-trx", type=float, default=0.000001, help="Minimum total TRX threshold (default: >0 SUN)")
    s2.add_argument("--chunk-rows", type=int, default=500_000, help="Rows per Parquet part file")
    s2.add_argument("--include-trc10", action="store_true", help="Include TRC-10 asset maps from Account protobuf")
    s2.add_argument("--keep-trc10-only", action="store_true", help="Keep accounts with 0 TRX if they hold TRC-10")
    s2.add_argument("--exclude-contracts", action="store_true", help="Exclude smart contract accounts (type=2)")
    s2.set_defaults(func=cmd_extract_db)

    # 3. bq-discover
    s3 = sub.add_parser("bq-discover", help="Discover candidate addresses from BigQuery public TRON dataset")
    s3.add_argument("--project", required=True, help="GCP billing project ID")
    s3.add_argument("--mode", choices=["trc20", "trx-active"], default="trc20")
    s3.add_argument("--token", default=TRON_USDT_EVM, help="TRC-20 token address (Base58 or 0x hex; default USDT)")
    s3.add_argument("--since", default="2018-01-01", help="Start timestamp YYYY-MM-DD")
    s3.add_argument("--out", default="./candidates.csv.gz")
    s3.add_argument("--max-gb", type=float, default=500.0, help="Safety cap on GB scanned")
    s3.add_argument("--dry-run", action="store_true", help="Only estimate GB scanned and cost")
    s3.set_defaults(func=cmd_bq_discover)

    # 4. multicall-verify
    s4 = sub.add_parser("multicall-verify", help="Verify live balances via TRON Multicall3 JSON-RPC")
    s4.add_argument("--input", required=True, help="Candidate address CSV(.gz) or newline list")
    s4.add_argument("--rpc", required=True, help="Comma-separated TRON JSON-RPC URLs (e.g. http://127.0.0.1:8545/jsonrpc)")
    s4.add_argument("--token", default="", help="Optional TRC-20 address to query balanceOf alongside TRX")
    s4.add_argument("--min-trx", type=float, default=0.000001)
    s4.add_argument("--batch-size", type=int, default=200, help="Addresses per aggregate3 eth_call")
    s4.add_argument("--concurrency", type=int, default=8)
    s4.add_argument("--rps", type=float, default=25.0, help="Global requests/sec rate limit")
    s4.add_argument("--block-tag", default="latest")
    s4.add_argument("--checkpoint", default="./verify_checkpoint.sqlite")
    s4.add_argument("--out", default="./verified_balances.csv.gz")
    s4.set_defaults(func=cmd_multicall_verify)

    return p


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()