#!/usr/bin/env python
"""
Test fixture builder for the streaming Registry transaction-log recovery.

It constructs byte-valid new-format (Windows 8.1+) REGF hive headers and
HvLE transaction-log entries, including correct Marvin32 hashes, so that the
*existing* buffered ``RegistryLog`` recovery accepts the generated logs.  The
same fixtures are used by the streaming tests to prove byte-for-byte
equivalence and by the 1 GiB stress benchmark.

This module is test-only helper code (its name does not match ``test_*.py``,
so pytest does not collect it as a test module).
"""
from __future__ import absolute_import

import os
import struct
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from Registry import RegistryParse  # noqa: E402

REGF_MAGIC = 0x66676572   # "regf"
HVLE_MAGIC = 0x454C7648   # "HvLE"
LOG_FILE_TYPE_NEW = 6
PRIMARY_FILE_TYPE = 0
MARVIN_SEED = 0x82EF4D887A4E55C5

PAGE_SIZE = 0x1000
HEADER_SIZE = 0x200
ENTRY_HEADER_SIZE = RegistryParse.LOG_ENTRY_SIZE_HEADER  # 40
ENTRY_ALIGNMENT = RegistryParse.LOG_ENTRY_SIZE_ALIGNMENT  # 0x200


def marvin32_hash(buf):
    """Marvin32 with the fixed log seed; prefers the fast C accelerator."""
    try:
        from Registry._marvin32 import marvin32_hash as _c_hash
        return _c_hash(bytes(buf))
    except Exception:
        block = RegistryParse.HvLEBlock.__new__(RegistryParse.HvLEBlock)
        block._marvin32seed = MARVIN_SEED
        return block.marvin32_hash(bytes(buf))


def checksum_regf(header_512):
    """Calculate the REGF checksum for a 512-byte header image."""
    return RegistryParse.REGFBlock(bytes(header_512[:0x200]), 0, False).calculate_checksum()


def build_regf_header(*, sequence1, sequence2, flags=1, hbins_size,
                      file_type=PRIMARY_FILE_TYPE, clustering_factor=1,
                      hive_name="SYSTEM", bad_checksum=False,
                      corrupt_header_byte=None):
    """Build a valid 0x200-byte REGF header (checksum filled in)."""
    h = bytearray(HEADER_SIZE)
    struct.pack_into("<I", h, 0x00, REGF_MAGIC)
    struct.pack_into("<I", h, 0x04, sequence1 & 0xFFFFFFFF)
    struct.pack_into("<I", h, 0x08, sequence2 & 0xFFFFFFFF)
    struct.pack_into("<I", h, 0x14, 1)          # major version
    struct.pack_into("<I", h, 0x18, 1)          # minor version
    struct.pack_into("<I", h, 0x1C, file_type)
    struct.pack_into("<I", h, 0x20, 1)          # file format
    struct.pack_into("<I", h, 0x28, hbins_size & 0xFFFFFFFF)
    struct.pack_into("<I", h, 0x2C, clustering_factor)
    name = hive_name.encode("utf-16le")[:64]
    h[0x30:0x30 + len(name)] = name
    struct.pack_into("<I", h, 0x90, flags & 0xFFFFFFFF)
    checksum = checksum_regf(h)
    struct.pack_into("<I", h, 0x1FC, checksum)
    if corrupt_header_byte is not None:
        # Flip a header byte (outside the checksum field) after checksum calc.
        pos, value = corrupt_header_byte
        h[pos] = value & 0xFF
        # The stored checksum is now stale on purpose.
    if bad_checksum:
        struct.pack_into("<I", h, 0x1FC, checksum ^ 0xFFFFFFFF)
    return bytes(h)


def build_primary(*, sequence1, sequence2, flags=1, hbins_size=0x10000,
                  bad_checksum=False, hbin_fill=0x00, hive_name="SYSTEM"):
    """
    Build a primary hive image: 0x1000 REGF/HBIN gap?  Actually the REGF
    header occupies the first 0x1000 bytes conceptually and HBINs start at
    0x1000; the returned image is 0x1000 + hbins_size bytes.
    """
    image = bytearray(b"\x00" * (0x1000 + hbins_size))
    header = build_regf_header(
        sequence1=sequence1, sequence2=sequence2, flags=flags,
        hbins_size=hbins_size, file_type=PRIMARY_FILE_TYPE,
        bad_checksum=bad_checksum, hive_name=hive_name)
    image[:HEADER_SIZE] = header
    if hbin_fill:
        image[0x1000:] = bytes([hbin_fill]) * hbins_size
    return bytes(image)


def pattern_page(rel_offset, marker, size=PAGE_SIZE):
    """A deterministic dirty page whose first bytes encode its marker and
    offset.  A small patterned block is repeated to ``size`` so that building
    gigabyte-scale fixtures stays fast."""
    block_len = 64
    block = bytes(
        (marker + (i * 13) + (rel_offset & 0xFF)) & 0xFF
        for i in range(block_len))
    data = (block * ((size + block_len - 1) // block_len))[:size]
    return rel_offset, data


def build_entry(sequence, flags, hbins_size, pages, *,
                corrupt_hash1=False, corrupt_hash2=False,
                size_override=None):
    """
    Build one aligned HvLE entry.

    ``pages`` is a list of (relative_offset, data_bytes) tuples.  The entry
    has correct Hash-1 (over bytes [40:size]) and Hash-2 (over bytes [0:32])
    unless a corruption flag is set.
    """
    page_count = len(pages)
    table = b"".join(struct.pack("<II", offset & 0xFFFFFFFF, len(data))
                    for offset, data in pages)
    page_blob = b"".join(data for _, data in pages)

    content_len = ENTRY_HEADER_SIZE + len(table) + len(page_blob)
    if size_override is not None:
        entry_size = size_override
    else:
        entry_size = (content_len + ENTRY_ALIGNMENT - 1) // ENTRY_ALIGNMENT * ENTRY_ALIGNMENT
    if entry_size <= ENTRY_HEADER_SIZE or entry_size % ENTRY_ALIGNMENT:
        raise ValueError("invalid entry size %d" % entry_size)
    if content_len > entry_size:
        raise ValueError("entry content does not fit in declared size")

    entry = bytearray(entry_size)
    struct.pack_into("<I", entry, 0x00, HVLE_MAGIC)
    struct.pack_into("<I", entry, 0x04, entry_size)
    struct.pack_into("<I", entry, 0x08, flags & 0xFFFFFFFF)
    struct.pack_into("<I", entry, 0x0C, sequence & 0xFFFFFFFF)
    struct.pack_into("<I", entry, 0x10, hbins_size & 0xFFFFFFFF)
    struct.pack_into("<I", entry, 0x14, page_count)

    table_start = ENTRY_HEADER_SIZE
    entry[table_start:table_start + len(table)] = table
    pages_start = table_start + len(table)
    entry[pages_start:pages_start + len(page_blob)] = page_blob

    hash1 = marvin32_hash(bytes(entry[ENTRY_HEADER_SIZE:entry_size]))
    if corrupt_hash1:
        hash1 ^= 0xFFFFFFFFFFFFFFFF
    struct.pack_into("<Q", entry, 0x18, hash1)

    hash2 = marvin32_hash(bytes(entry[0:32]))
    if corrupt_hash2:
        hash2 ^= 0xFFFFFFFFFFFFFFFF
    struct.pack_into("<Q", entry, 0x20, hash2)

    return bytes(entry)


def build_log(entries, *, first_sequence=None, flags=0, hbins_size=0x10000,
              bad_header_checksum=False, header_kwargs=None):
    """
    Build a complete transaction log: 0x200 REGF header followed by the
    given HvLE entries (each already aligned).  The log REGF sequence2 is the
    first entry's sequence by default, matching real logs and
    REGFBlock.log_entries().
    """
    if first_sequence is None:
        first_sequence = struct.unpack_from("<I", entries[0], 0x0C)[0] if entries else 0
    kwargs = dict(sequence1=first_sequence, sequence2=first_sequence,
                  flags=flags, hbins_size=hbins_size,
                  file_type=LOG_FILE_TYPE_NEW,
                  bad_checksum=bad_header_checksum)
    if header_kwargs:
        kwargs.update(header_kwargs)
    header = build_regf_header(**kwargs)
    return header + b"".join(entries)


def write_file(path, data):
    with open(path, "wb") as f:
        f.write(data)
    return path


def build_sequence_log(*, sequences, hbins_size=0x8000, pages_per_entry=2,
                       page_size=PAGE_SIZE, start_offset=0x0,
                       flags_sequence=None, hbins_sequence=None,
                       **entry_kwargs):
    """
    Convenience: build a log whose entries use the given explicit sequences.
    Each entry gets ``pages_per_entry`` deterministic pages placed at
    0x1000-spaced offsets cycling inside ``hbins_size``.
    """
    entries = []
    for idx, seq in enumerate(sequences):
        pages = []
        for p in range(pages_per_entry):
            slot = idx * pages_per_entry + p
            offset = (start_offset + slot * page_size) % hbins_size
            # Keep page end inside the hbins region.
            if offset + page_size > hbins_size:
                offset = (hbins_size - page_size) & ~(page_size - 1)
            marker = 0x40 + (idx & 0x3F)
            pages.append(pattern_page(offset, marker, size=page_size))
        flags = (flags_sequence[idx] if flags_sequence is not None
                 else (1 if idx == len(sequences) - 1 else 0))
        hbins = (hbins_sequence[idx] if hbins_sequence is not None
                 else hbins_size)
        entries.append(build_entry(seq, flags, hbins, pages, **entry_kwargs))
    return build_log(entries, first_sequence=sequences[0],
                     flags=flags_sequence[-1] if flags_sequence else 1,
                     hbins_size=hbins_size)


def truncate_tail(data, bytes_to_cut):
    """Return ``data`` with ``bytes_to_cut`` removed from the end."""
    return data[:len(data) - bytes_to_cut]


def flip_byte(data, offset, value=None):
    """Return a copy with one byte flipped (default: XOR 0xFF)."""
    out = bytearray(data)
    out[offset] = (out[offset] ^ 0xFF) if value is None else value
    return bytes(out)


def generate_stress_fixtures(directory, target_log_size=1 << 30,
                             hbins_size=0x4000000, pages_per_entry=16,
                             page_size=PAGE_SIZE):
    """
    Generate a large (~target_log_size bytes) valid log plus a writable
    primary image, writing the log incrementally so generation itself stays
    bounded.  Returns (primary_path, log_path, log_size, entry_count).
    """
    os.makedirs(directory, exist_ok=True)
    primary = build_primary(sequence1=2, sequence2=1, flags=1,
                            hbins_size=hbins_size)
    primary_path = os.path.join(directory, "primary.SYSTEM")
    write_file(primary_path, primary)

    log_path = os.path.join(directory, "big.LOG1")
    header = build_regf_header(sequence1=1, sequence2=1, flags=1,
                               hbins_size=hbins_size,
                               file_type=LOG_FILE_TYPE_NEW)
    total = len(header)
    sequence = 1
    slot = 0
    with open(log_path, "wb") as f:
        f.write(header)
        while total < target_log_size:
            pages = []
            for _ in range(pages_per_entry):
                offset = (slot * page_size) % hbins_size
                pages.append(pattern_page(offset, marker=0x40 + (sequence & 0x3F),
                                          size=page_size))
                slot += 1
            entry = build_entry(sequence, 1, hbins_size, pages)
            f.write(entry)
            total += len(entry)
            sequence += 1
    return primary_path, log_path, total, sequence - 1


def bench_recover(primary_path, log_path):
    """Run streaming recovery in the current process and print a JSON line
    with timing and memory figures.  Used by the stress test/subprocess and
    the manual 1 GiB acceptance check."""
    import json
    import resource
    import time
    import tracemalloc
    from Registry.RegistryLog import stream_recover_hive

    def proc_status_value(key):
        try:
            with open("/proc/self/status", "r") as f:
                for line in f:
                    if line.startswith(key + ":"):
                        return int(line.split()[1])
        except OSError:
            pass
        return -1

    base_rss = proc_status_value("VmRSS")
    tracemalloc.start()
    started = time.perf_counter()
    result = stream_recover_hive(primary_path, log_path)
    elapsed = time.perf_counter() - started
    _, peak_traced = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    # VmHWM is this process's own peak resident set after exec.  On Linux a
    # forked+exec'd child's resource.ru_maxrss can carry the fork parent's
    # high-water mark, so VmHWM is the trustworthy figure for the recovery.
    vm_hwm = proc_status_value("VmHWM")
    max_rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    report = {
        "elapsed_seconds": round(elapsed, 3),
        "baseline_rss_kb": base_rss,
        "vm_hwm_kb": vm_hwm,
        "vm_hwm_delta_kb": (vm_hwm - base_rss) if base_rss >= 0 and vm_hwm >= 0 else -1,
        "max_rss_kb": max_rss_kb,
        "rss_delta_kb": (max_rss_kb - base_rss) if base_rss >= 0 else -1,
        "tracemalloc_peak_kb": peak_traced // 1024,
        "sequence": result.sequence,
        "entries_applied": result.entries_applied,
        "pages_applied": result.pages_applied,
        "completed": result.completed,
        "stop_reason": result.stop_reason,
        "checksum": result.checksum,
        "hbins_size": result.hbins_size,
        "hive_flags": result.hive_flags,
    }
    print("BENCH_JSON " + json.dumps(report, sort_keys=True))
    return report


if __name__ == "__main__":
    if len(sys.argv) >= 2 and sys.argv[1] == "bench-recover":
        bench_recover(sys.argv[2], sys.argv[3])
    else:
        # Minimal self-check: build a tiny log and confirm the classic parser
        # walks every entry and validates them.
        import io
        from Registry import RegistryLog

        primary = build_primary(sequence1=101, sequence2=100, hbins_size=0x8000)
        log = build_sequence_log(sequences=[100, 101, 102], hbins_size=0x8000)
        pf = io.BytesIO(primary)
        lg = RegistryLog.RegistryLog(pf, io.BytesIO(log))
        walked = [(e.sequence(), e.hive_flags(), e.hbins_size(), e.dirty_pages_count())
                  for e in lg._regf.log_entries()]
        assert walked == [(100, 0, 0x8000, 2), (101, 0, 0x8000, 2), (102, 1, 0x8000, 2)], walked
        print("log_factory self-check OK:", walked)
