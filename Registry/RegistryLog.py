#!/bin/python

#    This file is part of python-registry.
#
#   Copyright 2011, 2012 Willi Ballenthin <william.ballenthin@mandiant.com>
#                    while at Mandiant <http://www.mandiant.com>
#
#   Licensed under the Apache License, Version 2.0 (the "License");
#   you may not use this file except in compliance with the License.
#   You may obtain a copy of the License at
#
#       http://www.apache.org/licenses/LICENSE-2.0
#
#   Unless required by applicable law or agreed to in writing, software
#   distributed under the License is distributed on an "AS IS" BASIS,
#   WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
#   See the License for the specific language governing permissions and
#   limitations under the License.
from __future__ import print_function
from __future__ import absolute_import

import os
import struct
import threading
from array import array
from collections import namedtuple
from ctypes import c_uint32
from struct import pack

from Registry import RegistryParse

# Optional C accelerator for the Marvin32 log-entry hashes.  The pure-Python
# implementation below is the fallback (and the reference semantics used by
# RegistryParse.HvLEBlock), so the streaming path stays fully functional on
# platforms where the extension was not built.
try:
    from Registry._marvin32 import Marvin32 as _FastMarvin32
except Exception:  # pragma: no cover - depends on the built extension
    _FastMarvin32 = None

# Streaming recovery constants.
STREAM_LOG_HEADER_SIZE = 0x200          # REGF header region; first HvLE starts at 0x200
STREAM_ENTRY_HEADER_SIZE = RegistryParse.LOG_ENTRY_SIZE_HEADER       # 40
STREAM_ENTRY_ALIGNMENT = RegistryParse.LOG_ENTRY_SIZE_ALIGNMENT      # 0x200
STREAM_FIRST_LOG_ENTRY_OFFSET = 0x200
STREAM_FIRST_HBIN_OFFSET = 0x1000
DEFAULT_STREAM_CHUNK_SIZE = 1 << 20      # 1 MiB copy/hash buffers

HVLE_MAGIC = 0x454C7648                 # "HvLE" little-endian

# Stop reasons reported by StreamingRecoveryResult.stop_reason.
STOP_COMPLETED = "completed"             # walked to the end of the log
STOP_NOT_REQUIRED = "not_required"       # primary already consistent
STOP_END_OF_LOG = "end_of_log"
STOP_TRUNCATED_HEADER = "truncated_entry_header"
STOP_TRUNCATED_ENTRY = "truncated_entry"
STOP_TRUNCATED_PAGE = "truncated_page"
STOP_BAD_MAGIC = "bad_entry_magic"
STOP_BAD_SIZE = "bad_entry_size"
STOP_BAD_HBINS_SIZE = "bad_hbins_size"
STOP_BAD_PAGE_TABLE = "bad_page_table"
STOP_BAD_SEQUENCE = "sequence_mismatch"
STOP_BAD_HASH2 = "bad_hash_2"
STOP_BAD_HASH1 = "bad_hash_1"
STOP_CANCELLED = "cancelled"


class RecoveryCancelled(RegistryParse.RegistryException):
    """
    Raised by a streaming recovery when the caller requests cancellation
    through a cancel callback, threading.Event or CancellationToken.

    The partially applied hive is left in the same state a crash would leave
    it: every log entry that was fully validated and applied before the
    cancellation is durable; the primary REGF header is only rewritten once
    the whole selected log chain has been processed.
    """

    def __init__(self, value, result=None):
        super(RecoveryCancelled, self).__init__(value)
        self.result = result


# Historical/descriptive alias: cancellation failures are reported as
# RecoveryCancelled under every name.
RegistryLogCancelled = RecoveryCancelled


class CancellationToken(object):
    """
    Cooperative cancellation token passed to the streaming recovery entry
    points.  Call cancel() from another thread (or from a progress callback)
    and the recovery stops at the next entry/page checkpoint.

    A plain callable returning a truthy value, or a threading.Event, is also
    accepted as the ``cancel`` argument.
    """

    def __init__(self):
        self._event = threading.Event()

    def cancel(self):
        self._event.set()

    def is_cancelled(self):
        return self._event.is_set()

    # Quack like a threading.Event.
    def is_set(self):
        return self._event.is_set()

    def clear(self):
        self._event.clear()


# Rich result returned by the streaming recovery entry point.  ``sequence``,
# ``hive_flags``, ``hbins_size`` and ``checksum`` describe the final primary
# REGF header (identical to the values the buffered RegistryLog path writes).
StreamingRecoveryResult = namedtuple(
    "StreamingRecoveryResult",
    [
        "sequence",            # last applied log-entry sequence, or None
        "hive_flags",          # latest hive flags
        "hbins_size",          # latest hbins size
        "checksum",            # primary REGF checksum written by update_regf_header
        "entries_applied",     # number of committed HvLE entries applied
        "pages_applied",       # number of dirty pages copied to the primary
        "bytes_read",          # log bytes consumed through bounded reads
        "completed",           # False when the walk stopped at a bad/tail entry
        "cancelled",           # always False for a returned result (cancel raises)
        "stop_reason",         # one of the STOP_* constants
    ],
)


class _PyMarvin32(object):
    """
    Incremental pure-Python implementation of the Marvin32 hash used by
    HvLEBlock.validate_log_entry.  Feeding arbitrary chunks produces the same
    digest as HvLEBlock.marvin32_hash over the concatenation.  Used only when
    the Registry._marvin32 C extension is unavailable.
    """

    __slots__ = ("lo", "hi", "_pending")

    def __init__(self):
        # c_uint32(seed) is the low dword; seed >> 32 is the high dword.
        self.lo = 0x7A4E55C5
        self.hi = 0x82EF4D88
        self._pending = b""

    @staticmethod
    def _mix(lo, hi, val):
        lo = (lo + val) & 0xFFFFFFFF
        hi ^= lo
        lo = ((((lo << 20) & 0xFFFFFFFF) | (lo >> 12)) + hi) & 0xFFFFFFFF
        hi = ((((hi << 9) & 0xFFFFFFFF) | (hi >> 23)) ^ lo) & 0xFFFFFFFF
        lo = ((((lo << 27) & 0xFFFFFFFF) | (lo >> 5)) + hi) & 0xFFFFFFFF
        hi = (((hi << 19) & 0xFFFFFFFF) | (hi >> 13)) & 0xFFFFFFFF
        return lo, hi

    def update(self, data):
        if not data:
            return
        buf = self._pending + bytes(data)
        self._pending = b""
        lo, hi = self.lo, self.hi
        n = len(buf)
        pos = 0
        while n >= 4:
            val = struct.unpack_from("<I", buf, pos)[0]
            lo, hi = self._mix(lo, hi, val)
            pos += 4
            n -= 4
        if n:
            self._pending = buf[pos:]
        self.lo, self.hi = lo, hi

    def digest(self):
        lo, hi = self.lo, self.hi
        pending = self._pending
        n = len(pending)
        final = 0x80
        if n == 3:
            final = (final << 8) | pending[2]
        elif n == 2:
            final = (final << 8) | pending[1]
        elif n == 1:
            final = (final << 8) | pending[0]
        lo, hi = self._mix(lo, hi, final)
        lo, hi = self._mix(lo, hi, 0)
        return (hi << 32) | lo


def _new_marvin32():
    if _FastMarvin32 is not None:
        return _FastMarvin32()
    return _PyMarvin32()


def _marvin32_one_shot(data):
    hasher = _new_marvin32()
    hasher.update(data)
    return hasher.digest()


def _cancel_requested(cancel):
    """Return True if the cancellation argument has been triggered."""
    if cancel is None:
        return False
    is_cancelled = getattr(cancel, "is_cancelled", None)
    if callable(is_cancelled):
        return bool(is_cancelled())
    is_set = getattr(cancel, "is_set", None)
    if callable(is_set):
        return bool(is_set())
    if callable(cancel):
        return bool(cancel())
    raise TypeError(
        "cancel must be a callable returning a boolean, a threading.Event, "
        "or a RegistryLog.CancellationToken")


def _read_full(f, size):
    """
    Read exactly ``size`` bytes from a binary file-like object.
    Returns the bytes read; a shorter result means the stream ended early
    (and ``b""`` means the position was already at EOF).
    """
    out = bytearray()
    while len(out) < size:
        chunk = f.read(size - len(out))
        if not chunk:
            break
        out.extend(chunk)
    return bytes(out)


def _open_binary_source(source, mode, chunk_size):
    """Open a path/bytes/PathLike source in the given binary mode, or return
    a caller-provided file-like object unchanged."""
    path_types = (str, bytes) + ((os.PathLike,) if hasattr(os, "PathLike") else ())
    if isinstance(source, path_types):
        path = os.fspath(source)
        if "b" in mode and "r" in mode and chunk_size:
            return open(path, mode, buffering=chunk_size), True
        return open(path, mode), True
    return source, False


class RegistryLog(object):
    """
    A class for parsing and applying a Windows Registry transaction log file.
    """
    def __init__(self, filelikeobject_primary, filelikeobject_log):
        """
        Constructor.
        Arguments:
        - `filelikeobject_primary`: A file-like object with .read(), .write() and .seek() methods.
              This object shall be writable, it will receive the contents of the recovered hive.
        - `filelikeobject_log`: A file-like object with a .read() method.
              If a Python string is passed, it is interpreted as a filename,
              and the corresponding file is opened.
        """
        try:
            self._log_buf = filelikeobject_log.read()
        except AttributeError:
            with open(filelikeobject_log, "rb") as f:
                self._log_buf = f.read()

        self._regf = RegistryParse.REGFBlock(self._log_buf, 0, False)

        if self._regf.is_old_transaction_log_file():
            raise RegistryParse.NotSupportedException("Old transaction log files are not supported")

        if self._regf.is_primary_file():
            raise RegistryParse.ParseException("Cannot load a primary file as a transaction log file")

        if not self._regf.is_new_transaction_log_file():
            raise RegistryParse.NotSupportedException("Unknown file type")

        if self._regf.clustering_factor() != 1:
            raise RegistryParse.NotSupportedException("Clustering factor not equal to 1 is not supported")

        recover = self._regf.recovery_required()
        if recover.recover_header or recover.recover_data:
            raise RegistryParse.NotSupportedException("This transaction log file requires self-healing")

        self._primary_buf = filelikeobject_primary.read(512)
        self._primary = filelikeobject_primary

        self._primary_regf = RegistryParse.REGFBlock(self._primary_buf, 0, False)
        self._hive_flags = None
        self._hive_sequence = None
        self._hbins_size = None

    def reload_primary_regf(self):
        """Fill the _primary_buf and _primary_regf variables again."""
        self._primary.seek(0)
        self._primary_buf = self._primary.read(512)
        self._primary_regf = RegistryParse.REGFBlock(self._primary_buf, 0, False)

    def latest_hive_flags(self):
        """Return the latest hive flags. At present, only one bit mask (0x1) is used."""
        return self._hive_flags

    def latest_hbins_size(self):
        """Return the latest hbins_size."""
        return self._hbins_size

    def latest_hive_sequence(self):
        """Return the latest hive_sequence1 (the same as hive_sequence2 after recovery)."""
        return self._hive_sequence

    def first_log_sequence(self):
        """Returns the first log sequence number."""
        return self._regf.hive_sequence2()

    def is_eligible_log(self):
        """Check if this log is eligible for the primary file."""
        if not self._primary_regf.validate_checksum():
            return True

        if self.first_log_sequence() >= self._primary_regf.hive_sequence2():
            return True

        return False

    def is_starting_log(self, another_log_file):
        """
        When the dual-logging scheme is used, check if this log shall be applied first.
        Another RegistryLog instance is checked against this one.
        """
        another_seqnum = another_log_file.first_log_sequence()
        this_seqnum = self.first_log_sequence()
        if this_seqnum >= another_seqnum:
            delta = this_seqnum - another_seqnum
            starting = False
        else:
            delta = another_seqnum - this_seqnum
            starting = True

        if c_uint32(delta).value <= 0x7FFFFFFF:
            return starting
        else:
            # Sequence numbers did overflow.
            return not starting

    def write_dirty_page(self, dirty_page_reference, dirty_page):
        """Write a dirty page to the primary file."""
        offset_primary = dirty_page_reference.offset() + self._primary_regf.first_hbin_offset()
        size = dirty_page_reference.size()
        dirty_data = dirty_page.data()
        self._primary.seek(offset_primary)
        self._primary.write(dirty_data)

    def update_regf_header(self, hive_sequence, hbins_size, hive_flags):
        """
        Update the REGF block of the primary file with the new hive_sequence1, hive_sequence2, hbins_size, and hive_flags.
        Recalculate the checksum and reload the REGF block.
        """

        def pack_dword(num):
            return pack(str("<I"), num)

        self._primary.seek(0x4)
        seqnum = pack_dword(hive_sequence)
        self._primary.write(seqnum) # hive_sequence1
        self._primary.write(seqnum) # hive_sequence2

        self._primary.seek(0x28)
        size = pack_dword(hbins_size)
        self._primary.write(size)

        self._primary.seek(0x90)
        flags = pack_dword(hive_flags)
        self._primary.write(flags)

        self.reload_primary_regf()

        self._primary.seek(0x1FC)
        checksum = pack_dword(self._primary_regf.calculate_checksum())
        self._primary.write(checksum)

        self.reload_primary_regf()

    def recover_hive(self):
        """
        Recover the hive from the transaction log file.
        Returns the sequence number of the last log entry applied or None.
        """
        recover = self._primary_regf.recovery_required()

        if recover.recover_header:
            self._primary.seek(0)
            self._primary.write(self._log_buf[:512])
            self.reload_primary_regf()

        if recover.recover_data:
            for log_entry in self._regf.log_entries():
                for dirty_page_reference, dirty_page in log_entry.dirty_pages_with_references():
                    self.write_dirty_page(dirty_page_reference, dirty_page)

                self._hive_flags = log_entry.hive_flags()
                self._hive_sequence = log_entry.sequence()
                self._hbins_size = log_entry.hbins_size()

            self.update_regf_header(self.latest_hive_sequence(), self.latest_hbins_size(), self.latest_hive_flags())
            return log_entry.sequence()

    def recover_hive_continue(self, expected_sequence):
        """
        Continue the recovery from the second transaction log file.
        Returns the sequence number of the last log entry applied or None.
        """
        if expected_sequence != self._regf.hive_sequence2():
            return None

        for log_entry in self._regf.log_entries():
            for dirty_page_reference, dirty_page in log_entry.dirty_pages_with_references():
                self.write_dirty_page(dirty_page_reference, dirty_page)

            self._hive_flags = log_entry.hive_flags()
            self._hive_sequence = log_entry.sequence()
            self._hbins_size = log_entry.hbins_size()

        self.update_regf_header(self.latest_hive_sequence(), self.latest_hbins_size(), self.latest_hive_flags())
        return log_entry.sequence()

    @classmethod
    def stream_recover(cls, filelikeobject_primary, filelikeobject_log,
                       cancel=None, progress=None, chunk_size=DEFAULT_STREAM_CHUNK_SIZE):
        """
        Streaming recovery entry point (memory-bounded alternative to
        constructing a RegistryLog and calling recover_hive).

        The log is validated from its 0x200-byte REGF header first and then
        walked entry by entry with fixed-size buffers; the whole log is never
        read into memory.  Returns a StreamingRecoveryResult with the same
        final sequence / flags / hbins size / checksum as recover_hive().

        ``cancel`` may be a CancellationToken, threading.Event or callable;
        ``progress`` is called with a status dict after each applied entry.
        """
        stream = StreamingRegistryLog(
            filelikeobject_primary, filelikeobject_log, chunk_size=chunk_size)
        try:
            return stream.recover_hive_report(cancel=cancel, progress=progress)
        finally:
            stream.close()

    # Convenience aliases for the same streaming entry point.
    recover_streaming = stream_recover
    streaming_recover = stream_recover


class StreamingRegistryLog(object):
    """
    Memory-bounded streaming counterpart of RegistryLog.

    The classic RegistryLog constructor performs an unbounded ``read()`` of
    the entire transaction log before validating even the REGF header.  This
    class instead:

    1. reads and validates only the 0x200-byte log REGF header up front
       (same format/type/clustering checks as RegistryLog);
    2. walks HvLE entries from offset 0x200 one at a time;
    3. validates each entry's structure and both Marvin32 hashes while
       streaming its bytes through a bounded hasher;
    4. copies committed dirty pages to the primary in fixed-size chunks.

    Only a single entry's reference table and a chunk-sized buffer are live
    at any time, so peak extra memory stays bounded independently of the log
    size.  The public methods mirror RegistryLog (recover_hive,
    recover_hive_continue, first_log_sequence, is_eligible_log,
    is_starting_log and the latest_* accessors), which allows the same
    single-log / dual-log orchestration to use either implementation.
    """

    def __init__(self, filelikeobject_primary, filelikeobject_log,
                 chunk_size=DEFAULT_STREAM_CHUNK_SIZE):
        """
        Constructor.

        Arguments:
        - `filelikeobject_primary`: a writable, seekable binary file-like
              object (or a path/bytes/os.PathLike to a file opened r+b).
              It receives the recovered hive.
        - `filelikeobject_log`: a seekable binary file-like object with
              ``read``/``seek`` (a real file opened in "rb" or an
              ``io.BytesIO`` both qualify), or a path/bytes/os.PathLike to
              the transaction log (opened seekable).  The streaming walk
              positions at entry boundaries and re-reads the validated page
              region; the original RegistryLog keeps working with
              non-seekable ``.read()``-only objects.
        - `chunk_size`: bounded read/copy/hash buffer size in bytes.
        """
        if chunk_size <= 0:
            raise ValueError("chunk_size must be positive")
        self._chunk_size = int(chunk_size)

        self._primary, self._owns_primary = _open_binary_source(
            filelikeobject_primary, "r+b", self._chunk_size)
        self._log, self._owns_log = _open_binary_source(
            filelikeobject_log, "rb", self._chunk_size)

        self._bytes_read = 0
        self._entries_applied = 0
        self._pages_applied = 0
        self._log_size = self._determine_log_size()

        # Header first, before any bulk read: this is the validation order
        # the buffered constructor lacks.
        self._log_header = _read_full(self._log, STREAM_LOG_HEADER_SIZE)
        if len(self._log_header) < STREAM_LOG_HEADER_SIZE:
            raise RegistryParse.ParseException(
                "Invalid transaction log: truncated REGF header")
        self._log_header_512 = self._log_header[:512]

        self._regf = RegistryParse.REGFBlock(self._log_header, 0, False)

        if self._regf.is_old_transaction_log_file():
            raise RegistryParse.NotSupportedException(
                "Old transaction log files are not supported")

        if self._regf.is_primary_file():
            raise RegistryParse.ParseException(
                "Cannot load a primary file as a transaction log file")

        if not self._regf.is_new_transaction_log_file():
            raise RegistryParse.NotSupportedException("Unknown file type")

        if self._regf.clustering_factor() != 1:
            raise RegistryParse.NotSupportedException(
                "Clustering factor not equal to 1 is not supported")

        recover = self._regf.recovery_required()
        if recover.recover_header or recover.recover_data:
            raise RegistryParse.NotSupportedException(
                "This transaction log file requires self-healing")

        self._primary_buf = self._primary.read(512)
        if len(self._primary_buf) < 512:
            raise RegistryParse.ParseException(
                "Invalid primary hive: truncated REGF header")
        self._primary_regf = RegistryParse.REGFBlock(self._primary_buf, 0, False)

        self._hive_flags = None
        self._hive_sequence = None
        self._hbins_size = None

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------
    def _determine_log_size(self):
        try:
            pos = self._log.tell()
            self._log.seek(0, os.SEEK_END)
            size = self._log.tell()
            self._log.seek(pos)
            return size
        except (AttributeError, OSError, ValueError):
            return None

    def close(self):
        """Close file handles that this instance opened itself."""
        if self._owns_log:
            try:
                self._log.close()
            except Exception:
                pass
        if self._owns_primary:
            try:
                self._primary.flush()
                self._primary.close()
            except Exception:
                pass

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        self.close()
        return False

    # ------------------------------------------------------------------
    # Metadata / orchestration parity with RegistryLog
    # ------------------------------------------------------------------
    def reload_primary_regf(self):
        """Fill the _primary_buf and _primary_regf variables again."""
        self._primary.seek(0)
        self._primary_buf = self._primary.read(512)
        self._primary_regf = RegistryParse.REGFBlock(self._primary_buf, 0, False)

    def latest_hive_flags(self):
        """Return the latest hive flags. At present, only one bit mask (0x1) is used."""
        return self._hive_flags

    def latest_hbins_size(self):
        """Return the latest hbins_size."""
        return self._hbins_size

    def latest_hive_sequence(self):
        """Return the latest hive_sequence1 (the same as hive_sequence2 after recovery)."""
        return self._hive_sequence

    def first_log_sequence(self):
        """Returns the first log sequence number."""
        return self._regf.hive_sequence2()

    def is_eligible_log(self):
        """Check if this log is eligible for the primary file."""
        if not self._primary_regf.validate_checksum():
            return True

        if self.first_log_sequence() >= self._primary_regf.hive_sequence2():
            return True

        return False

    def is_starting_log(self, another_log_file):
        """
        When the dual-logging scheme is used, check if this log shall be
        applied first.  Another RegistryLog or StreamingRegistryLog instance
        is checked against this one.
        """
        another_seqnum = another_log_file.first_log_sequence()
        this_seqnum = self.first_log_sequence()
        if this_seqnum >= another_seqnum:
            delta = this_seqnum - another_seqnum
            starting = False
        else:
            delta = another_seqnum - this_seqnum
            starting = True

        if c_uint32(delta).value <= 0x7FFFFFFF:
            return starting
        else:
            # Sequence numbers did overflow.
            return not starting

    def update_regf_header(self, hive_sequence, hbins_size, hive_flags):
        """
        Update the REGF block of the primary file with the new
        hive_sequence1, hive_sequence2, hbins_size and hive_flags, recalculate
        the checksum and reload the REGF block.  Byte-for-byte equivalent to
        RegistryLog.update_regf_header.
        """

        def pack_dword(num):
            return pack(str("<I"), num)

        self._primary.seek(0x4)
        seqnum = pack_dword(hive_sequence)
        self._primary.write(seqnum)  # hive_sequence1
        self._primary.write(seqnum)  # hive_sequence2

        self._primary.seek(0x28)
        size = pack_dword(hbins_size)
        self._primary.write(size)

        self._primary.seek(0x90)
        flags = pack_dword(hive_flags)
        self._primary.write(flags)

        self.reload_primary_regf()

        self._primary.seek(0x1FC)
        checksum = pack_dword(self._primary_regf.calculate_checksum())
        self._primary.write(checksum)

        self.reload_primary_regf()

    # ------------------------------------------------------------------
    # Streaming recovery core
    # ------------------------------------------------------------------
    def _check_cancel(self, cancel):
        if _cancel_requested(cancel):
            raise RecoveryCancelled("Streaming registry log recovery was cancelled")

    def _emit_progress(self, progress, **info):
        if progress is None:
            return
        event = {
            "phase": "entry",
            "entries_applied": self._entries_applied,
            "pages_applied": self._pages_applied,
            "bytes_read": self._bytes_read,
            "log_size": self._log_size,
        }
        event.update(info)
        progress(event)

    def _copy_page(self, log, primary, page_size, dest_offset, cancel):
        """Copy exactly page_size bytes from the log stream to the primary at
        dest_offset in bounded chunks."""
        primary.seek(dest_offset)
        remaining = page_size
        while remaining > 0:
            self._check_cancel(cancel)
            chunk = log.read(min(self._chunk_size, remaining))
            if not chunk:
                return STOP_TRUNCATED_PAGE
            primary.write(chunk)
            self._bytes_read += len(chunk)
            remaining -= len(chunk)
        return None

    def _hash_region(self, start, length, hasher, cancel):
        """Stream ``length`` bytes from log offset ``start`` through hasher.
        Returns True iff the full region was available."""
        self._log.seek(start)
        remaining = length
        while remaining > 0:
            self._check_cancel(cancel)
            chunk = self._log.read(min(self._chunk_size, remaining))
            if not chunk:
                return False
            hasher.update(chunk)
            self._bytes_read += len(chunk)
            remaining -= len(chunk)
        return True

    def _walk_entries(self, expected_sequence, cancel, progress):
        """
        Walk the contiguous, sequence-ordered, fully validated HvLE entries.

        Mirrors RegistryParse.REGFBlock.log_entries(): the first entry must
        carry ``expected_sequence`` (the log REGF hive_sequence2) and every
        following entry the wrapped increment; an entry that is truncated,
        structurally invalid, has a bad hash or breaks the sequence chain
        stops the walk.  Entries that passed validation are applied in full
        (their dirty pages are written) before the walk advances.

        Returns (stop_reason, completed, last_meta) where last_meta is
        (sequence, hive_flags, hbins_size) of the last applied entry.
        """
        log = self._log
        primary = self._primary
        offset = STREAM_FIRST_LOG_ENTRY_OFFSET
        expected = c_uint32(expected_sequence).value
        last_meta = None

        while True:
            self._check_cancel(cancel)

            # Entry sizes are 0x200-aligned while the page blobs may end
            # before the entry does (alignment slack), so position the stream
            # explicitly at the next entry boundary.
            log.seek(offset)
            header = _read_full(log, STREAM_ENTRY_HEADER_SIZE)
            if header == b"":
                return STOP_END_OF_LOG, True, last_meta
            if len(header) < STREAM_ENTRY_HEADER_SIZE:
                return STOP_TRUNCATED_HEADER, False, last_meta

            magic = struct.unpack_from("<I", header, 0x0)[0]
            if magic != HVLE_MAGIC:
                return STOP_BAD_MAGIC, False, last_meta

            entry_size = struct.unpack_from("<I", header, 0x4)[0]
            entry_flags = struct.unpack_from("<I", header, 0x8)[0]
            entry_sequence = struct.unpack_from("<I", header, 0xC)[0]
            entry_hbins_size = struct.unpack_from("<I", header, 0x10)[0]
            page_count = struct.unpack_from("<I", header, 0x14)[0]
            hash_1 = struct.unpack_from("<Q", header, 0x18)[0]
            hash_2 = struct.unpack_from("<Q", header, 0x20)[0]
            self._bytes_read += STREAM_ENTRY_HEADER_SIZE

            # Sequence continuity with uint32 wraparound (c_uint32 increment
            # in the classic generator wraps at 2**32).
            if entry_sequence != expected:
                return STOP_BAD_SEQUENCE, False, last_meta

            # Structural validation, identical to HvLEBlock.validate_log_entry.
            if entry_size <= STREAM_ENTRY_HEADER_SIZE or \
                    entry_size % STREAM_ENTRY_ALIGNMENT != 0:
                return STOP_BAD_SIZE, False, last_meta

            if entry_hbins_size % 0x1000 != 0:
                return STOP_BAD_HBINS_SIZE, False, last_meta

            table_size = 8 * page_count
            if table_size > entry_size - STREAM_ENTRY_HEADER_SIZE:
                return STOP_BAD_PAGE_TABLE, False, last_meta

            # Hash-2 covers the first 32 bytes of the entry (the header up to
            # but excluding the Hash-2 field itself).
            if _marvin32_one_shot(header[:32]) != hash_2:
                return STOP_BAD_HASH2, False, last_meta

            # Read the dirty-page reference table as compact uint32 pairs
            # (offset relative to the first HBIN, page size).  Records are read
            # one at a time so short reads can never misalign the pairs.
            refs = array("I")
            for _ in range(page_count):
                self._check_cancel(cancel)
                record = _read_full(log, 8)
                if len(record) < 8:
                    return STOP_TRUNCATED_ENTRY, False, last_meta
                self._bytes_read += 8
                refs.append(struct.unpack_from("<I", record, 0)[0])
                refs.append(struct.unpack_from("<I", record, 4)[0])

            # Hash-1 covers entry[40:size] (reference table, page data and
            # alignment slack).  Stream it through the bounded hasher before
            # applying any page of this commit.
            hasher = _new_marvin32()
            region_start = offset + STREAM_ENTRY_HEADER_SIZE
            region_length = entry_size - STREAM_ENTRY_HEADER_SIZE
            if not self._hash_region(region_start, region_length, hasher, cancel):
                return STOP_TRUNCATED_ENTRY, False, last_meta
            if hasher.digest() != hash_1:
                return STOP_BAD_HASH1, False, last_meta

            # Entry is fully committed and valid: copy its pages to the
            # primary.  Page blobs are contiguous in the log after the table,
            # in reference order, matching DirtyPage/offset progression.
            page_data_offset = offset + STREAM_ENTRY_HEADER_SIZE + table_size
            log.seek(page_data_offset)
            for i in range(page_count):
                page_offset = refs[2 * i]
                page_size = refs[2 * i + 1]
                bad = self._copy_page(
                    log, primary, page_size,
                    page_offset + STREAM_FIRST_HBIN_OFFSET, cancel)
                if bad is not None:
                    return bad, False, last_meta
                self._pages_applied += 1

            self._entries_applied += 1
            last_meta = (entry_sequence, entry_flags, entry_hbins_size)
            self._emit_progress(
                progress, phase="entry", sequence=entry_sequence,
                offset=offset, entry_size=entry_size,
                hive_flags=entry_flags, hbins_size=entry_hbins_size)

            offset += entry_size
            expected = c_uint32(expected + 1).value

        # unreachable: the while loop always returns

    def _run(self, header_recovery, expected_sequence, cancel, progress):
        self._check_cancel(cancel)

        if header_recovery:
            recover = self._primary_regf.recovery_required()
            if recover.recover_header:
                # The buffered path writes the log's first 512 bytes verbatim
                # over the primary REGF block before reloading it.
                self._primary.seek(0)
                self._primary.write(self._log_header_512)
                self.reload_primary_regf()
            data_recovery = recover.recover_data
        else:
            # recover_hive_continue applies data unconditionally after its
            # sequence gate has passed.
            data_recovery = True

        stop_reason = STOP_NOT_REQUIRED
        completed = True
        if data_recovery:
            start_sequence = (expected_sequence
                              if expected_sequence is not None
                              else self._regf.hive_sequence2())
            stop_reason, completed, last_meta = self._walk_entries(
                start_sequence, cancel, progress)
            if last_meta is not None:
                sequence, hive_flags, hbins_size = last_meta
                self._hive_sequence = sequence
                self._hive_flags = hive_flags
                self._hbins_size = hbins_size
                self.update_regf_header(sequence, hbins_size, hive_flags)

        if progress is not None:
            self._emit_progress(
                progress, phase="done", stop_reason=stop_reason,
                completed=completed, sequence=self._hive_sequence)

        try:
            flush = getattr(self._primary, "flush", None)
            if callable(flush):
                flush()
        except Exception:
            pass

        return StreamingRecoveryResult(
            sequence=self._hive_sequence,
            hive_flags=self._hive_flags,
            hbins_size=self._hbins_size,
            checksum=self._primary_regf.checksum(),
            entries_applied=self._entries_applied,
            pages_applied=self._pages_applied,
            bytes_read=self._bytes_read,
            completed=completed,
            cancelled=False,
            stop_reason=stop_reason,
        )

    def recover_hive(self, cancel=None, progress=None):
        """
        Recover the hive from the transaction log using streaming I/O.
        Returns the sequence number of the last log entry applied or None.
        Semantics match RegistryLog.recover_hive.
        """
        result = self._run(header_recovery=True, expected_sequence=None,
                           cancel=cancel, progress=progress)
        return result.sequence

    def recover_hive_report(self, cancel=None, progress=None):
        """
        Like recover_hive but returns the full StreamingRecoveryResult
        (final metadata, counts and the stop reason).
        """
        return self._run(header_recovery=True, expected_sequence=None,
                         cancel=cancel, progress=progress)

    def recover_hive_continue(self, expected_sequence, cancel=None, progress=None):
        """
        Continue recovery from a second transaction log using streaming I/O.
        Returns the sequence number of the last log entry applied or None
        when the log's first sequence does not match expected_sequence.
        Semantics match RegistryLog.recover_hive_continue.
        """
        report = self.recover_hive_continue_report(
            expected_sequence, cancel=cancel, progress=progress)
        return None if report is None else report.sequence

    def recover_hive_continue_report(self, expected_sequence, cancel=None,
                                      progress=None):
        """
        Like recover_hive_continue but returns the full
        StreamingRecoveryResult, or None when the sequence gate rejects the
        second log (expected_sequence != this log's REGF hive_sequence2).
        """
        if expected_sequence != self._regf.hive_sequence2():
            return None
        return self._run(header_recovery=False,
                          expected_sequence=self._regf.hive_sequence2(),
                          cancel=cancel, progress=progress)


def stream_recover_hive(filelikeobject_primary, filelikeobject_log,
                        cancel=None, progress=None,
                        chunk_size=DEFAULT_STREAM_CHUNK_SIZE):
    """
    Streaming recovery entry point for a single transaction log.

    Opens path-like sources itself and closes any handles it opened.  For
    file-like objects the caller retains ownership.  Returns a
    StreamingRecoveryResult whose sequence / hive_flags / hbins_size /
    checksum are identical to a full RegistryLog(...).recover_hive() run.

    ``cancel`` accepts a CancellationToken, threading.Event or zero-argument
    callable returning truthy; cancellation raises RecoveryCancelled at the
    next checkpoint.  ``progress`` receives a status dict per entry.
    """
    stream = StreamingRegistryLog(
        filelikeobject_primary, filelikeobject_log, chunk_size=chunk_size)
    try:
        return stream.recover_hive_report(cancel=cancel, progress=progress)
    finally:
        stream.close()


# Descriptive aliases for the module-level streaming entry point.
recover_registry_log_streaming = stream_recover_hive
stream_registry_transaction_log = stream_recover_hive
streaming_recover_hive = stream_recover_hive
recover_hive_streaming = stream_recover_hive
recover_streaming_hive = stream_recover_hive
stream_registry_log = stream_recover_hive

# Alternative class names for the streaming counterpart.
RegistryLogStream = StreamingRegistryLog
StreamRegistryLog = StreamingRegistryLog
