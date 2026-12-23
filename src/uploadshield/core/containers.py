"""Shared, cached access to container formats (ZIP) used by several checks.

The central directory is parsed once per upload and kept in ``InspectedFile.cache``
together with an index of member offsets.  Every helper below then costs only the
member it reads: documents with thousands of parts are walked in linear time.
"""

from __future__ import annotations

import bisect
import struct
import zipfile
import zlib
from typing import IO, TYPE_CHECKING

if TYPE_CHECKING:
    import re
    from collections.abc import Generator

    from .upload import InspectedFile

__all__ = [
    "MAX_DIRECTORY_ENTRIES",
    "ZIP_ERRORS",
    "OversizedDirectoryError",
    "open_zip",
    "zip_chunks",
    "zip_entries",
    "zip_head",
    "zip_member",
    "zip_read",
    "zip_search",
]

ZIP_ERRORS = (
    zipfile.BadZipFile,
    zipfile.LargeZipFile,
    OSError,
    ValueError,
    EOFError,
    NotImplementedError,
    KeyError,
    RuntimeError,
    zlib.error,
    struct.error,
)

_LOCAL_HEADER = 30
_CHUNK = 1024 * 1024

#: :mod:`zipfile` builds an object of several hundred bytes for every entry of the central
#: directory before anyone can count them; a directory is not read if it lists more.
MAX_DIRECTORY_ENTRIES = 100_000
_ENTRY = b"PK\x01\x02"
_END = b"PK\x05\x06"
_END64_LOCATOR = b"PK\x06\x07"
_END_SIZE = 22
_MAX_COMMENT = 65_535


class OversizedDirectoryError(zipfile.BadZipFile):
    """The central directory lists more entries than may be read."""

    def __init__(self, entries: int) -> None:
        super().__init__(f"the central directory lists about {entries} entries")
        self.entries = entries


def count_in(fh: IO[bytes], marker: bytes, start: int, end: int) -> int:
    """How often ``marker`` occurs in the bytes from ``start`` to ``end``."""
    fh.seek(start)
    found, carry, left = 0, b"", end - start
    while left > 0 and (chunk := fh.read(min(_CHUNK, left))):
        left -= len(chunk)
        window = carry + chunk
        found += window.count(marker)
        carry = window[-(len(marker) - 1) :]  # too short to hold a marker counted already
    return found


def _directory_entries(fh: IO[bytes]) -> int:
    """At most how many entries the central directory holds that :mod:`zipfile` reads.

    Found the way ``zipfile`` finds it.  Every entry starts with a signature, so counting
    those costs no memory; the number the end record states is the uploader's claim.
    """
    size = fh.seek(0, 2)
    base = max(0, size - _END_SIZE - _MAX_COMMENT)
    fh.seek(base)
    tail = fh.read()
    at = len(tail) - _END_SIZE
    if at < 0 or not (tail.startswith(_END, at) and tail.endswith(b"\x00\x00")):
        at = tail.rfind(_END)
    if at < 0 or at + _END_SIZE > len(tail):
        return 0  # no archive: zipfile says so
    end = base + at
    fh.seek(max(0, end - 20))
    if fh.read(4) == _END64_LOCATOR:
        return count_in(fh, _ENTRY, 0, end)  # sizes are kept elsewhere: count them all
    (length,) = struct.unpack_from("<I", tail, at + 12)
    return count_in(fh, _ENTRY, max(0, end - length), end)


def open_zip(fh: IO[bytes], *, max_entries: int = MAX_DIRECTORY_ENTRIES) -> zipfile.ZipFile:
    """Open a ZIP whose directory lists at most ``max_entries`` entries."""
    entries = _directory_entries(fh)
    if entries > max_entries:
        raise OversizedDirectoryError(entries)
    return zipfile.ZipFile(fh)


class _Archive:
    """An open ZIP over the upload's stream, its members by name and an offset index."""

    def __init__(self, stream: IO[bytes]) -> None:
        self.zip = open_zip(stream)
        self.entries = self.zip.infolist()
        self.by_name = {e.filename: e for e in self.entries}
        self.offsets = sorted(e.header_offset for e in self.entries)

    def overlaps(self, info: zipfile.ZipInfo) -> bool:
        """Whether another member starts inside ``info``'s data (overlapping-entry bombs)."""
        end = info.header_offset + _LOCAL_HEADER + len(info.filename.encode()) + info.compress_size
        index = bisect.bisect_right(self.offsets, info.header_offset)
        duplicate_start = index >= 2 and self.offsets[index - 2] == info.header_offset
        return duplicate_start or (index < len(self.offsets) and self.offsets[index] < end)


def _archive(file: InspectedFile) -> _Archive | None:
    key = "zip.archive"
    if key not in file.cache:
        try:
            with file.open() as fh:
                file.cache[key] = _Archive(fh)
        except ZIP_ERRORS:
            file.cache[key] = None
    return file.cache[key]


def zip_entries(file: InspectedFile) -> list[zipfile.ZipInfo] | None:
    """The central-directory listing, or ``None`` if the file is not a readable ZIP."""
    archive = _archive(file)
    return archive.entries if archive is not None else None


def _member(
    file: InspectedFile, member: str | zipfile.ZipInfo
) -> tuple[_Archive, zipfile.ZipInfo] | None:
    """``member`` is a name (the last entry of that name, as :mod:`zipfile` resolves it)
    or one entry of the listing - the way to reach every entry when names repeat."""
    archive = _archive(file)
    if archive is None:
        return None
    info = member if isinstance(member, zipfile.ZipInfo) else archive.by_name.get(member)
    if info is None:
        return None
    return None if archive.overlaps(info) else (archive, info)


def zip_member(file: InspectedFile, member: str | zipfile.ZipInfo) -> zipfile.ZipInfo | None:
    """A member that can be read safely (exists, does not overlap another one)."""
    found = _member(file, member)
    return found[1] if found is not None else None


def _read(file: InspectedFile, member: str | zipfile.ZipInfo, length: int) -> bytes | None:
    if (found := _member(file, member)) is None:
        return None
    archive, info = found
    try:
        with file.open(), archive.zip.open(info) as stream:
            return stream.read(length)
    except ZIP_ERRORS:
        return None


def zip_head(file: InspectedFile, member: str | zipfile.ZipInfo, length: int) -> bytes | None:
    """The first ``length`` uncompressed bytes of a member (``None`` if unreadable)."""
    return _read(file, member, length)


def zip_chunks(file: InspectedFile, member: str | zipfile.ZipInfo) -> Generator[bytes, None, None]:
    """A member's uncompressed bytes, in pieces (members may be large).

    Yields nothing for a member that is missing or overlaps another one, and stops
    where the member becomes unreadable: such archives are ``ArchiveSafety``'s business.
    Read it to the end, or ``close()`` it, before reading anything else from ``file``.
    """
    if (found := _member(file, member)) is None:
        return
    archive, info = found
    try:
        with file.open(), archive.zip.open(info) as stream:
            while chunk := stream.read(_CHUNK):
                yield chunk
    except ZIP_ERRORS:
        return


def zip_search(
    file: InspectedFile,
    member: str | zipfile.ZipInfo,
    pattern: re.Pattern[bytes],
    *,
    overlap: int = 4096,
) -> bool:
    """Whether ``pattern`` occurs in a member, streamed in chunks (members may be large)."""
    if (found := _member(file, member)) is None:
        return False
    archive, info = found
    carry = b""
    try:
        with file.open(), archive.zip.open(info) as stream:
            while chunk := stream.read(_CHUNK):
                window = carry + chunk
                if pattern.search(window):
                    return True
                carry = window[-overlap:]
    except ZIP_ERRORS:
        return False
    return False


def zip_read(file: InspectedFile, member: str | zipfile.ZipInfo, limit: int) -> bytes | None:
    """Read one member, decompressing at most ``limit`` bytes.

    Returns ``None`` if the member is missing, unreadable, larger than ``limit``, or
    overlaps another entry (such archives are refused by ``ArchiveSafety``; reading
    them would also make :mod:`zipfile` emit warnings).
    """
    data = _read(file, member, limit + 1)
    return None if data is None or len(data) > limit else data
