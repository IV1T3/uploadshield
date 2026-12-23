"""Safety of archives: ZIP containers (plain archives and ZIP-based formats such as OOXML,
ODF and EPUB) and tar archives, plain or compressed with gzip, bzip2 or xz."""

from __future__ import annotations

import bz2
import gzip
import io
import lzma
import re
import stat
import struct
import tarfile
import zipfile
import zlib
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import PurePosixPath
from typing import IO, TYPE_CHECKING, Any, ClassVar, NoReturn, Self, cast

from uploadshield.core.check import Check
from uploadshield.core.containers import (
    MAX_DIRECTORY_ENTRIES,
    ZIP_ERRORS,
    OversizedDirectoryError,
    count_in,
    open_zip,
)
from uploadshield.core.types import GiB, KiB, MiB
from uploadshield.core.violations import Code, Violation

from .basic import DANGEROUS_EXTENSIONS, DANGEROUS_NAMES, extension_segments, name_variants

if TYPE_CHECKING:
    from collections.abc import Generator, Iterator
    from tarfile import TarFile

    from uploadshield.core.types import FileType
    from uploadshield.core.upload import InspectedFile

__all__ = ["ArchiveSafety"]

_DRIVE = re.compile(r"^[a-zA-Z]:")
_LOCAL_HEADER = b"PK\x03\x04"
_LOCAL_HEADER_SIZE = 30
_READ_CHUNK = 1 * MiB
_INFLATE_CHUNK = 1 * MiB
#: Enough of a stream to tell which archive it starts ("ustar" sits at offset 257).
_SNIFF_BYTES = 512
#: The formats opened besides ZIP containers, by the MIME type detected from content.
_FORMATS = {
    "application/x-tar": "tar",
    "application/gzip": "gzip",
    "application/x-bzip2": "bzip2",
    "application/x-xz": "xz",
}
#: What reading a damaged tar archive or compressed stream raises.
_STREAM_ERRORS = (*ZIP_ERRORS, tarfile.TarError, lzma.LZMAError)
_END_RECORD = b"PK\x05\x06"
_DESCRIPTOR = b"PK\x07\x08"
#: Compression methods whose data says itself where it ends.
_DELIMITED = frozenset({zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2})
_ZIP64_EXTRA = 0x0001
_UNICODE_PATH_EXTRA = 0x7075
#: What tarfile may read for one member before it returns it: its header with the
#: extended ones in front (PAX records, GNU long names, sparse maps).  tarfile keeps all of
#: that in memory at some twenty times its size, before a member can be counted.  The
#: limit is the one Go's archive/tar uses.
_MAX_HEADER_BYTES = 1 * MiB
#: The same for a whole walk: per member it may hold, and at least this much.
_HEADER_BYTES_PER_ENTRY = 4 * KiB
_MIN_HEADER_BUDGET = 8 * MiB
#: Records of global PAX headers: tarfile copies them all for every member.
_MAX_GLOBAL_RECORDS = 1_000
#: Files that Windows acts on when they are opened, or merely shown in a folder once
#: extracted (a ``.library-ms`` or ``.theme`` file makes Explorer log on to a server it
#: names).  Only a member's last extension counts: these words are ordinary elsewhere in
#: a name ("dark.theme.css").
_LAUNCHED_EXTENSIONS = frozenset(
    {
        "library-ms", "searchconnector-ms", "search-ms", "theme", "themepack",
        "deskthemepack", "rdp", "msix", "msixbundle", "appx", "appxbundle",
        "appinstaller", "diagcab", "msu", "xbap", "ps2", "ps2xml", "psc1", "wll",
        "xla", "xlam",
    }
)  # fmt: skip


def _dangerous_member(name: str) -> bool:
    """A member that servers would execute or obey once the archive is extracted.

    Judged as extractors write it: tarfile stores a *regular* member named
    ``shell.php/`` as the file ``shell.php`` (Windows also drops a trailing ``\\``).
    Like an uploaded file's name it is also judged as later layers may decode it.
    """
    if name.isascii() and "%" not in name:
        return _dangerous_name(name)
    return any(_dangerous_name(variant) for variant, _ in name_variants(name))


def _dangerous_name(name: str) -> bool:
    basename = name.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1].lower()
    segments = list(extension_segments(basename))
    return (
        basename in DANGEROUS_NAMES
        or not DANGEROUS_EXTENSIONS.isdisjoint(segments)
        or (bool(segments) and segments[-1] in _LAUNCHED_EXTENSIONS)
    )


def _unsafe_path(name: str) -> bool:
    normalized = name.replace("\\", "/")
    return (
        normalized.startswith("/")
        or bool(_DRIVE.match(normalized))
        or ".." in PurePosixPath(normalized).parts
        or "\x00" in name
    )


def _special(member: tarfile.TarInfo) -> bool:
    """Links, devices and FIFOs: extracting them writes outside the archive's files."""
    return member.issym() or member.islnk() or member.isdev()


def _format(file_type: FileType | None) -> str | None:
    if file_type is None:
        return None
    return "zip" if file_type.container == "zip" else _FORMATS.get(file_type.mime)


def _archive_kind(head: bytes) -> str | None:
    """The format of the archive that ``head`` starts, among those this check opens."""
    if head.startswith(_LOCAL_HEADER):
        return "zip"
    if head.startswith(b"\x1f\x8b\x08"):
        return "gzip"
    if head.startswith(b"BZh") and head[3:4].isdigit() and head[3:4] != b"0":
        return "bzip2"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if _tar_header_at(head, 0):  # what tar readers check; the "ustar" magic is optional
        return "tar"
    return None


def _tar_header_at(data: bytes, start: int) -> bool:
    """Whether tar readers accept the 512 bytes at ``start`` as a header: its checksum
    field holds the block's sum.  Old (V7) archives have no ``ustar`` magic, and GNU tar
    skips data until it finds such a block, so the checksum is what counts."""
    if len(data) < start + 512:
        return False
    digits = data[start + 148 : start + 156].split(b"\x00", 1)[0].strip(b" ")
    if not digits or digits.strip(b"01234567"):  # cheap: most blocks fail here
        return False
    block = data[start : start + 512]
    unsigned = 256 + sum(block[:148]) + sum(block[156:])  # the field counts as spaces
    signed = 256 + sum(struct.unpack_from("148b8x356b", block))
    return int(digits, 8) in (unsigned, signed)


def _decompressor(kind: str, fh: IO[bytes]) -> io.BufferedIOBase:
    if kind == "gzip":
        return gzip.GzipFile(fileobj=fh, mode="rb")
    if kind == "bzip2":
        return bz2.BZ2File(fh)
    return lzma.LZMAFile(fh, format=lzma.FORMAT_XZ)


def _at(member: str | None) -> dict[str, str]:
    """The ``member`` detail, for violations that concern a member, not the upload."""
    return {"member": member} if member else {}


class _Stop(Exception):  # noqa: N818 - control flow, not an error
    """The walk found enough to refuse the archive."""


class _DamagedHeader(tarfile.ReadError):
    """A tar header that cannot be read: another extractor may read a member there."""


#: tarfile's signals for a zero block and for the end of the stream.  Not in
#: ``tarfile.__all__`` (nor in typeshed), but unchanged since Python 3.2.
_END_OF_HEADERS: tuple[type[Exception], ...] = (
    tarfile.EOFHeaderError,  # ty: ignore[unresolved-attribute]
    tarfile.EmptyHeaderError,  # ty: ignore[unresolved-attribute]
)
_HEADER_ERROR = tarfile.HeaderError


class _Header(tarfile.TarInfo):
    """Tar headers, read so that only zero blocks are skipped.

    The walk reads with ``ignore_zeros`` to find members hidden after an
    end-of-archive marker; tarfile would then also skip *damaged* headers without a
    word, and a lenient extractor may extract a member from one.  Those end the walk.

    ``meter`` (set on a subclass made for each archive) bounds what a header makes
    tarfile read; extended headers call this method again for the one that follows.
    """

    __slots__ = ()
    meter: ClassVar[_HeaderMeter]

    @classmethod
    def fromtarfile(cls, tarfile: TarFile) -> Self:
        try:
            with cls.meter.header():
                return super().fromtarfile(tarfile)
        except _END_OF_HEADERS:
            raise  # a zero block, or the end of the stream
        except _HEADER_ERROR as exc:
            raise _DamagedHeader(str(exc)) from None


class _HeaderMeter:
    """The stream a tar archive is read from: refuses headers that ask for too much
    *while* tarfile reads them, as it would hold all of one in memory first."""

    def __init__(self, walk: _Walk, source: IO[bytes], archive: str | None) -> None:
        self._walk = walk
        self._source = source
        self._archive = archive
        self._depth = 0
        self._read = 0

    @contextmanager
    def header(self) -> Generator[None]:
        if self._depth == 0:
            self._read = 0
        self._depth += 1
        try:
            yield
        finally:
            self._depth -= 1

    def read(self, size: int) -> bytes:
        data = self._source.read(size)
        if self._depth:
            self._read += len(data)
            if self._read > _MAX_HEADER_BYTES:
                self.refuse()
        return data

    def refuse(self) -> NoReturn:
        self._walk.stop(
            Code.ARCHIVE_BOMB, "The archive expands to an unsafe size.",
            archive=self._archive, reason="headers",
        )  # fmt: skip


@dataclass(frozen=True, slots=True)
class ArchiveSafety(Check):
    """Refuse archive bombs, path traversal ("zip slip"), links, encrypted members, and
    members that servers would execute or obey once extracted (``shell.php``,
    ``.htaccess``; ``check_member_names=False`` to allow them).

    It opens ZIP containers (plain archives, OOXML, ODF, EPUB, JAR, APK) and tar
    archives, plain or compressed with gzip, bzip2 or xz; a gzip, bzip2 or xz file that
    holds no archive is measured like a member, and refused if a tar header hides
    further in (tar skips to it).  Tar is recognised by its header checksum, as tar
    readers do, so old archives without the ``ustar`` magic count.  7-Zip and RAR are
    not opened
    (:data:`~uploadshield.checks.UNINSPECTED_ARCHIVES`).

    Sizes are *measured*, not taken from the headers (OWASP: "secure ZIP size
    calculation"): every member is inflated as a stream - nothing is stored - and must
    expand to exactly the size and CRC its header declares.  A header that understates
    the size is refused as soon as the extra byte appears, so lying archives cost no more
    than they claim.  Tar headers are bounded while they are read (1 MiB for one member).
    Compressed tar archives are measured as they decompress, against the same budget and
    ratio.  Archives inside archives (``42.zip``, documents embedded
    in documents, ``site.zip`` inside ``backup.tar.gz``) are walked the same way up to
    ``max_depth`` levels, sharing one entry and byte budget.

    A ZIP is described twice, by its central directory and by a header in front of each
    member, and extractors that read it as a stream only see the latter.  Both must tell
    the same story: members may not overlap, their two headers must agree, every name
    a header offers is judged, and data that belongs to no member may not hold another
    one (:class:`_Layout`).

    For ZIP, the cheap declared-size checks still run first, from the central directory
    alone: entry count, total size, compression ratio and *overlapping entries* (the
    trick behind non-recursive bombs).  ``verify_sizes=False`` restores that header-only
    mode for ZIP; tar archives keep their headers inside the stream, so they are always
    read through.  Tar members hidden behind an end-of-archive marker are judged too, as
    ``tar --ignore-zeros`` would extract them; a damaged tar header is refused.
    """

    _deconstruct_module = "uploadshield.checks"
    name = "archive"

    max_entries: int = 10_000
    max_uncompressed_bytes: int = 1 * GiB
    max_ratio: int = 100
    ratio_threshold_bytes: int = 10 * MiB
    allow_encrypted: bool = False
    verify_sizes: bool = True
    check_member_names: bool = True
    max_depth: int = 3
    max_nested_bytes: int = 64 * MiB

    def applies(self, file: InspectedFile) -> bool:
        return _format(file.file_type) is not None

    def run(self, file: InspectedFile) -> Iterator[Violation]:
        kind = _format(file.file_type)
        if kind is None:
            return
        walk = _Walk(self)
        try:
            with file.open() as fh:
                walk.open(fh, kind, file.size, depth=0, prefix="")
        except _Stop:
            pass
        yield from walk.found


@dataclass
class _Walk:
    check: ArchiveSafety
    found: list[Violation] = field(default_factory=list)
    entries: int = 0
    declared: int = 0
    inflated: int = 0
    header_bytes: int = 0

    def note(self, code: Code, message: str, **details: object) -> None:
        """Record a violation and keep walking (more problems may follow)."""
        self.found.append(self.check.violation(code, message, **details))

    def stop(self, code: Code, message: str, **details: object) -> NoReturn:
        """Record a violation that ends the walk: nothing after it can be trusted."""
        self.note(code, message, **details)
        raise _Stop

    def open(
        self,
        fh: IO[bytes],
        kind: str,
        size: int,
        *,
        depth: int,
        prefix: str,
        member: str | None = None,
        inner: bool = False,
    ) -> None:
        """Walk an archive of ``kind``: the upload, or one found ``inner`` another."""
        try:
            if kind == "zip":
                try:
                    limit = max(self.check.max_entries, MAX_DIRECTORY_ENTRIES)
                    zf = open_zip(fh, max_entries=limit)
                except OversizedDirectoryError as exc:
                    self.stop(
                        Code.ARCHIVE_BOMB,
                        "The archive expands to an unsafe size.",
                        entries=exc.entries,
                        **_at(member),
                    )
                except ZIP_ERRORS:
                    if inner:
                        return  # starts like a ZIP but is none: an ordinary member
                    raise
                with zf:
                    self.archive(zf, fh, size, depth=depth, prefix=prefix)
            elif kind == "tar":
                self.tar(fh, depth=depth, prefix=prefix)
            else:
                self.stream(fh, kind, size, depth=depth, prefix=prefix)
        except _STREAM_ERRORS:
            self.stop(Code.ARCHIVE_CORRUPT, "The archive is damaged or unreadable.", **_at(member))

    def nested(
        self, data: bytes, kind: str, *, depth: int, prefix: str, member: str | None
    ) -> None:
        """Walk an archive found inside another one, at nesting level ``depth``."""
        if depth > self.check.max_depth:
            self.stop(
                Code.ARCHIVE_BOMB, "The archive contains too many nested archives.", **_at(member)
            )
        stream = io.BytesIO(data)
        self.open(stream, kind, len(data), depth=depth, prefix=prefix, member=member, inner=True)

    def tar(self, stream: IO[bytes], *, depth: int, prefix: str) -> None:
        """Walk a tar archive member by member, in one pass, as an extractor reads it.

        ``ignore_zeros`` reads on past end-of-archive markers, the way
        ``tar --ignore-zeros`` extracts, so that no member can hide behind one; a damaged
        header ends the walk instead (:class:`_Header`).
        """
        check = self.check
        unsafe: list[str] = []
        dangerous: list[str] = []
        meter = _HeaderMeter(self, stream, prefix.removesuffix("/") or None)
        header = type("_MeteredHeader", (_Header,), {"__slots__": (), "meter": meter})
        budget = max(_MIN_HEADER_BUDGET, check.max_entries * _HEADER_BYTES_PER_ENTRY)
        try:
            with tarfile.open(
                fileobj=cast("IO[bytes]", meter), mode="r|", ignore_zeros=True, tarinfo=header
            ) as tf:
                while (info := tf.next()) is not None:
                    # tarfile would keep every header until the end.
                    tf.members = []  # ty: ignore[unresolved-attribute] - not in its stub
                    self.header_bytes += info.offset_data - info.offset
                    if self.header_bytes > budget or len(tf.pax_headers) > _MAX_GLOBAL_RECORDS:
                        meter.refuse()
                    if info.size < 0:  # a size that would send the reader backwards
                        raise tarfile.HeaderError("negative member size")
                    self.entries += 1
                    self.declared += info.size  # sparse members count at their full size
                    if (
                        self.entries > check.max_entries
                        or self.declared > check.max_uncompressed_bytes
                    ):
                        self.stop(
                            Code.ARCHIVE_BOMB,
                            "The archive expands to an unsafe size.",
                            entries=self.entries,
                            uncompressed=self.declared,
                            archive=prefix.removesuffix("/") or None,
                        )
                    name = prefix + info.name
                    if _unsafe_path(info.name) or _special(info):
                        unsafe.append(name)
                    if info.isdir():
                        continue
                    if check.check_member_names and _dangerous_member(info.name):
                        dangerous.append(name)
                    if not _special(info):
                        self.tar_member(tf, info, depth=depth, name=name)
        finally:
            # Reported even when the walk stops early: every one of them was seen.
            if unsafe:
                self.note(
                    Code.ARCHIVE_UNSAFE_PATH,
                    "The archive contains unsafe paths or links.",
                    paths=unsafe[:10],
                )
            if dangerous:
                self.note(
                    Code.ARCHIVE_DANGEROUS_MEMBER,
                    "The archive contains files that servers could execute.",
                    members=dangerous[:10],
                )

    def tar_member(
        self, tf: tarfile.TarFile, info: tarfile.TarInfo, *, depth: int, name: str
    ) -> None:
        """Walk a tar member that is itself an archive; skip any other member's data."""
        reader = tf.extractfile(info)
        if reader is None:
            return
        head = reader.read(_SNIFF_BYTES)
        kind = _archive_kind(head)
        if kind is None:
            return
        if info.size > self.check.max_nested_bytes:
            self.stop(
                Code.ARCHIVE_BOMB,
                "The archive contains an archive too large to inspect.",
                member=name,
            )
        data = head + reader.read(info.size - len(head))
        self.nested(data, kind, depth=depth + 1, prefix=f"{name}/", member=name)

    def stream(self, fh: IO[bytes], kind: str, size: int, *, depth: int, prefix: str) -> None:
        """A gzip, bzip2 or xz stream: measured as it decompresses, and walked when it
        holds an archive.  A tar inside is the same archive (``.tar.gz``); any other
        archive inside is nested one level deeper.

        tar readers skip data until they find a header, so ``tar -xzf`` extracts a tar
        archive hidden behind anything else: content that is not walked as tar must not
        hold a header block anywhere.
        """
        label = prefix.removesuffix("/") or None
        with _decompressor(kind, fh) as raw:
            out = _Output(self, raw, compressed=size, archive=label)
            inner = _archive_kind(out.peek(_SNIFF_BYTES))
            if inner == "tar":
                self.tar(cast("IO[bytes]", out), depth=depth, prefix=prefix)
            elif inner is not None:
                data = out.read_up_to(self.check.max_nested_bytes + 1)
                if len(data) > self.check.max_nested_bytes:
                    self.stop(
                        Code.ARCHIVE_BOMB,
                        "The archive contains an archive too large to inspect.",
                        **_at(label),
                    )
                self.hidden_tar(data, end=len(data), offset=0, label=label)
                self.nested(data, inner, depth=depth + 1, prefix=prefix, member=label)
            else:
                offset, rest = 0, b""  # read to the end, measuring it
                while chunk := out.read(_INFLATE_CHUNK):
                    data = rest + chunk
                    end = len(data) - len(data) % 512
                    self.hidden_tar(data, end=end, offset=offset, label=label)
                    offset, rest = offset + end, data[end:]

    def hidden_tar(self, data: bytes, *, end: int, offset: int, label: str | None) -> None:
        """Refuse a tar header among the 512-byte blocks of ``data[:end]``."""
        for start in range(0, end - end % 512, 512):
            if _tar_header_at(data, start):
                self.stop(
                    Code.ARCHIVE_CORRUPT,
                    "The archive is damaged or unreadable.",
                    **_at(label),
                    tar_header_at=offset + start,
                )

    def inflate(self, count: int, *, produced: int, compressed: int, archive: str | None) -> None:
        """Count decompressed bytes; refuse once the budget or the ratio is exceeded."""
        check = self.check
        self.inflated += count
        if self.inflated > check.max_uncompressed_bytes or (
            produced > check.ratio_threshold_bytes and produced > check.max_ratio * compressed
        ):
            self.stop(
                Code.ARCHIVE_BOMB,
                "The archive expands to an unsafe size.",
                archive=archive,
                measured_at_least=produced,
            )

    def archive(
        self, zf: zipfile.ZipFile, fh: IO[bytes], size: int, *, depth: int, prefix: str
    ) -> None:
        check = self.check
        entries = zf.infolist()
        self.entries += len(entries)
        declared = sum(e.file_size for e in entries)
        self.declared += declared
        compressed = sum(e.compress_size for e in entries)
        overlapping = compressed + _LOCAL_HEADER_SIZE * len(entries) > size
        ratio = declared / max(compressed, 1)
        if (
            self.entries > check.max_entries
            or self.declared > check.max_uncompressed_bytes
            or overlapping
            or (declared > check.ratio_threshold_bytes and ratio > check.max_ratio)
        ):
            self.stop(
                Code.ARCHIVE_BOMB,
                "The archive expands to an unsafe size.",
                entries=self.entries,
                uncompressed=self.declared,
                ratio=round(ratio, 1),
                overlapping=overlapping,
                archive=prefix or None,
            )

        layout = _Layout(zf, fh, size)
        if layout.overlapping:
            self.stop(
                Code.ARCHIVE_BOMB,
                "The archive expands to an unsafe size.",
                entries=self.entries,
                overlapping=True,
                archive=prefix or None,
            )
        names = [(prefix + e.filename, e, layout.names(e)) for e in entries]
        unsafe = [name for name, _, given in names if any(map(_unsafe_path, given))]
        links = [prefix + e.filename for e in entries if stat.S_ISLNK(e.external_attr >> 16)]
        if unsafe or links:
            self.note(
                Code.ARCHIVE_UNSAFE_PATH,
                "The archive contains unsafe paths or links.",
                paths=(unsafe + links)[:10],
            )
        if check.check_member_names and (
            dangerous := [
                name
                for name, e, given in names
                if any(not n.endswith("/") and _dangerous_member(n) for n in given)
            ]
        ):
            self.note(
                Code.ARCHIVE_DANGEROUS_MEMBER,
                "The archive contains files that servers could execute.",
                members=dangerous[:10],
            )
        encrypted = [e for e in entries if e.flag_bits & 0x1]
        if encrypted and not check.allow_encrypted:
            self.note(
                Code.ARCHIVE_ENCRYPTED,
                "Encrypted archives cannot be checked and are not allowed.",
            )
        else:
            for info in entries:
                # The contents of encrypted members cannot be measured.
                measured = (
                    check.verify_sizes
                    and not info.flag_bits & 0x1
                    and bool(info.compress_size or not info.is_dir())
                )
                if measured:
                    self.member(zf, fh, info, depth=depth, prefix=prefix)
                # A header that is not listed may be harmless: an archive in the archive
                # has some.  It is, if no reader can lose its place and arrive there.
                if (
                    layout.unlisted_headers
                    and layout.problem is None  # the first one decides: no work for the rest
                    and not (measured and info.compress_type in _DELIMITED)
                    and not self.ends_where_stated(zf, fh, info)
                ):
                    layout.problem = layout.problem or ("unlisted data", info.filename)
        # Last, as a member that lies about its size was named more precisely above.
        if layout.problem is not None:
            reason, culprit = layout.problem
            self.stop(
                Code.ARCHIVE_CORRUPT,
                "The archive is damaged or unreadable.",
                reason=reason,
                **_at(prefix + culprit if culprit else prefix.removesuffix("/")),
            )

    def member(
        self, zf: zipfile.ZipFile, fh: IO[bytes], info: zipfile.ZipInfo, *, depth: int, prefix: str
    ) -> None:
        check = self.check
        name = prefix + info.filename
        could_nest = info.file_size <= check.max_nested_bytes
        limit = min(info.file_size, self.remaining()) + 1
        measured = _inflate(zf, fh, info, limit=limit, keep=could_nest)
        if measured is None:
            self.stop(Code.ARCHIVE_CORRUPT, "The archive is damaged or unreadable.", member=name)
        actual, crc, data = measured
        self.inflated += actual
        if actual > info.file_size or self.inflated > check.max_uncompressed_bytes:
            self.stop(
                Code.ARCHIVE_BOMB,
                "The archive expands to an unsafe size.",
                member=name,
                declared=info.file_size,
                measured_at_least=actual,
            )
        if actual != info.file_size or crc != info.CRC:
            self.stop(Code.ARCHIVE_CORRUPT, "The archive is damaged or unreadable.", member=name)
        if data is None:
            if not could_nest and _starts_as_archive(zf, fh, info):
                self.stop(
                    Code.ARCHIVE_BOMB,
                    "The archive contains an archive too large to inspect.",
                    member=name,
                )
            return
        if kind := _archive_kind(data):  # always set: only archives are kept
            self.nested(data, kind, depth=depth + 1, prefix=f"{name}/", member=name)

    def ends_where_stated(self, zf: zipfile.ZipFile, fh: IO[bytes], info: zipfile.ZipInfo) -> bool:
        """Whether a member that was not measured ends where the headers say, for a reader
        that goes by the data itself (see ``_require_end``)."""
        start = _data_offset(fh, info)
        if info.compress_type == zipfile.ZIP_STORED or start is None:
            return True  # judged by _Layout
        if info.flag_bits & 0x1 or info.compress_type not in _DELIMITED or not info.compress_size:
            return False
        limit = min(info.file_size, self.remaining()) + 1
        measured = _inflate(zf, fh, info, limit=limit, keep=False)
        if measured is None or measured[0] >= limit:
            return False
        self.inflated += measured[0]
        return True

    def remaining(self) -> int:
        return self.check.max_uncompressed_bytes - self.inflated


class _Layout:
    """Where the members of a ZIP lie, and whether the headers in front of them say what
    the central directory says.

    ``overlapping`` is set when two members share bytes, ``problem`` when an extractor
    that reads the file as a stream (libarchive from a pipe, Java's ``ZipInputStream``)
    would find other members than the directory lists.  ``unlisted_headers`` says that the
    file holds more headers of members than it lists, wherever they are.
    """

    def __init__(self, zf: zipfile.ZipFile, fh: IO[bytes], size: int) -> None:
        self._fh = fh
        self._names: dict[int, set[str]] = {}  # by offset: a name may occur twice
        self.overlapping = False
        self.problem: tuple[str, str] | None = None
        self.unlisted_headers = count_in(fh, _LOCAL_HEADER, 0, size) > len(zf.infolist())
        position = 0
        for info in sorted(zf.infolist(), key=lambda e: e.header_offset):
            if info.header_offset < position:
                if info.header_offset < 0:
                    self.problem = ("offset", info.filename)
                else:
                    self.overlapping = True
                return
            if self._hides_member(position, info.header_offset):
                self.problem = ("unlisted data", "")
                return
            length = self._header(info)
            if length is None:
                self.problem = ("header mismatch", info.filename)
                return
            position = info.header_offset + length + info.compress_size
        if position > zf.start_dir:
            self.overlapping = True
        elif self._hides_member(position, zf.start_dir) or self._trailer(zf, size):
            self.problem = ("unlisted data", "")

    def names(self, info: zipfile.ZipInfo) -> set[str]:
        """Every name an extractor may give the member: the plain one, and the Unicode
        path that either header may carry besides."""
        return self._names.get(info.header_offset, set()) | {info.filename, info.orig_filename}

    def _hides_member(self, start: int, end: int) -> bool:
        return end > start and count_in(self._fh, _LOCAL_HEADER, start, end) > 0

    def _trailer(self, zf: zipfile.ZipFile, size: int) -> bool:
        """Whether what follows the directory holds a member or a second end record."""
        end = zf.start_dir
        for _ in zf.infolist():
            self._fh.seek(end)
            lengths = struct.unpack("<HHH", self._fh.read(46)[28:34])
            end += 46 + sum(lengths)
        return self._hides_member(end, size) or count_in(self._fh, _END_RECORD, end, size) > 1

    def _header(self, info: zipfile.ZipInfo) -> int | None:
        """The length of the member's own header; ``None`` if it contradicts ``info``."""
        fh = self._fh
        fh.seek(info.header_offset)
        header = fh.read(_LOCAL_HEADER_SIZE)
        if len(header) < _LOCAL_HEADER_SIZE or not header.startswith(_LOCAL_HEADER):
            return None
        flags, method = struct.unpack_from("<HH", header, 6)
        crc, packed, unpacked, name_length, extra_length = struct.unpack_from("<IIIHH", header, 14)
        name = fh.read(name_length)
        extra = fh.read(extra_length)
        if not _same_name(name, info):
            return None
        self._names[info.header_offset] = {
            path
            for source in (info.extra, extra)
            if (path := _unicode_path(_extra_fields(source))) is not None
        }
        fields = _extra_fields(extra)
        if 0xFFFFFFFF in (packed, unpacked):  # ZIP64: the sizes are in an extra field
            sizes = fields.get(_ZIP64_EXTRA, b"")
            values = list(struct.unpack_from(f"<{len(sizes) // 8}Q", sizes))
            unpacked = values.pop(0) if unpacked == 0xFFFFFFFF and values else unpacked
            packed = values.pop(0) if packed == 0xFFFFFFFF and values else packed
        stated = (crc, packed, unpacked)
        listed = (info.CRC, info.compress_size, info.file_size)
        length = _LOCAL_HEADER_SIZE + name_length + extra_length
        if method != info.compress_type or (flags ^ info.flag_bits) & 0x1:
            return None
        if method == zipfile.ZIP_STORED and not flags & 0x1 and listed[1] != listed[2]:
            return None  # readers differ in which of the two sizes they go by
        if not flags & 0x8:
            return length if stated == listed else None
        # The sizes follow the data, in a descriptor; here they are zero (or right).
        if any(given not in (0, known) for given, known in zip(stated, listed, strict=True)):
            return None
        start = info.header_offset + length
        end = start + info.compress_size
        # Deflated data says itself where it ends.  With any other, a stream reader looks
        # for the descriptor's signature: data that contains one ends early for it, and may
        # go on with a member.
        signed = method != zipfile.ZIP_DEFLATED
        if signed and count_in(fh, _DESCRIPTOR, start, end):
            return None
        if not self._descriptor_at(end, listed, signed=signed, wide=_ZIP64_EXTRA in fields):
            return None
        return length

    def _descriptor_at(
        self, position: int, listed: tuple[int, int, int], *, signed: bool, wide: bool
    ) -> bool:
        """Whether the descriptor (CRC and sizes, after a signature that may be missing)
        stands where a stream reader needs it.  Without it, or if it is shorter than the
        reader takes it to be, the reader loses its place and searches for the next header
        - inside the data of the members that follow."""
        self._fh.seek(position)
        record = self._fh.read(24)
        if record.startswith(_DESCRIPTOR):
            record = record[4:]
        elif signed:
            return False
        layouts = ("<IQQ",) if wide else ("<III", "<IQQ")
        return any(
            len(record) >= struct.calcsize(layout) and struct.unpack_from(layout, record) == listed
            for layout in layouts
        )


def _extra_fields(extra: bytes) -> dict[int, bytes]:
    fields: dict[int, bytes] = {}
    position = 0
    while position + 4 <= len(extra):
        kind, length = struct.unpack_from("<HH", extra, position)
        fields.setdefault(kind, extra[position + 4 : position + 4 + length])
        position += 4 + length
    return fields


def _unicode_path(fields: dict[int, bytes]) -> str | None:
    """The name in a Unicode Path field (version, CRC of the plain name, UTF-8 name)."""
    field = fields.get(_UNICODE_PATH_EXTRA, b"")
    return field[5:].decode("utf-8", "replace") if len(field) > 5 else None


def _starts_as_archive(zf: zipfile.ZipFile, fh: IO[bytes], info: zipfile.ZipInfo) -> bool:
    measured = _inflate(zf, fh, info, limit=_SNIFF_BYTES, keep=True)
    return measured is not None and measured[2] is not None


def _data_offset(fh: IO[bytes], info: zipfile.ZipInfo) -> int | None:
    if info.header_offset < 0:  # a damaged central directory
        return None
    fh.seek(info.header_offset)
    header = fh.read(_LOCAL_HEADER_SIZE)
    if len(header) < _LOCAL_HEADER_SIZE or not header.startswith(_LOCAL_HEADER):
        return None
    name_length, extra_length = struct.unpack_from("<HH", header, 26)
    if not _same_name(fh.read(name_length), info):
        return None
    return info.header_offset + _LOCAL_HEADER_SIZE + name_length + extra_length


def _same_name(local_name: bytes, info: zipfile.ZipInfo) -> bool:
    """Extractors that follow the local header must see the name that was checked: a
    local "config.php" behind a central "config.txt" is refused like zipfile does."""
    encoding = "utf-8" if info.flag_bits & 0x800 else "cp437"
    return local_name.decode(encoding, "replace") == info.orig_filename


def _compressed(fh: IO[bytes], start: int, length: int) -> Iterator[bytes]:
    fh.seek(start)
    while length > 0:
        chunk = fh.read(min(_READ_CHUNK, length))
        if not chunk:
            raise EOFError("truncated member")
        length -= len(chunk)
        yield chunk


def _require_end(stream: Any, rest: Iterator[bytes]) -> None:
    """The compressed data must end where the directory says.  A reader that takes the
    file as a stream goes on where the data itself ends, and finds a member there that
    the directory does not list."""
    if not stream.eof or stream.unused_data or next(rest, None) is not None:
        raise zipfile.BadZipFile("the compressed data does not end where it should")


def _output(
    zf: zipfile.ZipFile, fh: IO[bytes], info: zipfile.ZipInfo, start: int
) -> Iterator[bytes]:
    """The member's uncompressed bytes, in bounded pieces, decompressed lazily."""
    chunks = _compressed(fh, start, info.compress_size)
    if info.compress_type == zipfile.ZIP_STORED:
        yield from chunks
    elif info.compress_type == zipfile.ZIP_DEFLATED:
        inflate = zlib.decompressobj(-zlib.MAX_WBITS)
        for chunk in chunks:
            yield inflate.decompress(chunk, _INFLATE_CHUNK)
            while inflate.unconsumed_tail:
                yield inflate.decompress(inflate.unconsumed_tail, _INFLATE_CHUNK)
        yield inflate.flush()
        _require_end(inflate, chunks)
    elif info.compress_type == zipfile.ZIP_BZIP2:
        unbzip = bz2.BZ2Decompressor()
        for chunk in chunks:
            yield unbzip.decompress(chunk, _INFLATE_CHUNK)
            while not unbzip.eof and not unbzip.needs_input:
                yield unbzip.decompress(b"", _INFLATE_CHUNK)
        _require_end(unbzip, chunks)
    else:  # LZMA and others: zipfile reads at most the declared size (CRC-checked)
        with zf.open(info) as stream:
            while piece := stream.read(_INFLATE_CHUNK):
                yield piece


def _inflate(
    zf: zipfile.ZipFile, fh: IO[bytes], info: zipfile.ZipInfo, *, limit: int, keep: bool
) -> tuple[int, int, bytes | None] | None:
    """Stream one member: ``(size, crc32, data)``; ``None`` if it cannot be read.

    Decompression stops once ``limit`` bytes came out (callers pass one byte more than
    the member may have), so a lying header is caught without inflating the rest.
    ``data`` is kept only if ``keep`` is set *and* the member starts like an archive.
    """
    size, crc = 0, 0
    kept: bytearray | None = bytearray() if keep else None
    sniffed = False
    try:
        start = _data_offset(fh, info)
        if start is None:
            return None
        for piece in _output(zf, fh, info, start):
            size += len(piece)
            crc = zlib.crc32(piece, crc)
            if kept is not None:
                kept += piece
                if not sniffed and len(kept) >= _SNIFF_BYTES:
                    sniffed = True
                    if _archive_kind(bytes(kept[:_SNIFF_BYTES])) is None:
                        kept = None  # not an archive: nothing to keep
            if size >= limit:
                break
    except (*ZIP_ERRORS, EOFError):
        return None
    if kept is not None and not sniffed and _archive_kind(bytes(kept)) is None:
        kept = None  # a short member that is no archive
    return size, crc, bytes(kept) if kept is not None else None


class _Output:
    """A decompressed stream, counted against the walk's budget as it is read."""

    def __init__(
        self, walk: _Walk, source: io.BufferedIOBase, *, compressed: int, archive: str | None
    ) -> None:
        self._walk = walk
        self._source = source
        self._compressed = compressed
        self._archive = archive
        self._pending = b""
        self.produced = 0

    def peek(self, size: int) -> bytes:
        """The next ``size`` bytes (fewer at the end), left to be read again."""
        while len(self._pending) < size and (chunk := self._pull(size - len(self._pending))):
            self._pending += chunk
        return self._pending

    def read(self, size: int) -> bytes:
        if self._pending:
            taken = self._pending[:size]
            self._pending = self._pending[len(taken) :]
            return taken
        return self._pull(size)

    def read_up_to(self, size: int) -> bytes:
        parts: list[bytes] = []
        wanted = size
        while wanted > 0 and (chunk := self.read(wanted)):
            parts.append(chunk)
            wanted -= len(chunk)
        return b"".join(parts)

    def _pull(self, size: int) -> bytes:
        chunk = self._source.read(min(size, _INFLATE_CHUNK))
        self.produced += len(chunk)
        self._walk.inflate(
            len(chunk), produced=self.produced, compressed=self._compressed, archive=self._archive
        )
        return chunk
