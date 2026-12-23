"""ArchiveSafety: ZIP bombs, zip slip, links and encryption."""

from __future__ import annotations

import gzip
import io
import random
import struct
import tarfile
import tracemalloc
import zipfile
import zlib
from typing import Any

import pytest

from tests.support import corpus
from tests.support.engine import codes
from uploadshield import Policy, Upload, presets, validate
from uploadshield.checks import (
    ArchiveSafety,
)

ZIP_POLICY = Policy(allowed_types={"application/zip"})


@pytest.mark.parametrize(
    "member", ["../../etc/passwd", "/etc/passwd", "C:/Windows/win.ini", "a/../../b", "..\\..\\x"]
)
def test_zip_slip_is_refused(member: str) -> None:
    assert codes(corpus.zip_with_member_name(member), "a.zip", ZIP_POLICY) == (
        "archive_unsafe_path",
    )


def test_zip_symlinks_encryption_and_corruption() -> None:
    assert codes(corpus.zip_with_symlink(), "a.zip", ZIP_POLICY) == ("archive_unsafe_path",)
    assert codes(corpus.zip_encrypted_flag(), "a.zip", ZIP_POLICY) == ("archive_encrypted",)
    lenient = ZIP_POLICY.replace(content_checks=(ArchiveSafety(allow_encrypted=True),))
    assert codes(corpus.zip_encrypted_flag(), "a.zip", lenient) == ()
    assert codes(b"PK\x03\x04" + b"\x00" * 100, "a.zip", ZIP_POLICY) == ("archive_corrupt",)


def test_zip_bombs_are_refused() -> None:
    assert codes(corpus.zip_bomb_ratio(), "a.zip", ZIP_POLICY) == ("archive_bomb",)
    assert codes(corpus.zip_bomb_overlapping(), "a.zip", ZIP_POLICY) == ("archive_bomb",)
    many = corpus.build_zip({f"{i}.txt": b"x" for i in range(30)})
    capped = ZIP_POLICY.replace(content_checks=(ArchiveSafety(max_entries=10),))
    assert codes(many, "a.zip", capped) == ("archive_bomb",)
    assert codes(corpus.build_zip({"ok.txt": b"hello" * 100}), "a.zip", ZIP_POLICY) == ()


# --------------------------------------------------------------------------- #
# Measured sizes (secure size calculation) and nested archives
# --------------------------------------------------------------------------- #


def test_nested_archives_too_large_to_inspect_are_refused() -> None:
    nested = corpus.build_zip({"big.zip": corpus.build_zip({"a.txt": b"a" * 5000})})
    small_window = ZIP_POLICY.replace(content_checks=(ArchiveSafety(max_nested_bytes=100),))
    assert codes(nested, "a.zip", small_window) == ("archive_bomb",)
    assert codes(nested, "a.zip", ZIP_POLICY) == ()
    # A large member that is no archive is fine.
    plain = corpus.build_zip({"data.bin": bytes(range(256)) * 50})
    assert codes(plain, "a.zip", small_window) == ()


def test_damaged_central_directories_fail_closed() -> None:
    # Found by the property tests: a single changed byte yields a negative offset.
    original = corpus.odt()
    mutated = original[:404] + b"\xd3" + original[405:]
    assert codes(mutated, "a.zip", ZIP_POLICY) == ("archive_corrupt",)
    # A central directory that points at no local header.
    data = bytearray(corpus.build_zip({"a.txt": b"hello"}))
    data[0:4] = b"XXXX"
    assert codes(bytes(data), "a.zip", ZIP_POLICY)[0] in ("archive_corrupt", "type_unknown")


def test_large_bzip2_members_are_streamed() -> None:
    import io
    import zipfile

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_BZIP2) as zf:
        zf.writestr("zeros.bin", b"\x00" * (3 * 1024 * 1024))  # > one output chunk
    assert codes(buf.getvalue(), "a.zip", ZIP_POLICY) == ()


def test_the_byte_budget_is_shared_by_all_members() -> None:
    members = {f"{i}.bin": bytes(range(256)) * 2000 for i in range(4)}  # 4 x 512 KB
    tight = ZIP_POLICY.replace(content_checks=(ArchiveSafety(max_uncompressed_bytes=1_500_000),))
    assert codes(corpus.build_zip(members), "a.zip", tight) == ("archive_bomb",)
    assert codes(corpus.build_zip(members), "a.zip", ZIP_POLICY) == ()


def test_unsafe_paths_are_all_reported_before_measuring_stops() -> None:
    from uploadshield import Upload, validate

    archive = corpus.build_zip({"../a": b"x", "../../b": b"y", "ok.txt": b"z"})
    result = validate(Upload.from_bytes(archive, "a.zip"), ZIP_POLICY)
    assert result.codes == ("archive_unsafe_path",)
    assert result.violations[0].details["paths"] == ["../a", "../../b"]


def test_zip_head_reads_the_start_of_a_member() -> None:
    from uploadshield import BuiltinSniffer, InspectedFile, Upload
    from uploadshield.core.containers import zip_head

    archive = corpus.build_zip({"a.txt": b"hello world"})
    file = InspectedFile(Upload.from_bytes(archive, "a.zip"), BuiltinSniffer())
    assert zip_head(file, "a.txt", 5) == b"hello"
    assert zip_head(file, "missing.txt", 5) is None
    broken = InspectedFile(Upload.from_bytes(b"PK\x03\x04junk", "a.zip"), BuiltinSniffer())
    assert zip_head(broken, "a.txt", 5) is None


def test_members_whose_local_name_differs_are_refused() -> None:
    # Extractors that read local headers would write config.php; the central directory
    # (what most checks read) says config.txt.
    data = bytearray(corpus.build_zip({"config.txt": b"<?php system($_GET[0]); ?>"}))
    data[30:40] = b"config.php"
    assert codes(bytes(data), "a.zip", ZIP_POLICY) == ("archive_corrupt",)


def test_containers_with_many_members_are_checked_in_linear_time() -> None:
    import time

    epub = corpus.epub(extra={f"OEBPS/p{i}.xhtml": b"<html/>" for i in range(3000)})
    started = time.perf_counter()
    assert codes(epub, "a.epub", Policy(allowed_types={"application/epub+zip"})) == ()
    assert time.perf_counter() - started < 5


# --------------------------------------------------------------------------- #
# Tar archives, plain and compressed (gzip, bzip2, xz)
# --------------------------------------------------------------------------- #

COMPRESSIONS = list(corpus.TAR_COMPRESSIONS)
TAR_IDS = ["tar", "tar.gz", "tar.bz2", "tar.xz"]


def tar_policy(compression: str, **options: object) -> Policy:
    policy = Policy(allowed_types={corpus.TAR_TYPES[compression]}, max_size=None)
    return policy.replace(content_checks=(ArchiveSafety(**options),)) if options else policy


def tar_codes(compression: str, data: bytes, **options: object) -> set[str]:
    name = "a.tar" + (f".{compression}" if compression else "")
    return set(codes(data, name, tar_policy(compression, **options)))


@pytest.mark.parametrize("compression", COMPRESSIONS, ids=TAR_IDS)
def test_clean_tar_archives_are_accepted(compression: str) -> None:
    archive = corpus.build_tar({"docs/readme.txt": b"hello", "docs/": b""}, compression=compression)
    assert tar_codes(compression, archive) == set()


@pytest.mark.owasp("limits.safe-extraction")
@pytest.mark.parametrize("compression", COMPRESSIONS, ids=TAR_IDS)
@pytest.mark.parametrize(
    "member", ["../../etc/passwd", "/etc/passwd", "C:/Windows/win.ini", "a/../../b", "..\\..\\x"]
)
def test_tar_slip_is_refused(compression: str, member: str) -> None:
    archive = corpus.build_tar({member: b"payload"}, compression=compression)
    assert tar_codes(compression, archive) == {"archive_unsafe_path"}


@pytest.mark.owasp("limits.safe-extraction")
@pytest.mark.parametrize("compression", COMPRESSIONS, ids=TAR_IDS)
def test_tar_links_and_special_files_are_refused(compression: str) -> None:
    for archive in (
        corpus.build_tar(links={"www": "/var/www/html"}, compression=compression),
        corpus.build_tar(hardlinks={"passwd": "../../etc/passwd"}, compression=compression),
        corpus.build_tar(devices=("dev/sda",), compression=compression),
    ):
        assert tar_codes(compression, archive) == {"archive_unsafe_path"}


@pytest.mark.parametrize("compression", COMPRESSIONS, ids=TAR_IDS)
def test_tar_members_that_servers_execute_are_refused(compression: str) -> None:
    # A regular member named "shell.php/" is extracted by tarfile as the file shell.php.
    names = ("shell.php", "site/.htaccess", "web.config", "x.php.png", "x.phtml ")
    for name in (*names, "shell.php/", "site/.htaccess/", "shell.php\\"):
        archive = corpus.build_tar({name: b"x"}, compression=compression)
        assert tar_codes(compression, archive) == {"archive_dangerous_member"}, name
    allowed = corpus.build_tar({"shell.php": b"x"}, compression=compression)
    assert tar_codes(compression, allowed, check_member_names=False) == set()


def test_a_tar_slip_to_a_script_reports_both() -> None:
    from uploadshield import Upload, validate

    archive = corpus.build_tar({"../../var/www/html/shell.php": b"x"}, compression="gz")
    result = validate(Upload.from_bytes(archive, "a.tar.gz"), tar_policy("gz"))
    assert {v.code: dict(v.details) for v in result.violations} == {
        "archive_unsafe_path": {"paths": ["../../var/www/html/shell.php"]},
        "archive_dangerous_member": {"members": ["../../var/www/html/shell.php"]},
    }


def test_members_after_the_end_of_archive_marker_are_judged() -> None:
    # tar --ignore-zeros extracts what follows the two zero blocks; so must the check.
    hidden = corpus.build_tar({"ok.txt": b"x"}) + corpus.build_tar({"shell.php": b"x"})
    assert tar_codes("", hidden) == {"archive_dangerous_member"}
    assert tar_codes("gz", corpus.TAR_COMPRESSIONS["gz"](hidden)) == {"archive_dangerous_member"}


def test_archives_inside_tar_archives_are_walked() -> None:
    from uploadshield import Upload, validate

    site = corpus.build_zip({"index.html": b"<p>", "shell.php": b"x"})
    inner = corpus.build_tar({"conf/.htaccess": b"x"}, compression="xz")
    archive = corpus.build_tar({"site.zip": site, "inner.tar.xz": inner}, compression="gz")
    result = validate(Upload.from_bytes(archive, "a.tar.gz"), tar_policy("gz"))
    assert result.codes == ("archive_dangerous_member", "archive_dangerous_member")
    assert [v.details["members"] for v in result.violations] == [
        ["site.zip/shell.php"],
        ["inner.tar.xz/conf/.htaccess"],
    ]


def test_tar_archives_inside_zip_archives_are_walked() -> None:
    from uploadshield import Upload, validate

    inner = corpus.build_tar({"../escape.txt": b"x"}, compression="bz2")
    archive = corpus.build_zip({"backup.tar.bz2": inner})
    result = validate(Upload.from_bytes(archive, "a.zip"), ZIP_POLICY)
    assert result.codes == ("archive_unsafe_path",)
    assert result.violations[0].details["paths"] == ["backup.tar.bz2/../escape.txt"]


@pytest.mark.owasp("limits.decompressed-size")
def test_tar_bombs_are_refused_while_they_decompress() -> None:
    import time

    started = time.perf_counter()
    assert tar_codes("gz", corpus.tar_gz_bomb(900)) == {"archive_bomb"}  # ratio, measured
    assert time.perf_counter() - started < 10
    # The byte budget holds even when the ratio looks harmless.
    members = {f"{i}.bin": bytes(range(256)) * 2000 for i in range(4)}  # 4 x 512 KB
    archive = corpus.build_tar(members, compression="gz")
    assert tar_codes("gz", archive, max_uncompressed_bytes=1_500_000) == {"archive_bomb"}
    assert tar_codes("gz", archive) == set()


def test_declared_tar_sizes_and_member_counts_are_capped() -> None:
    import tarfile

    # A header declaring 2 GiB (or a sparse file of that size) is refused before reading.
    info = tarfile.TarInfo("huge.bin")
    info.size = 2 * 1024**3
    assert tar_codes("", info.tobuf() + b"\x00" * 1024) == {"archive_bomb"}
    many = corpus.build_tar({f"{i}.txt": b"x" for i in range(30)}, compression="gz")
    assert tar_codes("gz", many, max_entries=10) == {"archive_bomb"}


def test_nesting_depth_and_nested_size_are_capped() -> None:
    leaf = corpus.build_tar({"a.bin": bytes(range(256)) * 20}, compression="gz")
    nested = corpus.build_tar({"inner.tar.gz": leaf})
    assert tar_codes("", nested) == set()
    assert tar_codes("", nested, max_nested_bytes=100) == {"archive_bomb"}
    assert tar_codes("", nested, max_depth=0) == {"archive_bomb"}
    # gzip inside gzip inside gzip... (a gzip quine never ends): each layer is a level.
    layered = b"data"
    for _ in range(6):
        layered = corpus.TAR_COMPRESSIONS["gz"](layered)
    assert tar_codes("gz", layered) == {"archive_bomb"}


@pytest.mark.parametrize("compression", ["gz", "bz2", "xz"])
def test_tar_archives_without_the_ustar_magic_are_walked(compression: str) -> None:
    # Old V7 archives have no magic; tar extracts them all the same.
    v7 = corpus.tar_v7("../../var/www/html/shell.php", b"x")
    compressed = corpus.TAR_COMPRESSIONS[compression](v7)
    assert tar_codes(compression, compressed) == {"archive_unsafe_path", "archive_dangerous_member"}


@pytest.mark.parametrize("compression", ["gz", "bz2", "xz"])
def test_a_tar_archive_behind_leading_junk_is_refused(compression: str) -> None:
    # GNU tar skips to the next valid header: tar -xzf would extract shell.php.
    hidden = b"\x01" * 512 + corpus.build_tar({"shell.php": b"x"})
    compressed = corpus.TAR_COMPRESSIONS[compression](hidden)
    assert tar_codes(compression, compressed) == {"archive_corrupt"}
    v7 = b"junk".ljust(1024, b"\x02") + corpus.tar_v7("shell.php", b"x")
    assert tar_codes(compression, corpus.TAR_COMPRESSIONS[compression](v7)) == {"archive_corrupt"}
    # Starting like another archive does not hide it either.
    fake_zip = b"PK\x03\x04".ljust(512, b"\x03") + corpus.build_tar({"shell.php": b"x"})
    compressed = corpus.TAR_COMPRESSIONS[compression](fake_zip)
    assert tar_codes(compression, compressed) == {"archive_corrupt"}


def test_text_that_merely_looks_like_tar_magic_is_not_refused() -> None:
    # "mustard" puts "ustar" at offset 257 of every block, the first one included; only
    # a valid checksum makes a header, for tar and for this check.
    base = (b"recipe,ingredient\n" * 30)[:512]
    block = base[:256] + b"mustard" + base[263:]
    assert block[257:262] == b"ustar"
    assert tar_codes("gz", corpus.TAR_COMPRESSIONS["gz"](block * 6)) == set()


@pytest.mark.parametrize("compression", ["gz", "bz2", "xz"])
def test_compressed_files_that_hold_no_archive_are_measured(compression: str) -> None:
    compress = corpus.TAR_COMPRESSIONS[compression]
    assert tar_codes(compression, compress(b"a,b\n1,2\n" * 5000)) == set()
    assert tar_codes(compression, compress(b"\x00" * (64 * 1024 * 1024))) == {"archive_bomb"}
    zipped = compress(corpus.build_zip({"shell.php": b"x"}))  # site.zip.gz
    assert tar_codes(compression, zipped) == {"archive_dangerous_member"}


@pytest.mark.parametrize("compression", COMPRESSIONS, ids=TAR_IDS)
def test_damaged_tar_archives_fail_closed(compression: str) -> None:
    archive = corpus.build_tar({"a.bin": bytes(range(256)) * 400}, compression=compression)
    truncated = archive[: len(archive) // 2]
    assert tar_codes(compression, truncated) == {"archive_corrupt"}


def test_damaged_tar_headers_are_refused_not_skipped() -> None:
    # A lenient extractor may read a member where tarfile sees a bad checksum.
    ok = corpus.build_tar({"a.txt": b"x"})
    damaged = bytearray(corpus.build_tar({"shell.txt": b"x"}))
    damaged[148:156] = b"0000000\x00"  # wrong checksum
    archive = ok[:1024] + bytes(damaged[:1024]) + ok[1024:]
    assert tar_codes("", archive) == {"archive_corrupt"}
    assert tar_codes("", ok + b"junk" * 128) == {"archive_corrupt"}  # not zeros after the end
    assert tar_codes("", ok + b"\x00" * 4096) == set()  # zero padding is normal


def test_negative_tar_sizes_fail_closed_without_hanging() -> None:
    # CVE-2025-8194: negative offsets made tarfile loop forever on some Pythons.
    import time

    started = time.perf_counter()
    assert tar_codes("", corpus.tar_with_negative_size()) == {"archive_corrupt"}
    assert time.perf_counter() - started < 2


def test_tar_archives_with_many_members_are_checked_in_linear_time() -> None:
    import time

    archive = corpus.build_tar({f"src/f{i}.txt": b"x" for i in range(5000)}, compression="gz")
    started = time.perf_counter()
    assert tar_codes("gz", archive) == set()
    assert time.perf_counter() - started < 5


# --------------------------------------------------------------------------- #
# Archives no check opens
# --------------------------------------------------------------------------- #


def test_wildcards_never_match_archives_that_cannot_be_inspected() -> None:
    from uploadshield.checks import UNINSPECTED_ARCHIVES

    anything = Policy(allowed_types={"application/*"})
    assert {"application/x-7z-compressed", "application/vnd.rar"} == UNINSPECTED_ARCHIVES
    for mime in UNINSPECTED_ARCHIVES:
        assert not anything.allows_mime(mime), mime
    for mime in ("application/zip", *corpus.TAR_TYPES.values()):
        assert anything.allows_mime(mime), mime  # these are opened and inspected
    assert codes(corpus.SEVEN_ZIP, "a.7z", anything) == ("type_not_allowed",)
    # Naming the type is the explicit opt-in to accept what cannot be looked into.
    assert (
        codes(corpus.SEVEN_ZIP, "a.7z", Policy(allowed_types={"application/x-7z-compressed"})) == ()
    )


# --------------------------------------------------------------------------- #
# Headers that cost memory (security review, 2026-12)
# --------------------------------------------------------------------------- #

TAR_POLICY = Policy(allowed_types={"application/gzip", "application/x-tar"})


def reason(data: bytes, name: str, policy: Policy) -> tuple[str, Any]:
    result = validate(Upload.from_bytes(data, name), policy)
    if result.ok:
        return "", None
    return str(result.violations[0].code), result.violations[0].details.get("reason")


def tar_with_extended_header(kind: bytes, body: bytes, *, copies: int = 1) -> bytes:
    header = tarfile.TarInfo("header")
    header.type, header.size = kind, len(body)
    member = tarfile.TarInfo("a.txt").tobuf(tarfile.USTAR_FORMAT)
    padding = bytes(-len(body) % 512)
    return (header.tobuf(tarfile.USTAR_FORMAT) + body + padding + member) * copies + bytes(1024)


def pax_records(count: int) -> bytes:
    return b"".join(b"%d %07d=\n" % (len(b"%07d=" % i) + 4, i) for i in range(count))


@pytest.mark.parametrize("kind", [tarfile.XHDTYPE, tarfile.XGLTYPE, tarfile.GNUTYPE_LONGNAME])
def test_a_huge_tar_header_costs_no_memory(kind: bytes) -> None:
    # tarfile holds a header in memory at twenty times its size before a member of it can
    # be counted: 0.1 MB of upload used to take 770 MB.
    archive = gzip.compress(tar_with_extended_header(kind, pax_records(1_000_000)))
    assert len(archive) < 3_000_000
    for data, name, policy in (
        (archive, "a.tar.gz", TAR_POLICY),
        (corpus.ooxml("docx", extra={"word/media/a.tgz": archive}), "a.docx", presets.DEFAULT),
    ):
        tracemalloc.start()
        try:
            assert reason(data, name, policy) == ("archive_bomb", "headers")
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < 40_000_000


def test_many_tar_headers_share_one_budget() -> None:
    policy = TAR_POLICY.replace(content_checks=(ArchiveSafety(max_entries=100),))
    one = tar_with_extended_header(tarfile.XHDTYPE, pax_records(40_000))
    assert reason(gzip.compress(one), "a.tgz", policy) == ("", None)
    many = tar_with_extended_header(tarfile.XHDTYPE, pax_records(40_000), copies=20)
    assert reason(gzip.compress(many), "a.tgz", policy) == ("archive_bomb", "headers")


def test_global_tar_records_do_not_multiply() -> None:
    # tarfile copies every global record for every member.
    archive = tar_with_extended_header(tarfile.XGLTYPE, pax_records(2_000))
    assert reason(archive, "a.tar", TAR_POLICY) == ("archive_bomb", "headers")
    assert (
        codes(tar_with_extended_header(tarfile.XGLTYPE, pax_records(5)), "a.tar", TAR_POLICY) == ()
    )


def test_a_zip_directory_is_counted_before_it_is_read() -> None:
    entry = struct.pack(
        "<4sBBHHHHHIIIHHHHHII", b"PK\1\2", 20, 3, 20, 0, 0, 0, 33, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0
    )  # fmt: skip
    count = 200_000
    directory = (entry + b"a") * count
    local = b"PK\3\4" + bytes(26)
    end = struct.pack("<4sHHHHIIH", b"PK\5\6", 0, 0, 1, 1, len(directory), len(local), 0)
    flood = local + directory + end  # and the end record claims a single entry
    for data in (flood, corpus.build_zip({"inner.zip": flood})):
        tracemalloc.start()
        try:
            assert codes(data, "a.zip", ZIP_POLICY.replace(max_size=None)) == ("archive_bomb",)
            peak = tracemalloc.get_traced_memory()[1]
        finally:
            tracemalloc.stop()
        assert peak < 40_000_000


# --------------------------------------------------------------------------- #
# What an extractor that reads a ZIP as a stream sees (security review, 2026-12)
# --------------------------------------------------------------------------- #

PHP = b"<?php system($_GET[0]);"


def local_entry(name: bytes, data: bytes, *, extra: bytes = b"") -> bytes:
    sizes = (zlib.crc32(data), len(data), len(data), len(name), len(extra))
    return struct.pack("<4sHHHHHIIIHH", b"PK\3\4", 20, 0, 0, 0, 33, *sizes) + name + extra + data


def central_entry(name: bytes, data: bytes, offset: int, *, extra: bytes = b"") -> bytes:
    sizes = (zlib.crc32(data), len(data), len(data), len(name), len(extra))
    head = struct.pack("<4sBBHHHHHIIIHH", b"PK\1\2", 20, 3, 20, 0, 0, 0, 33, *sizes)
    return head + struct.pack("<HHHII", 0, 0, 0, 0, offset) + name + extra


def assemble(
    *, before: bytes = b"", after: bytes = b"", tail: bytes = b"", comment: bytes = b"",
    local_extra: bytes = b"", central_extra: bytes = b"",
) -> bytes:  # fmt: skip
    """One member, a.txt, listed correctly - and other bytes around it."""
    member = local_entry(b"a.txt", b"hello", extra=local_extra)
    body = before + member + after
    directory = central_entry(b"a.txt", b"hello", len(before), extra=central_extra)
    end = struct.pack(
        "<4sHHHHIIH", b"PK\5\6", 0, 0, 1, 1, len(directory), len(body), len(comment)
    )  # fmt: skip
    return body + directory + end + comment + tail


HIDDEN = local_entry(b"shell.php", PHP)


@pytest.mark.parametrize("verify_sizes", [True, False])
@pytest.mark.parametrize(
    "archive",
    [
        assemble(before=HIDDEN),
        assemble(after=HIDDEN),
        assemble(comment=HIDDEN),
        corpus.build_zip({"shell.php": PHP}) + corpus.build_zip({"a.txt": b"hello"}),
    ],
    ids=["in front", "before the directory", "in the comment", "two archives"],
)
def test_members_the_directory_does_not_list(archive: bytes, verify_sizes: bool) -> None:
    policy = ZIP_POLICY.replace(content_checks=(ArchiveSafety(verify_sizes=verify_sizes),))
    assert reason(archive, "a.zip", policy) == ("archive_corrupt", "unlisted data")
    nested = corpus.build_zip({"inner.zip": archive})
    assert reason(nested, "a.zip", ZIP_POLICY) == ("archive_corrupt", "unlisted data")


def test_harmless_data_between_members_is_fine() -> None:
    signing_block = b"APK Sig Block 42" * 20
    for archive in (
        assemble(),
        assemble(after=signing_block),
        assemble(comment=b"made by hand"),
    ):
        assert codes(archive, "a.zip", ZIP_POLICY) == ()


@pytest.mark.parametrize(
    ("offset", "value"),
    [(6, 1), (8, 8), (14, 1), (18, 4), (22, 4)],
    ids=["encrypted", "method", "crc", "packed size", "size"],
)
def test_headers_that_contradict_the_directory(offset: int, value: int) -> None:
    archive = bytearray(assemble())
    struct.pack_into("<H", archive, offset, value)
    policy = ZIP_POLICY.replace(content_checks=(ArchiveSafety(verify_sizes=False),))
    assert reason(bytes(archive), "a.zip", policy) == ("archive_corrupt", "header mismatch")
    assert codes(bytes(archive), "a.zip", ZIP_POLICY) == ("archive_corrupt",)


def packed(method: int, data: bytes) -> bytes:
    """``data`` as a member of a ZIP holds it."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", method) as archive:
        archive.writestr("a", data)
        size = archive.infolist()[0].compress_size
    return out.getvalue()[31 : 31 + size]


def ends_early(method: int, *, name: bytes = b"a.txt", flags: int = 8) -> bytes:
    """One member whose compressed data ends before its stated end; a stream reader goes
    on there, with a descriptor and a member that the directory does not list."""
    text = b"" if name.endswith(b"/") else b"hello"
    crc, data = zlib.crc32(text), packed(method, text)
    body = data + struct.pack("<4sIII", b"PK\7\x08", crc, len(data), len(text)) + HIDDEN
    sizes = (crc, len(body), len(text))
    given = (0, 0, 0) if flags & 8 else sizes
    local = struct.pack("<4sHHHHHIIIHH", b"PK\3\4", 20, flags, method, 0, 33, *given, len(name), 0)
    local += name + body + struct.pack("<4sIII", b"PK\7\x08", *sizes)
    central = struct.pack(
        "<4sBBHHHHHIIIH16x", b"PK\1\2", 20, 3, 20, flags, method, 0, 33, *sizes, len(name)
    ) + name  # fmt: skip
    return (
        local
        + central
        + struct.pack("<4sHHHHIIH", b"PK\5\6", 0, 0, 1, 1, len(central), len(local), 0)
    )


@pytest.mark.parametrize("verify_sizes", [True, False])
@pytest.mark.parametrize("name", [b"a.txt", b"a/"])
@pytest.mark.parametrize("flags", [0, 8])
@pytest.mark.parametrize("method", [zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA])
def test_compressed_data_that_ends_early(
    method: int, flags: int, name: bytes, verify_sizes: bool
) -> None:
    policy = ZIP_POLICY.replace(content_checks=(ArchiveSafety(verify_sizes=verify_sizes),))
    archive = ends_early(method, name=name, flags=flags)
    with zipfile.ZipFile(io.BytesIO(archive)) as opened:  # which sees nothing wrong
        assert opened.namelist() == [name.decode()]
        assert opened.testzip() is None
    measured = verify_sizes and method != zipfile.ZIP_LZMA
    # Except in deflated data, the signature of a descriptor is suspicious by itself.
    unmeasured = "header mismatch" if flags and method != zipfile.ZIP_DEFLATED else "unlisted data"
    expected = ("archive_corrupt", None if measured else unmeasured)
    assert reason(archive, "a.zip", policy) == expected


def test_compressed_data_that_ends_early_in_an_encrypted_member() -> None:
    policy = ZIP_POLICY.replace(content_checks=(ArchiveSafety(allow_encrypted=True),))
    archive = ends_early(zipfile.ZIP_DEFLATED, flags=9)
    assert reason(archive, "a.zip", policy) == ("archive_corrupt", "unlisted data")


def test_a_signature_in_compressed_data_is_looked_into_not_refused() -> None:
    # Data that does not compress is stored in blocks, signature and all.
    data = bytes(range(256)) * 2 + b"PK\3\4" + bytes(range(255, -1, -1))
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED, compresslevel=0) as archive:
        archive.writestr("a.bin", data)
    assert out.getvalue().count(b"PK\3\4") == 2
    for verify_sizes in (True, False):
        policy = ZIP_POLICY.replace(content_checks=(ArchiveSafety(verify_sizes=verify_sizes),))
        assert codes(out.getvalue(), "a.zip", policy) == ()


def streamed(method: int, descriptor: bytes | None, *, extra: bytes = b"") -> bytes:
    """a.txt with its sizes in a descriptor - or whatever stands in its place."""
    data, crc = packed(method, b"hello"), zlib.crc32(b"hello")
    sizes = (crc, len(data), 5)
    if descriptor is None:
        descriptor = b"PK\7\x08" + struct.pack("<III", *sizes)
    head = (b"PK\3\4", 20, 8, method, 0, 33, 0, 0, 0, 5, len(extra))
    body = struct.pack("<4sHHHHHIIIHH", *head) + b"a.txt" + extra + data + descriptor
    entry = (b"PK\1\2", 20, 3, 20, 8, method, 0, 33, *sizes, 5)
    directory = struct.pack("<4sBBHHHHHIIIH16x", *entry) + b"a.txt"
    end = struct.pack("<4sHHHHIIH", b"PK\5\6", 0, 0, 1, 1, len(directory), len(body), 0)
    return body + directory + end


def test_sizes_that_follow_the_data_must_be_there() -> None:
    # Without them a stream reader searches for the next header, in the data that follows.
    crc = zlib.crc32(b"hello")
    size = len(packed(zipfile.ZIP_DEFLATED, b"hello"))
    unsigned, wide = struct.pack("<III", crc, size, 5), struct.pack("<IQQ", crc, size, 5)
    zip64 = struct.pack("<HHQQ", 1, 16, 0, 0)
    mismatch = ("archive_corrupt", "header mismatch")
    deflated, stored = zipfile.ZIP_DEFLATED, zipfile.ZIP_STORED
    for archive, expected in (
        (streamed(deflated, None), ("", None)),
        (streamed(deflated, unsigned), ("", None)),
        (streamed(deflated, wide, extra=zip64), ("", None)),
        (streamed(stored, None), ("", None)),
        (streamed(deflated, b""), mismatch),
        (streamed(deflated, bytes(16)), mismatch),
        (streamed(deflated, unsigned, extra=zip64), mismatch),  # read as twenty bytes
        (streamed(stored, struct.pack("<III", crc, 5, 5)), mismatch),  # cannot be found
    ):
        assert reason(archive, "a.zip", ZIP_POLICY) == expected


def runs_on(name: bytes, *, flags: int) -> bytes:
    """``name`` has no data at all, though it claims to be deflated: a stream reader takes
    what follows for it - a block that swallows the next header and ends in the data of
    that member, in front of a member that the directory does not list."""
    header = local_entry(b"b.bin", b"")
    block = 0xFF10
    start = b"\0" + struct.pack("<HH", block, block ^ 0xFFFF)
    if flags & 8:  # the block starts in the descriptor: its "CRC", and a zero of the size
        crc = int.from_bytes(start[:4], "little")
        start = struct.pack("<III", crc, 0, 0)
    else:
        crc = 0
    given = (0, 0, 0) if flags & 8 else (crc, 0, 0)
    head = (b"PK\3\4", 20, flags, zipfile.ZIP_DEFLATED, 0, 33, *given, len(name), 0)
    first = struct.pack("<4sHHHHHIIIHH", *head) + name + start
    data = b"x" * (block - (len(start) - 5) - len(header)) + b"\3\0"
    data += b"PK\7\x08" + bytes(12) if flags & 8 else b""
    data += HIDDEN
    entry = (b"PK\1\2", 20, 3, 20, flags, zipfile.ZIP_DEFLATED, 0, 33, crc, 0, 0, len(name))
    directory = struct.pack("<4sBBHHHHHIIIH16x", *entry) + name
    directory += central_entry(b"b.bin", data, len(first))
    body = first + local_entry(b"b.bin", data)
    end = struct.pack("<4sHHHHIIH", b"PK\5\6", 0, 0, 2, 2, len(directory), len(body), 0)
    return body + directory + end


@pytest.mark.parametrize("verify_sizes", [True, False])
@pytest.mark.parametrize("flags", [0, 8])
@pytest.mark.parametrize("name", [b"a.txt", b"a/"])
def test_compressed_data_that_does_not_end(name: bytes, flags: int, verify_sizes: bool) -> None:
    archive = runs_on(name, flags=flags)
    with zipfile.ZipFile(io.BytesIO(archive)) as opened:
        assert opened.namelist() == [name.decode(), "b.bin"]
    assert "shell.php" in names_in_stream(archive)
    policy = ZIP_POLICY.replace(content_checks=(ArchiveSafety(verify_sizes=verify_sizes),))
    measured = verify_sizes and name == b"a.txt"
    expected = ("archive_corrupt", None if measured else "unlisted data")
    assert reason(archive, "a.zip", policy) == expected


def test_members_that_lie_about_their_size_are_not_all_decompressed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from uploadshield.checks import archive as module

    produced = 0
    decompress = module._output

    def counting(*args: Any) -> Any:
        nonlocal produced
        for piece in decompress(*args):
            produced += len(piece)
            yield piece

    monkeypatch.setattr(module, "_output", counting)
    data = packed(zipfile.ZIP_DEFLATED, bytes(20_000_000))
    body, directory = local_entry(b"n.bin", HIDDEN), central_entry(b"n.bin", HIDDEN, 0)
    for number in range(20):
        name, sizes = b"%d" % number, (0, len(data), 10)
        method = zipfile.ZIP_DEFLATED
        entry = (b"PK\1\2", 20, 3, 20, 0, method, 0, 33, *sizes, len(name))
        directory += struct.pack("<4sBBHHHHHIIIH12xI", *entry, len(body)) + name
        head = (b"PK\3\4", 20, 0, method, 0, 33, *sizes, len(name), 0)
        body += struct.pack("<4sHHHHHIIIHH", *head) + name + data
    end = struct.pack("<4sHHHHIIH", b"PK\5\6", 0, 0, 21, 21, len(directory), len(body), 0)
    policy = ZIP_POLICY.replace(content_checks=(ArchiveSafety(verify_sizes=False),))
    found = reason(body + directory + end, "a.zip", policy)
    assert found == ("archive_corrupt", "unlisted data")
    assert produced < 2_000_000


def test_a_directory_without_data_is_fine_unless_a_header_is_hidden() -> None:
    # Some tools call the directories they add deflated.
    archive = bytearray(corpus.build_zip({"a/": b"", "a/b.txt": b"x"}))
    struct.pack_into("<H", archive, 8, zipfile.ZIP_DEFLATED)
    struct.pack_into("<H", archive, archive.find(b"PK\1\2") + 10, zipfile.ZIP_DEFLATED)
    assert codes(bytes(archive), "a.zip", ZIP_POLICY) == ()


@pytest.mark.parametrize("name", [b"a.txt", b"a/"])
def test_the_two_sizes_of_stored_data_must_agree(name: bytes) -> None:
    sizes = (0, 0, 60)  # some readers go by the second one
    head = (b"PK\3\4", 20, 0, 0, 0, 33, *sizes, len(name), 0)
    body = struct.pack("<4sHHHHHIIIHH", *head) + name
    entry = (b"PK\1\2", 20, 3, 20, 0, 0, 0, 33, *sizes, len(name))
    directory = struct.pack("<4sBBHHHHHIIIH16x", *entry) + name
    end = struct.pack("<4sHHHHIIH", b"PK\5\6", 0, 0, 1, 1, len(directory), len(body), 0)
    policy = ZIP_POLICY.replace(content_checks=(ArchiveSafety(verify_sizes=False),))
    found = reason(body + directory + end, "a.zip", policy)
    assert found == ("archive_corrupt", "header mismatch")


def names_in_stream(data: bytes) -> list[str]:
    """The members a reader finds that never looks at the directory, and searches for the
    next header when it has lost its place."""
    names, at = [], 0
    while (at := data.find(b"PK\3\4", at)) >= 0 and len(data) >= at + 30:
        flags, method = struct.unpack_from("<HH", data, at + 6)
        length, _, name, extra = struct.unpack_from("<IIHH", data, at + 18)
        names.append(data[at + 30 : at + 30 + name].decode("latin-1"))
        at += 30 + name + extra
        if method == zipfile.ZIP_DEFLATED:
            inflate = zlib.decompressobj(-zlib.MAX_WBITS)
            try:
                inflate.decompress(data[at:])
            except zlib.error:
                break
            if not inflate.eof:
                break
            at = len(data) - len(inflate.unused_data)
        elif flags & 8 and not length:
            at = data.find(b"PK\7\x08", at)
            if at < 0:
                break
        else:
            at += length
        if flags & 8:
            at += 16 if data[at : at + 4] == b"PK\7\x08" else 12
    return names


def random_archive(rng: random.Random) -> tuple[bytes, list[str]]:
    """An archive with a member that the directory does not list, somewhere."""
    signed = b"PK\7\x08" + struct.pack("<III", zlib.crc32(b"a"), 1, 1)
    body, directory, names = b"", b"", []
    for number in range(rng.randint(1, 3)):
        name = f"m{number}{rng.choice(['.txt', '/'])}"
        content = rng.choice([b"", b"hello", HIDDEN, b"a" + signed + HIDDEN])
        method, flags = rng.choice([(0, 0), (0, 8), (8, 0), (8, 8), (8, 8)])
        data = packed(method, content)
        if rng.random() < 0.1:
            content = data = b""
        elif rng.random() < 0.3:
            data += rng.choice([b"", signed]) + HIDDEN
        sizes = (zlib.crc32(content), len(data), len(content))
        given = sizes if not flags or rng.random() < 0.2 else (0, 0, 0)
        head = (b"PK\3\4", 20, flags, method, 0, 33, *given, len(name), 0)
        offset = len(body)
        body += struct.pack("<4sHHHHHIIIHH", *head) + name.encode() + data
        if flags and rng.random() < 0.9:
            body += rng.choice([b"PK\7\x08", b"PK\7\x08", b""]) + struct.pack("<III", *sizes)
        body += rng.choice([b""] * 9 + [HIDDEN])
        entry = (b"PK\1\2", 20, 3, 20, flags, method, 0, 33, *sizes, len(name))
        directory += struct.pack("<4sBBHHHHHIIIH12xI", *entry, offset) + name.encode()
        names.append(name)
    count = len(names)
    end = struct.pack("<4sHHHHIIH", b"PK\5\6", 0, 0, count, count, len(directory), len(body), 0)
    return body + directory + end, names


def test_stream_readers_find_no_member_that_was_not_judged() -> None:
    rng = random.Random(20261223)
    accepted = 0
    policies = [
        ZIP_POLICY.replace(content_checks=(ArchiveSafety(verify_sizes=verify),))
        for verify in (True, False)
    ]
    for _ in range(3_000):
        archive, names = random_archive(rng)
        for policy in policies:
            if not codes(archive, "a.zip", policy):
                accepted += 1
                assert set(names_in_stream(archive)) <= set(names)
    assert accepted > 1_000


def test_stored_data_that_ends_early_for_a_stream_reader() -> None:
    # With the sizes after the data, a stream reader looks for the next signature: what
    # follows it inside the data would be read as another member.
    def stream(data: bytes) -> bytes:
        out = Unseekable()
        with zipfile.ZipFile(out, "w") as archive:
            archive.writestr("a.bin", data)
        return bytes(out.written)

    assert codes(stream(b"harmless"), "a.zip", ZIP_POLICY) == ()
    split = b"x" + struct.pack("<4sIII", b"PK\7\x08", zlib.crc32(b"x"), 1, 1) + HIDDEN
    assert reason(stream(split), "a.zip", ZIP_POLICY) == ("archive_corrupt", "header mismatch")


class Unseekable(io.RawIOBase):
    def __init__(self) -> None:
        self.written = bytearray()

    def writable(self) -> bool:
        return True

    def write(self, data: Any) -> int:
        self.written += bytes(data)
        return len(data)


def test_archives_written_as_a_stream_or_with_zip64_are_fine() -> None:
    for method in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED, zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA):
        for target in (Unseekable(), io.BytesIO()):
            with zipfile.ZipFile(target, "w", method) as archive:
                archive.writestr("a.txt", b"text " * 500)
                with archive.open("b.txt", "w", force_zip64=True) as member:
                    member.write(b"more")
            data = bytes(target.written if isinstance(target, Unseekable) else target.getvalue())
            assert codes(data, "a.zip", ZIP_POLICY) == ()


def unicode_path(name: bytes) -> bytes:
    field = b"\x01" + struct.pack("<I", zlib.crc32(b"a.txt")) + name
    return struct.pack("<HH", 0x7075, len(field)) + field


@pytest.mark.parametrize("header", ["local_extra", "central_extra"])
@pytest.mark.parametrize(
    ("name", "code"),
    [
        (b"shell.php", "archive_dangerous_member"),
        (b"../../x.txt", "archive_unsafe_path"),
        ("\u00fcbung.txt".encode(), ""),
    ],
)
def test_unicode_path_fields_are_names_too(header: str, name: bytes, code: str) -> None:
    # Info-ZIP, libarchive and others extract the member under this name.
    archive = assemble(**{header: unicode_path(name)})
    assert codes(archive, "a.zip", ZIP_POLICY) == ((code,) if code else ())


@pytest.mark.parametrize(
    "name",
    [
        "a.%70hp",
        f"a.{chr(0xFF50)}{chr(0xFF48)}{chr(0xFF50)}",
        "x.library-ms",
        "x.searchConnector-ms",
        "x.theme",
        "x.rdp",
        "x.msix",
        "x.xlam",
        "x.php9",
    ],
)
def test_more_dangerous_member_names(name: str) -> None:
    assert codes(corpus.zip_with_member_name(name), "a.zip", ZIP_POLICY) == (
        "archive_dangerous_member",
    )


@pytest.mark.parametrize("name", ["dark.theme.css", "100%.txt", "theme", "rdp/readme.txt"])
def test_ordinary_member_names(name: str) -> None:
    assert codes(corpus.zip_with_member_name(name), "a.zip", ZIP_POLICY) == ()


@pytest.mark.parametrize("encrypted", [False, True])
def test_the_local_name_must_match_even_if_contents_are_not_read(encrypted: bool) -> None:
    archive = bytearray(assemble())
    start = archive.find(b"a.txt")
    archive[start : start + 5] = b"a.php"
    if encrypted:
        struct.pack_into("<H", archive, 6, 1)
        struct.pack_into("<H", archive, archive.find(b"PK\1\2") + 8, 1)
    check = ArchiveSafety(verify_sizes=False, allow_encrypted=True)
    policy = ZIP_POLICY.replace(content_checks=(check,))
    assert reason(bytes(archive), "a.zip", policy) == ("archive_corrupt", "header mismatch")
