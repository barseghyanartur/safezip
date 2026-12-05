"""Tests for Phase A: the Guard (pre-extraction validation)."""

import io
import struct
import zipfile
import zlib

import pytest

from safezip import (
    FileCountExceededError,
    FileSizeExceededError,
    MalformedArchiveError,
    SafeZipFile,
)
from safezip._guard import (
    FileEntry,
    ScanResult,
    ZipInspector,
    check_extra_field_quoting,
    precheck_entry_count,
)

__author__ = "Artur Barseghyan <artur.barseghyan@gmail.com>"
__copyright__ = "2026 Artur Barseghyan"
__license__ = "MIT"


class TestFileCountLimit:
    """Guard rejects archives with too many entries."""

    def test_many_files_raises(self, many_files_archive, tmp_path):
        with pytest.raises(FileCountExceededError):
            SafeZipFile(many_files_archive)

    def test_many_files_custom_limit_passes(self, many_files_archive, tmp_path):
        # Allow up to 20 000 files - should open without error
        with SafeZipFile(many_files_archive, max_files=20_000):
            pass

    def test_file_count_exactly_at_limit(self, tmp_path):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for i in range(5):
                zf.writestr(f"file_{i}.txt", b"x")
        p = tmp_path / "five.zip"
        p.write_bytes(buf.getvalue())
        with SafeZipFile(p, max_files=5):
            pass

    def test_file_count_one_over_limit(self, tmp_path):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for i in range(6):
                zf.writestr(f"file_{i}.txt", b"x")
        p = tmp_path / "six.zip"
        p.write_bytes(buf.getvalue())
        with pytest.raises(FileCountExceededError):
            SafeZipFile(p, max_files=5)


class TestDeclaredFileSizeLimit:
    """Guard rejects archives whose declared sizes exceed max_file_size."""

    def test_large_declared_size_raises(self, tmp_path):
        # Declare a very large file but store tiny content
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            info = zipfile.ZipInfo("big.bin")
            zf.writestr(info, b"tiny")

        # Manually patch the ZipInfo to report a huge size - instead,
        # test via the limit: store a 200-byte file and set limit=100
        buf2 = io.BytesIO()
        with zipfile.ZipFile(buf2, "w") as zf2:
            zf2.writestr("data.bin", b"A" * 200)
        p = tmp_path / "large.zip"
        p.write_bytes(buf2.getvalue())

        with pytest.raises(FileSizeExceededError):
            SafeZipFile(p, max_file_size=100)

    def test_size_exactly_at_limit_passes(self, tmp_path):
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            zf.writestr("data.bin", b"A" * 100)
        p = tmp_path / "exact.zip"
        p.write_bytes(buf.getvalue())
        with SafeZipFile(p, max_file_size=100):
            pass


class TestNullByteInFilename:
    """Null bytes in ZIP filenames are neutralised by Python's zipfile layer.

    Python 3.x's :mod:`zipfile` truncates filenames at the first null byte
    when reading the central directory (e.g. ``safe\x00../../etc/passwd``
    becomes ``safe``).  Our Guard therefore never sees a null byte in
    ``ZipInfo.filename``; the Sandbox's ``resolve_member_path`` carries the
    defence-in-depth check for callers that bypass ``zipfile``.

    This test verifies the safe outcome: no traversal path survives Python's
    null-byte truncation.
    """

    def test_null_byte_filename_truncated_safely(self, null_byte_filename_archive):
        """Python strips null bytes; the traversal portion is never evaluated."""
        # Python truncates 'safe\x00../../etc/passwd' → 'safe'
        with SafeZipFile(null_byte_filename_archive) as zf:
            names = zf.namelist()
        # No null bytes survive Python's filename decoding
        assert not any("\x00" in n for n in names), (
            f"Null byte survived Python's filename decoding: {names!r}"
        )
        # No directory-traversal components should be present
        assert not any(".." in n for n in names), (
            f"Traversal component present after null-byte truncation: {names!r}"
        )


class TestZip64Inconsistency:
    """Guard detects ZIP64 extra fields that disagree with central directory."""

    def test_zip64_inconsistency_raises(self, zip64_inconsistency_archive):
        with pytest.raises(MalformedArchiveError):
            SafeZipFile(zip64_inconsistency_archive)


class TestLegitimateArchive:
    """Guard passes well-formed archives."""

    def test_legitimate_archive_passes(self, legitimate_archive):
        with SafeZipFile(legitimate_archive) as zf:
            assert len(zf.namelist()) == 3

    def test_namelist_accessible(self, legitimate_archive):
        with SafeZipFile(legitimate_archive) as zf:
            names = zf.namelist()
        assert "hello.txt" in names

    def test_infolist_accessible(self, legitimate_archive):
        with SafeZipFile(legitimate_archive) as zf:
            infos = zf.infolist()
        assert any(i.filename == "hello.txt" for i in infos)

    def test_getinfo_accessible(self, legitimate_archive):
        with SafeZipFile(legitimate_archive) as zf:
            info = zf.getinfo("hello.txt")
        assert info.filename == "hello.txt"


class TestOverlappingEntryDetection:
    """Guard rejects archives with overlapping local entries (Fifield-style bombs)."""

    def test_fifield_bomb_raises_malformed(self, fifield_bomb_archive):
        with pytest.raises(MalformedArchiveError, match="overlapping"):
            SafeZipFile(fifield_bomb_archive)

    def test_fifield_bomb_no_extraction_attempted(self, fifield_bomb_archive, tmp_path):
        dest = tmp_path / "out"
        dest.mkdir()
        with pytest.raises(MalformedArchiveError):
            SafeZipFile(fifield_bomb_archive)
        assert list(dest.iterdir()) == []

    def test_legitimate_archive_passes_overlap_check(self, legitimate_archive):
        with SafeZipFile(legitimate_archive) as zf:
            assert len(zf.namelist()) > 0

    def test_overlap_check_does_not_decompress(self, fifield_bomb_archive, tmp_path):
        with pytest.raises(MalformedArchiveError, match="overlapping"):
            SafeZipFile(fifield_bomb_archive, max_per_member_ratio=100_000.0)


def _entry(
    name: str,
    header_offset: int,
    data_start: int,
    compressed_size: int,
    extra_len: int,
) -> FileEntry:
    """Build a FileEntry with resolved LFH extra length and data interval."""
    return FileEntry(
        filename=name,
        header_offset=header_offset,
        compressed_size=compressed_size,
        uncompressed_size=compressed_size,
        compress_type=0,
        lfh_extra_len=extra_len,
        data_start=data_start,
        data_end=data_start + compressed_size,
    )


class TestExtraFieldQuoting:
    """Guard flags LFH extra fields or data that run into the next header."""

    def test_empty_entry_ending_at_next_header_not_flagged(self):
        # Directory or empty file with an extra field: its data range is
        # empty and ends exactly where the next local header begins (#136).
        a = _entry("a/", 0, 41, 0, 9)
        b = _entry("a/b.txt", 41, 78, 7, 0)
        assert check_extra_field_quoting([a, b]) == []

    def test_data_starting_at_next_header_flagged(self):
        a = _entry("a.txt", 0, 39, 1, 4)
        b = _entry("b.txt", 39, 74, 5, 0)
        assert check_extra_field_quoting([a, b]) == [a]

    def test_extra_field_enclosing_next_header_flagged(self):
        a = _entry("a.txt", 0, 80, 0, 45)
        b = _entry("b.txt", 35, 70, 5, 0)
        assert check_extra_field_quoting([a, b]) == [a]

    def test_entries_out_of_order_sorted_by_header_offset(self):
        a = _entry("a.txt", 0, 39, 1, 4)
        b = _entry("b.txt", 39, 74, 5, 0)
        assert check_extra_field_quoting([b, a]) == [a]

    def test_sequential_entries_not_flagged(self):
        a = _entry("a.txt", 0, 39, 5, 4)
        b = _entry("b.txt", 44, 79, 5, 0)
        assert check_extra_field_quoting([a, b]) == []

    def test_empty_entry_list(self):
        assert check_extra_field_quoting([]) == []

    def test_data_at_next_header_archive_raises(
        self, extra_field_data_at_next_header_archive
    ):
        with pytest.raises(MalformedArchiveError, match="Extra-field quoting"):
            SafeZipFile(extra_field_data_at_next_header_archive)

    def test_directory_with_extra_archive_passes(self, directory_with_extra_archive):
        with SafeZipFile(directory_with_extra_archive) as zf:
            assert zf.namelist() == ["a/", "a/b.txt"]


def _lfh(filename: bytes, data: bytes, compress_type: int = 0) -> bytes:
    """Build a Local File Header + data."""
    return (
        struct.pack(
            "<LHHHHHLLLHH",
            0x04034B50,
            20,
            0,
            compress_type,
            0,
            0,
            zlib.crc32(data) & 0xFFFFFFFF,
            len(data),
            len(data),
            len(filename),
            0,
        )
        + filename
        + data
    )


def _cdh(
    filename: bytes, data: bytes, local_offset: int, compress_type: int = 0
) -> bytes:
    """Build a Central Directory Header."""
    return (
        struct.pack(
            "<LHHHHHHLLLHHHHHLL",
            0x02014B50,
            20,
            20,
            0,
            compress_type,
            0,
            0,
            zlib.crc32(data) & 0xFFFFFFFF,
            len(data),
            len(data),
            len(filename),
            0,
            0,
            0,
            0,
            0,
            local_offset,
        )
        + filename
    )


def _eocd(
    num_entries: int, cd_size: int, cd_offset: int, comment: bytes = b""
) -> bytes:
    """Build an End of Central Directory record."""
    return (
        struct.pack(
            "<LHHHHLLH",
            0x06054B50,
            0,
            0,
            num_entries,
            num_entries,
            cd_size,
            cd_offset,
            len(comment),
        )
        + comment
    )


def _build_zip(*files: tuple[bytes, bytes]) -> bytes:
    """Build a well-formed zip from (filename, data) pairs."""
    lfhs, cdhs = [], []
    cursor = 0
    for fname, data in files:
        lfh = _lfh(fname, data)
        cdhs.append(_cdh(fname, data, cursor))
        lfhs.append(lfh)
        cursor += len(lfh)

    cd = b"".join(cdhs)
    return b"".join(lfhs) + cd + _eocd(len(files), len(cd), cursor)


def _build_overlap_zip(fname_a: bytes, fname_b: bytes, data: bytes) -> bytes:
    """Build a zip where two CDH entries point to the same LFH offset."""
    lfh = _lfh(fname_a, data)
    cdh1 = _cdh(fname_a, data, 0)
    cdh2 = _cdh(fname_b, data, 0)
    cd = cdh1 + cdh2
    return lfh + cd + _eocd(2, len(cd), len(lfh))


class TestZipInspector:
    """Tests for the ZipInspector overlap detection."""

    def _scan(self, data: bytes) -> ScanResult:
        return ZipInspector(io.BytesIO(data)).scan()

    def test_clean_single_file(self):
        data = _build_zip((b"readme.txt", b"hello"))
        result = self._scan(data)
        assert result.is_bomb is False

    def test_clean_two_files_sequential(self):
        data = _build_zip(
            (b"a.txt", b"first file contents"),
            (b"b.txt", b"second file contents"),
        )
        assert self._scan(data).is_bomb is False

    def test_clean_many_files(self):
        files = [(f"file{i}.txt".encode(), f"content {i}".encode()) for i in range(50)]
        data = _build_zip(*files)
        assert self._scan(data).is_bomb is False

    def test_clean_empty_file_entry(self):
        data = _build_zip((b"empty", b""))
        assert self._scan(data).is_bomb is False

    def test_overlap_two_cdh_same_offset(self):
        data = _build_overlap_zip(b"a", b"b", b"kernel data")
        assert self._scan(data).is_bomb is True

    def test_overlap_detail_is_populated(self):
        data = _build_overlap_zip(b"x", b"y", b"data")
        result = self._scan(data)
        assert result.is_bomb is True
        assert result.overlap_detail is not None

    def test_overlap_at_offset_zero(self):
        """Entries with data_start=0 should still be detected as overlapping."""
        lfh1 = _lfh(b"a", b"data")
        cdh1 = _cdh(b"a", b"data", 0)
        cdh2 = _cdh(b"b", b"data", 0)
        cd = cdh1 + cdh2
        data = lfh1 + cd + _eocd(2, len(cd), len(lfh1))
        result = self._scan(data)
        assert result.is_bomb is True

    def test_invalid_not_a_zip(self):
        result = self._scan(b"this is not a zip file at all")
        assert result.is_bomb is None

    def test_invalid_empty_bytes(self):
        result = self._scan(b"")
        assert result.is_bomb is None

    def test_invalid_truncated_eocd(self):
        result = self._scan(b"PK\x05\x06\x00\x00")
        assert result.is_bomb is None

    def test_invalid_garbage_with_pk_bytes(self):
        result = self._scan(b"\x00" * 100 + b"PK\x05\x06" + b"\xff" * 18)
        assert result.is_bomb is None

    def test_invalid_cdh_signature_mismatch(self):
        raw = bytearray(_build_zip((b"f", b"data")))
        cdh_pos = raw.find(b"PK\x01\x02")
        raw[cdh_pos] = 0xFF
        assert self._scan(bytes(raw)).is_bomb is None

    def test_invalid_lfh_signature_mismatch(self):
        raw = bytearray(_build_zip((b"f", b"data")))
        raw[0] = 0xFF
        assert self._scan(bytes(raw)).is_bomb is None

    def test_gap_does_not_trigger_bomb(self):
        gap = b"\x00" * 16
        lfh1 = _lfh(b"a", b"data1")
        lfh2 = _lfh(b"b", b"data2")
        off1 = 0
        off2 = len(lfh1) + len(gap)
        cdh1 = _cdh(b"a", b"data1", off1)
        cdh2 = _cdh(b"b", b"data2", off2)
        cd = cdh1 + cdh2
        raw = lfh1 + gap + lfh2 + cd + _eocd(2, len(cd), off2 + len(lfh2))
        assert self._scan(raw).is_bomb is False

    def test_leading_bytes_not_a_bomb(self):
        prefix = b"\x00" * 32
        lfh = _lfh(b"x", b"payload")
        cdh = _cdh(b"x", b"payload", len(prefix))
        cd = cdh
        raw = prefix + lfh + cd + _eocd(1, len(cd), len(prefix) + len(lfh))
        assert self._scan(raw).is_bomb is False

    def test_zip_with_comment(self):
        raw = _build_zip((b"x.txt", b"data"))
        eocd_pos = raw.rfind(b"PK\x05\x06")
        comment = b"this is a zip comment"
        head = raw[:eocd_pos]
        eocd = raw[eocd_pos:]
        new_eocd = eocd[:20] + struct.pack("<H", len(comment)) + comment
        assert self._scan(head + new_eocd).is_bomb is False

    def test_invalid_split_across_disks(self):
        lfh = _lfh(b"a", b"data")
        cdh = _cdh(b"a", b"data", 0)
        cd = cdh
        eocd = struct.pack(
            "<LHHHHLLH",
            0x06054B50,
            0,
            1,
            1,
            1,
            len(cd),
            0,
            0,
        )
        raw = lfh + cd + eocd
        assert self._scan(raw).is_bomb is None

    def test_invalid_eocd_entries_mismatch(self):
        lfh = _lfh(b"a", b"data")
        cdh = _cdh(b"a", b"data", 0)
        cd = cdh
        eocd = struct.pack(
            "<LHHHHLLH",
            0x06054B50,
            0,
            0,
            1,
            2,
            len(cd),
            len(lfh),
            0,
        )
        raw = lfh + cd + eocd
        assert self._scan(raw).is_bomb is None

    def test_invalid_eocd_cd_extends_past_eof(self):
        lfh = _lfh(b"a", b"data")
        cdh = _cdh(b"a", b"data", 0)
        cd = cdh
        eocd = struct.pack(
            "<LHHHHLLH",
            0x06054B50,
            0,
            0,
            1,
            1,
            len(cd) + 1000,
            len(lfh),
            0,
        )
        raw = lfh + cd + eocd
        assert self._scan(raw).is_bomb is None

    def test_invalid_cd_extends_past_eof(self):
        lfh = _lfh(b"a", b"data")
        cdh = _cdh(b"a", b"data", 0)
        cd = cdh
        raw = lfh + cd + cd + _eocd(2, len(cd) * 2, len(lfh))
        result = self._scan(raw)
        assert result.is_bomb is not False

    def test_invalid_local_offset_past_eof(self):
        lfh = _lfh(b"a", b"data")
        cdh_bad = _cdh(b"a", b"data", 999999)
        cd = cdh_bad
        raw = lfh + cd + _eocd(1, len(cd), len(lfh))
        assert self._scan(raw).is_bomb is None

    def test_invalid_cdh_variable_field_truncated(self):
        lfh = _lfh(b"a", b"data")
        cdh_base = struct.pack(
            "<LHHHHHHLLLHHHHHLL",
            0x02014B50,
            20,
            20,
            0,
            0,
            0,
            0,
            zlib.crc32(b"data") & 0xFFFFFFFF,
            4,
            4,
            1,
            0,
            0,
            0,
            0,
            0,
            0,
        )
        cdh = cdh_base + b"a"
        raw = lfh + cdh + _eocd(1, len(cdh), len(lfh))
        assert self._scan(raw).is_bomb is not True

    def test_invalid_lfh_signature_invalid(self):
        lfh = _lfh(b"a", b"data")
        raw_lfh = bytearray(lfh)
        raw_lfh[0] = 0xFF
        cdh = _cdh(b"a", b"data", 0)
        cd = cdh
        raw = bytes(raw_lfh) + cd + _eocd(1, len(cd), len(lfh))
        assert self._scan(raw).is_bomb is None

    def test_invalid_cdh_disk_nonzero(self):
        lfh = _lfh(b"a", b"data")
        cdh_base = (
            struct.pack(
                "<LHHHHHHLLLHHHHHLL",
                0x02014B50,
                20,
                20,
                0,
                0,
                0,
                0,
                zlib.crc32(b"data") & 0xFFFFFFFF,
                4,
                4,
                1,
                0,
                0,
                0,
                0,
                0,
                0,
            )
            + b"a"
        )
        cdh = cdh_base
        cd = cdh
        raw = lfh + cd + _eocd(1, len(cd), len(lfh))
        assert self._scan(raw).is_bomb is not True

    def test_cdh_extra_field_truncated(self):
        lfh = _lfh(b"a", b"data")
        cdh_base = struct.pack(
            "<LHHHHHHLLLHHHHHLL",
            0x02014B50,
            20,
            20,
            0,
            0,
            0,
            0,
            zlib.crc32(b"data") & 0xFFFFFFFF,
            4,
            4,
            5,
            0,
            0,
            0,
            0,
            0,
            0,
        )
        extra = struct.pack("<HH", 0x0001, 4)
        cdh = cdh_base + b"filename" + extra
        cd = cdh
        raw = lfh + cd + _eocd(1, len(cd), len(lfh))
        assert self._scan(raw).is_bomb is None

    def test_cdh_zip64_extra_invalid_size(self):
        lfh = _lfh(b"a", b"data")
        cdh_base = struct.pack(
            "<LHHHHHHLLLHHHHHLL",
            0x02014B50,
            20,
            20,
            0,
            0,
            0,
            0,
            zlib.crc32(b"data") & 0xFFFFFFFF,
            0xFFFFFFFF,
            0xFFFFFFFF,
            10,
            0,
            0,
            0,
            0,
            0,
            0xFFFFFFFF,
        )
        extra = struct.pack("<HHQ", 0x0001, 4, 100)
        cdh = cdh_base + b"filename" + extra
        cd = cdh
        raw = lfh + cd + _eocd(1, len(cd), len(lfh))
        assert self._scan(raw).is_bomb is None


class TestEntryCountPrecheck:
    """Guard counts central directory entries before ``zipfile`` parses them."""

    def test_too_many_entries_raises(self, many_files_archive):
        with pytest.raises(FileCountExceededError):
            precheck_entry_count(many_files_archive, 10_000)

    def test_at_limit_passes(self, many_files_archive):
        precheck_entry_count(many_files_archive, 15_000)

    def test_string_path_accepted(self, many_files_archive):
        with pytest.raises(FileCountExceededError):
            precheck_entry_count(str(many_files_archive), 10_000)

    def test_understated_eocd_count_still_counted(self, understated_count_archive):
        """The EOCD count is ignored, as ``zipfile`` ignores it."""
        with zipfile.ZipFile(understated_count_archive) as zf:
            assert len(zf.infolist()) == 15_000
        with pytest.raises(FileCountExceededError):
            precheck_entry_count(understated_count_archive, 10_000)

    def test_prepended_data_handled(self, prepended_many_files_archive):
        with pytest.raises(FileCountExceededError):
            precheck_entry_count(prepended_many_files_archive, 10_000)

    def test_prepended_legitimate_passes(self, prepended_legitimate_archive):
        precheck_entry_count(prepended_legitimate_archive, 2)

    def test_bytesio_position_restored(self, legitimate_archive):
        buf = io.BytesIO(legitimate_archive.read_bytes())
        buf.seek(7)
        precheck_entry_count(buf, 10)
        assert buf.tell() == 7

    def test_bytesio_too_many_entries_raises(self, many_files_archive):
        buf = io.BytesIO(many_files_archive.read_bytes())
        buf.seek(5)
        with pytest.raises(FileCountExceededError):
            precheck_entry_count(buf, 10_000)
        assert buf.tell() == 5

    def test_not_a_zip_is_left_to_zipfile(self, tmp_path):
        """Unparseable input is not judged here; ``zipfile`` rejects it."""
        p = tmp_path / "junk.zip"
        p.write_bytes(b"not a zip at all")
        precheck_entry_count(p, 10)
        with pytest.raises(zipfile.BadZipFile):
            zipfile.ZipFile(p)

    def test_truncated_central_directory_is_left_to_zipfile(self, many_files_archive):
        data = many_files_archive.read_bytes()
        buf = io.BytesIO(data[: len(data) // 2] + data[-22:])
        precheck_entry_count(buf, 10)
        with pytest.raises(zipfile.BadZipFile):
            zipfile.ZipFile(buf)

    def test_unseekable_stream_is_left_to_zipfile(self, many_files_archive):
        class Unseekable(io.BytesIO):
            def tell(self):
                raise OSError("unseekable")

        precheck_entry_count(Unseekable(many_files_archive.read_bytes()), 10)

    def test_read_error_is_left_to_zipfile(self, many_files_archive):
        class Failing(io.BytesIO):
            def read(self, *args):
                raise OSError("read failed")

        buf = Failing(many_files_archive.read_bytes())
        precheck_entry_count(buf, 10)
        assert buf.tell() == 0

    def test_zipfile_internals_available(self):
        """The pre-check relies on these; fail loudly if CPython drops them."""
        for name in (
            "_EndRecData",
            "_ECD_SIZE",
            "_ECD_LOCATION",
            "_ECD_SIGNATURE",
            "stringEndArchive64",
        ):
            assert hasattr(zipfile, name), name

    def test_zip64_archive_counted(self, tmp_path):
        """A ZIP64 directory is found on every supported CPython version."""
        count = 0xFFFF + 2  # above 65 535 entries zipfile writes ZIP64 records
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as zf:
            for i in range(count):
                zf.writestr(f"{i:x}", b"")
        endrec = zipfile._EndRecData(buf)
        assert endrec[zipfile._ECD_SIGNATURE] == zipfile.stringEndArchive64
        p = tmp_path / "z64.zip"
        p.write_bytes(buf.getvalue())

        with pytest.raises(FileCountExceededError):
            precheck_entry_count(p, count - 1)
        precheck_entry_count(p, count)

    def test_rejection_does_not_parse_central_directory(
        self, many_files_archive, peak_traced_bytes
    ):
        """Rejecting costs a fraction of what ``zipfile`` needs to parse.

        No patching: the peak traced allocation of a rejected ``SafeZipFile``
        is compared with that of ``zipfile.ZipFile`` opening the same archive.
        Before the pre-check, rejection built that ``ZipFile`` itself.
        """

        def parse():
            zipfile.ZipFile(many_files_archive).close()

        def reject():
            with pytest.raises(FileCountExceededError):
                SafeZipFile(many_files_archive)

        parse_peak = peak_traced_bytes(parse)
        reject_peak = peak_traced_bytes(reject)
        assert reject_peak < parse_peak / 10, (reject_peak, parse_peak)
