"""Tests for binary content, folder archiving, and safe extraction."""

import io
import os
import stat
import warnings
import zipfile
from pathlib import Path

import pytest

import core.content as content_module
from core.content import PayloadContent, PayloadKind
from core.errors import CorruptPayloadError, UnsafeArchiveError


def make_zip(entries: list[tuple[str, bytes]], *, symlink: bool = False) -> bytes:
    buffer = io.BytesIO()
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        with zipfile.ZipFile(buffer, "w") as archive:
            for name, data in entries:
                if symlink:
                    info = zipfile.ZipInfo(name)
                    info.create_system = 3
                    info.external_attr = (stat.S_IFLNK | 0o777) << 16
                    archive.writestr(info, data)
                else:
                    archive.writestr(name, data)
    return buffer.getvalue()


def test_payload_kinds_and_text_validation():
    assert [kind.label for kind in PayloadKind] == ["Text", "File", "Folder"]
    content = PayloadContent.from_text("Hello काठमाडौँ")
    assert content.kind is PayloadKind.TEXT
    assert content.to_text() == "Hello काठमाडौँ"

    with pytest.raises(TypeError, match="kind"):
        PayloadContent("TEXT", "", b"data")
    with pytest.raises(TypeError, match="bytes"):
        PayloadContent(PayloadKind.TEXT, "", "data")
    with pytest.raises(ValueError, match="file name"):
        PayloadContent(PayloadKind.TEXT, "message.txt", b"data")
    with pytest.raises(TypeError, match="message must be text"):
        PayloadContent.from_text(b"text")
    with pytest.raises(ValueError, match="not text"):
        PayloadContent(PayloadKind.FILE, "file.bin", b"data").to_text()
    with pytest.raises(CorruptPayloadError, match="UTF-8"):
        PayloadContent(PayloadKind.TEXT, "", b"\xff").to_text()


@pytest.mark.parametrize(
    "name",
    ["", ".", "..", "bad/name", "bad\\name", "bad\x00name", "x" * 256],
)
def test_unsafe_item_names_are_rejected(name):
    with pytest.raises((CorruptPayloadError, ValueError)):
        PayloadContent(PayloadKind.FILE, name, b"data")
    with pytest.raises(TypeError, match="name must be text"):
        PayloadContent(PayloadKind.FILE, 123, b"data")


def test_file_payload_read_save_and_non_overwrite(tmp_path: Path):
    source = tmp_path / "evidence.bin"
    source.write_bytes(bytes(range(256)))
    content = PayloadContent.from_file(source)
    assert content.name == "evidence.bin"
    assert content.data == bytes(range(256))

    destination = tmp_path / "decoded"
    first = content.save_to(destination)
    second = content.save_to(destination)
    assert first.name == "evidence.bin"
    assert second.name == "evidence (1).bin"
    assert first.read_bytes() == second.read_bytes() == content.data

    text_target = PayloadContent.from_text("saved").save_to(destination)
    assert text_target.read_text() == "saved"


def test_folder_archive_round_trip_preserves_tree_and_empty_directories(
    tmp_path: Path,
):
    source = tmp_path / "case"
    (source / "nested").mkdir(parents=True)
    (source / "empty").mkdir()
    (source / "notes.txt").write_text("classified", encoding="utf-8")
    (source / "nested" / "data.bin").write_bytes(b"\x00\xff\x01")

    raw_size, entries = PayloadContent.estimate_folder_size(source)
    assert raw_size == len(b"classified") + 3
    assert entries == 4

    content = PayloadContent.from_folder(source)
    assert content.kind is PayloadKind.FOLDER
    assert content.name == "case"
    destination = tmp_path / "restored"
    first = content.save_to(destination)
    second = content.save_to(destination)
    assert first.name == "case"
    assert second.name == "case (1)"
    assert (first / "notes.txt").read_text() == "classified"
    assert (first / "nested" / "data.bin").read_bytes() == b"\x00\xff\x01"
    assert (first / "empty").is_dir()


def test_missing_wrong_and_oversized_sources(monkeypatch, tmp_path: Path):
    missing = tmp_path / "missing"
    with pytest.raises(FileNotFoundError):
        PayloadContent.from_file(missing)
    with pytest.raises(NotADirectoryError):
        PayloadContent.from_folder(missing)
    with pytest.raises(NotADirectoryError):
        PayloadContent.estimate_folder_size(missing)

    file_path = tmp_path / "large.bin"
    file_path.write_bytes(b"1234")
    monkeypatch.setattr(content_module, "MAX_CONTENT_SIZE", 3)
    with pytest.raises(ValueError, match="safety limit"):
        PayloadContent.from_file(file_path)
    with pytest.raises(ValueError, match="safety limit"):
        PayloadContent(PayloadKind.TEXT, "", b"1234")


def test_folder_source_safety_limits(monkeypatch, tmp_path: Path):
    source = tmp_path / "source"
    source.mkdir()
    (source / "one").write_bytes(b"12")
    (source / "two").write_bytes(b"34")

    monkeypatch.setattr(content_module, "MAX_ARCHIVE_MEMBERS", 1)
    with pytest.raises(ValueError, match="more than"):
        PayloadContent.from_folder(source)
    with pytest.raises(ValueError, match="more than"):
        PayloadContent.estimate_folder_size(source)

    monkeypatch.setattr(content_module, "MAX_ARCHIVE_MEMBERS", 10)
    monkeypatch.setattr(content_module, "MAX_CONTENT_SIZE", 3)
    with pytest.raises(ValueError, match="Folder exceeds"):
        PayloadContent.from_folder(source)
    with pytest.raises(ValueError, match="Folder exceeds"):
        PayloadContent.estimate_folder_size(source)

    empty = tmp_path / "empty"
    empty.mkdir()
    monkeypatch.setattr(content_module, "MAX_CONTENT_SIZE", 10)
    with pytest.raises(ValueError, match="Compressed folder"):
        PayloadContent.from_folder(empty)


def test_symbolic_links_and_special_entries_are_rejected(tmp_path: Path):
    source = tmp_path / "source"
    source.mkdir()
    target = tmp_path / "outside.txt"
    target.write_text("outside")
    (source / "link").symlink_to(target)
    with pytest.raises(ValueError, match="Symbolic"):
        PayloadContent.from_folder(source)
    with pytest.raises(ValueError, match="Symbolic"):
        PayloadContent.estimate_folder_size(source)

    linked_root = tmp_path / "linked-root"
    linked_root.symlink_to(source, target_is_directory=True)
    with pytest.raises(ValueError, match="symbolic-link folder"):
        PayloadContent.from_folder(linked_root)

    (source / "link").unlink()
    fifo = source / "pipe"
    os.mkfifo(fifo)
    try:
        with pytest.raises(ValueError, match="Unsupported"):
            PayloadContent.from_folder(source)
    finally:
        fifo.unlink()


@pytest.mark.parametrize(
    ("archive_data", "message"),
    [
        (b"not a zip", "invalid"),
        (make_zip([("../escape.txt", b"bad")]), "unsafe path"),
        (make_zip([("/absolute.txt", b"bad")]), "unsafe path"),
        (make_zip([("same.txt", b"1"), ("same.txt", b"2")]), "unsafe path"),
        (make_zip([("link", b"target")], symlink=True), "Symbolic"),
    ],
)
def test_malicious_folder_archives_are_rejected(
    archive_data: bytes, message: str, tmp_path: Path
):
    payload = PayloadContent(PayloadKind.FOLDER, "archive", archive_data)
    destination = tmp_path / "output"
    with pytest.raises(UnsafeArchiveError, match=message):
        payload.save_to(destination)
    assert not (destination / "archive").exists()
    assert not (tmp_path / "escape.txt").exists()


def test_archive_expansion_and_member_limits(monkeypatch, tmp_path: Path):
    archive = make_zip([("one.txt", b"1"), ("two.txt", b"2")])
    payload = PayloadContent(PayloadKind.FOLDER, "archive", archive)
    monkeypatch.setattr(content_module, "MAX_ARCHIVE_MEMBERS", 1)
    with pytest.raises(UnsafeArchiveError, match="too many"):
        payload.save_to(tmp_path / "members")

    monkeypatch.setattr(content_module, "MAX_ARCHIVE_MEMBERS", 10)
    monkeypatch.setattr(content_module, "MAX_EXTRACTED_SIZE", 1)
    with pytest.raises(UnsafeArchiveError, match="safety limit"):
        payload.save_to(tmp_path / "size")


def test_save_destination_and_unique_name_failures(monkeypatch, tmp_path: Path):
    destination_file = tmp_path / "not-a-folder"
    destination_file.write_text("occupied")
    content = PayloadContent(PayloadKind.FILE, "item.bin", b"data")
    with pytest.raises(NotADirectoryError, match="not a folder"):
        content.save_to(destination_file)

    monkeypatch.setattr(Path, "exists", lambda _path: True)
    with pytest.raises(FileExistsError, match="unique"):
        content_module._unique_path(tmp_path / "item.bin")


def test_extraction_resolve_and_write_defences(monkeypatch, tmp_path: Path):
    archive = make_zip([("payload.bin", b"data")])
    destination = tmp_path / "destination"
    destination.mkdir()
    original_resolve = Path.resolve

    def resolve_outside(path, *args, **kwargs):
        if path.name == "payload.bin":
            return tmp_path.parent / "outside.bin"
        return original_resolve(path, *args, **kwargs)

    monkeypatch.setattr(Path, "resolve", resolve_outside)
    with pytest.raises(UnsafeArchiveError, match="leave"):
        content_module._safe_extract_zip(archive, destination)

    monkeypatch.setattr(Path, "resolve", original_resolve)
    original_open = Path.open

    def fail_binary_create(path, mode="r", *args, **kwargs):
        if mode == "xb":
            raise OSError("simulated write failure")
        return original_open(path, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", fail_binary_create)
    with pytest.raises(UnsafeArchiveError, match="could not be extracted"):
        content_module._safe_extract_zip(archive, destination)
