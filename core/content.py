"""Typed binary content and safe folder archiving for stego payloads."""

from __future__ import annotations

import io
import os
import shutil
import stat
import zipfile
from dataclasses import dataclass
from enum import IntEnum
from pathlib import Path, PurePosixPath

from core.errors import CorruptPayloadError, UnsafeArchiveError

MAX_CONTENT_SIZE = 128 * 1024 * 1024
MAX_EXTRACTED_SIZE = 256 * 1024 * 1024
MAX_ARCHIVE_MEMBERS = 10_000
MAX_NAME_BYTES = 255


class PayloadKind(IntEnum):
    """Content types supported by CipherCanvas."""

    TEXT = 0
    FILE = 1
    FOLDER = 2

    @property
    def label(self) -> str:
        """Return a user-facing content type label."""
        return {self.TEXT: "Text", self.FILE: "File", self.FOLDER: "Folder"}[self]


@dataclass(frozen=True, slots=True)
class PayloadContent:
    """A validated text, file, or compressed-folder payload."""

    kind: PayloadKind
    name: str
    data: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.kind, PayloadKind):
            raise TypeError("Payload kind must be a PayloadKind value.")
        if not isinstance(self.data, bytes):
            raise TypeError("Payload data must be bytes.")
        if len(self.data) > MAX_CONTENT_SIZE:
            raise ValueError(
                f"Payload exceeds the {MAX_CONTENT_SIZE:,}-byte safety limit."
            )
        if self.kind is PayloadKind.TEXT:
            if self.name:
                raise ValueError("Text payloads cannot contain a file name.")
        else:
            _validate_safe_name(self.name)

    @classmethod
    def from_text(cls, message: str) -> "PayloadContent":
        """Create a UTF-8 text payload."""
        if not isinstance(message, str):
            raise TypeError("The secret message must be text.")
        return cls(PayloadKind.TEXT, "", message.encode("utf-8"))

    @classmethod
    def from_file(cls, file_path: str | os.PathLike[str]) -> "PayloadContent":
        """Read one file into a named binary payload."""
        path = Path(file_path).expanduser()
        if not path.is_file():
            raise FileNotFoundError(f"Payload file not found: {path}")
        if path.stat().st_size > MAX_CONTENT_SIZE:
            raise ValueError(
                f"File exceeds the {MAX_CONTENT_SIZE:,}-byte safety limit."
            )
        data = path.read_bytes()
        return cls(PayloadKind.FILE, path.name, data)

    @classmethod
    def from_folder(cls, folder_path: str | os.PathLike[str]) -> "PayloadContent":
        """Compress a folder tree, including empty directories, into ZIP bytes."""
        root = Path(folder_path).expanduser()
        if not root.is_dir():
            raise NotADirectoryError(f"Payload folder not found: {root}")
        if root.is_symlink():
            raise ValueError("A symbolic-link folder cannot be embedded.")

        entries = sorted(root.rglob("*"), key=lambda item: item.as_posix())
        if len(entries) > MAX_ARCHIVE_MEMBERS:
            raise ValueError(
                f"Folder contains more than {MAX_ARCHIVE_MEMBERS:,} entries."
            )

        total_source_bytes = 0
        buffer = io.BytesIO()
        with zipfile.ZipFile(
            buffer,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=6,
            allowZip64=False,
        ) as archive:
            for entry in entries:
                if entry.is_symlink():
                    raise ValueError(
                        f"Symbolic links are not supported: {entry.relative_to(root)}"
                    )
                relative = entry.relative_to(root).as_posix()
                if entry.is_dir():
                    directory = zipfile.ZipInfo(relative.rstrip("/") + "/")
                    directory.external_attr = (stat.S_IFDIR | 0o755) << 16
                    archive.writestr(directory, b"")
                    continue
                if not entry.is_file():
                    raise ValueError(f"Unsupported folder entry: {relative}")
                total_source_bytes += entry.stat().st_size
                if total_source_bytes > MAX_CONTENT_SIZE:
                    raise ValueError(
                        f"Folder exceeds the {MAX_CONTENT_SIZE:,}-byte safety limit."
                    )
                archive.write(entry, arcname=relative)

        archive_data = buffer.getvalue()
        if len(archive_data) > MAX_CONTENT_SIZE:
            raise ValueError(
                f"Compressed folder exceeds the {MAX_CONTENT_SIZE:,}-byte safety limit."
            )
        return cls(PayloadKind.FOLDER, root.name, archive_data)

    @staticmethod
    def estimate_folder_size(folder_path: str | os.PathLike[str]) -> tuple[int, int]:
        """Return raw byte and entry counts without creating an archive."""
        root = Path(folder_path).expanduser()
        if not root.is_dir():
            raise NotADirectoryError(f"Payload folder not found: {root}")
        total = 0
        count = 0
        for entry in root.rglob("*"):
            if entry.is_symlink():
                raise ValueError(
                    f"Symbolic links are not supported: {entry.relative_to(root)}"
                )
            count += 1
            if count > MAX_ARCHIVE_MEMBERS:
                raise ValueError(
                    f"Folder contains more than {MAX_ARCHIVE_MEMBERS:,} entries."
                )
            if entry.is_file():
                total += entry.stat().st_size
                if total > MAX_CONTENT_SIZE:
                    raise ValueError(
                        f"Folder exceeds the {MAX_CONTENT_SIZE:,}-byte safety limit."
                    )
        return total, count

    def to_text(self) -> str:
        """Decode a text payload or reject an incorrect content type."""
        if self.kind is not PayloadKind.TEXT:
            raise ValueError(
                f"This payload contains a {self.kind.label.lower()}, not text."
            )
        try:
            return self.data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise CorruptPayloadError(
                "The hidden text does not contain valid UTF-8 data."
            ) from exc

    def save_to(self, destination_directory: str | os.PathLike[str]) -> Path:
        """Safely write a decoded file or folder below a destination directory."""
        destination = Path(destination_directory).expanduser()
        if destination.exists() and not destination.is_dir():
            raise NotADirectoryError(
                f"Extraction destination is not a folder: {destination}"
            )
        destination.mkdir(parents=True, exist_ok=True)

        if self.kind is PayloadKind.TEXT:
            target = _unique_path(destination / "decoded_message.txt")
            target.write_bytes(self.data)
            return target
        if self.kind is PayloadKind.FILE:
            target = _unique_path(destination / self.name)
            target.write_bytes(self.data)
            return target

        folder_target = _unique_path(destination / self.name)
        folder_target.mkdir()
        try:
            _safe_extract_zip(self.data, folder_target)
        except Exception:
            shutil.rmtree(folder_target, ignore_errors=True)
            raise
        return folder_target


def _validate_safe_name(name: str) -> None:
    if not isinstance(name, str):
        raise TypeError("Payload name must be text.")
    if not name or name in {".", ".."} or "\x00" in name:
        raise CorruptPayloadError("The embedded item name is invalid.")
    if "/" in name or "\\" in name or Path(name).name != name:
        raise CorruptPayloadError("The embedded item name contains a path.")
    if len(name.encode("utf-8")) > MAX_NAME_BYTES:
        raise CorruptPayloadError("The embedded item name is too long.")


def _unique_path(path: Path) -> Path:
    """Avoid overwriting existing extracted content."""
    if not path.exists():
        return path
    stem = path.stem
    suffix = path.suffix
    for number in range(1, 10_000):
        candidate = path.with_name(f"{stem} ({number}){suffix}")
        if not candidate.exists():
            return candidate
    raise FileExistsError("Could not create a unique extraction path.")


def _safe_extract_zip(data: bytes, destination: Path) -> None:
    """Extract ZIP data without path traversal, links, or archive bombs."""
    try:
        archive = zipfile.ZipFile(io.BytesIO(data), mode="r")
    except (zipfile.BadZipFile, OSError) as exc:
        raise UnsafeArchiveError("The embedded folder archive is invalid.") from exc

    with archive:
        members = archive.infolist()
        if len(members) > MAX_ARCHIVE_MEMBERS:
            raise UnsafeArchiveError("The embedded archive has too many entries.")
        if sum(member.file_size for member in members) > MAX_EXTRACTED_SIZE:
            raise UnsafeArchiveError(
                "The embedded archive expands beyond the safety limit."
            )

        seen: set[PurePosixPath] = set()
        destination_root = destination.resolve()
        for member in members:
            relative = PurePosixPath(member.filename)
            if (
                not member.filename
                or relative.is_absolute()
                or ".." in relative.parts
                or relative in seen
            ):
                raise UnsafeArchiveError(
                    "The embedded archive contains an unsafe path."
                )
            seen.add(relative)
            mode = member.external_attr >> 16
            if stat.S_ISLNK(mode):
                raise UnsafeArchiveError("Symbolic links cannot be extracted.")

            target = destination.joinpath(*relative.parts)
            resolved_target = target.resolve()
            if not resolved_target.is_relative_to(destination_root):
                raise UnsafeArchiveError(
                    "Archive extraction would leave the destination."
                )
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            target.parent.mkdir(parents=True, exist_ok=True)
            try:
                with archive.open(member, "r") as source, target.open("xb") as output:
                    shutil.copyfileobj(source, output, length=1024 * 1024)
            except (OSError, zipfile.BadZipFile) as exc:
                raise UnsafeArchiveError(
                    f"The archived file could not be extracted: {relative}"
                ) from exc
